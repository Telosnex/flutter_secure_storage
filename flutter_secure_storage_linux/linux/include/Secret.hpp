#include "FHashTable.hpp"
#include "json.hpp"
#include <atomic>
#include <cstring>
#include <gio/gio.h>
#include <libsecret/secret.h>
#include <memory>
#include <stdexcept>
#include <string>

#define secret_autofree _GLIB_CLEANUP(secret_cleanup_free)
static inline void secret_cleanup_free(gchar **p) { secret_password_free(*p); }

// True when libsecret treats the process as sandboxed. libsecret checks
// /.flatpak-info for Flatpak and, since 0.20.5, the SNAP_NAME variable for
// Snap. Any value of SNAP_NAME counts, including an empty one.
inline bool isSandboxedContainer(const char *flatpakInfoPath,
                                 const char *snapName) {
#if defined(SECRET_CHECK_VERSION)
#if SECRET_CHECK_VERSION(0, 20, 5)
  if (snapName != nullptr) {
    return true;
  }
#endif
#endif
  return flatpakInfoPath != nullptr &&
         g_file_test(flatpakInfoPath, G_FILE_TEST_EXISTS);
}

// Whether the Secret portal is at the version that libsecret's file backend
// requires. This is the same call as libsecret's
// _secret_file_backend_check_portal_version(), so both give the same answer.
inline bool secretPortalAvailable() {
  g_autoptr(GError) err = nullptr;
  g_autoptr(GDBusConnection) bus =
      g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &err);
  if (bus == nullptr) {
    return false;
  }

  g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
      bus, "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
      "org.freedesktop.DBus.Properties", "Get",
      g_variant_new("(ss)", "org.freedesktop.portal.Secret", "version"),
      G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, -1, nullptr, &err);
  if (reply == nullptr) {
    return false;
  }

  g_autoptr(GVariant) version = nullptr;
  g_variant_get(reply, "(v)", &version);
  return g_variant_is_of_type(version, G_VARIANT_TYPE_UINT32) &&
         g_variant_get_uint32(version) == 1;
}

// True when libsecret's Simple API (secret_password_*) uses the file backend
// instead of org.freedesktop.secrets. Then warmupKeyring and the legacy schema
// migration, which talk to the Secret Service directly, must be skipped: they
// would examine a store that the Simple API does not use.
//
// This follows libsecret's backend_get_impl_type(). In a sandbox with the
// Secret portal, libsecret always uses the file backend. It does not check
// SECRET_BACKEND or whether the Secret Service is reachable. A Snap with the
// password-manager-service interface connected, or a Flatpak with
// --talk-name=org.freedesktop.secrets, still uses the portal file. Only
// outside that case does SECRET_BACKEND select the backend.
//
// Do not use the owner of org.freedesktop.secrets to decide. In a Snap, the
// host keyring owns the name and the bus daemon reports it, but AppArmor
// blocks messages to it unless password-manager-service is connected.
inline bool shouldSkipKeyringWarmup(const char *flatpakInfoPath,
                                    const char *snapName,
                                    const char *secretBackendEnv,
                                    bool portalAvailable) {
  if (isSandboxedContainer(flatpakInfoPath, snapName) && portalAvailable) {
    return true;
  }
  return secretBackendEnv != nullptr &&
         std::string(secretBackendEnv) == "file";
}

inline bool shouldSkipKeyringWarmup() {
  // libsecret selects its backend once per process, so decide once too.
  static const bool skip = shouldSkipKeyringWarmup(
      "/.flatpak-info", g_getenv("SNAP_NAME"), g_getenv("SECRET_BACKEND"),
      secretPortalAvailable());
  return skip;
}

class LibsecretError : public std::runtime_error {
  std::string error_code;

  static const char *codeFromGError(const GError *error) {
    if (error == nullptr) {
      return "Libsecret error";
    }

    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_IS_LOCKED)) {
      return "KeyringLocked";
    }

    if (g_error_matches(error, SECRET_ERROR, SECRET_ERROR_NO_SUCH_OBJECT)) {
      return "SecretNotFound";
    }

    return "Libsecret error";
  }

  static std::string messageWithContext(const char *context,
                                        const char *message) {
    if (message == nullptr) {
      return context == nullptr ? "Libsecret error" : context;
    }

    if (context == nullptr || context[0] == '\0') {
      return message;
    }

    std::string result(context);
    result += ": ";
    result += message;
    return result;
  }

public:
  explicit LibsecretError(const char *message)
      : LibsecretError("Libsecret error", message) {}

  LibsecretError(const char *code, const char *message)
      : std::runtime_error(
            message == nullptr
                ? (code == nullptr ? "Libsecret error" : code)
                : message),
        error_code(code == nullptr ? "Libsecret error" : code) {}

  LibsecretError(const char *context, const GError *error)
      : std::runtime_error(messageWithContext(
            context, error == nullptr ? nullptr : error->message)),
        error_code(codeFromGError(error)) {}

  const char *code() const { return error_code.c_str(); }
};

// A failure that a new Secret Service session can fix.
//
// libsecret encrypts each secret with a key that the client and the service
// derive from a Diffie-Hellman exchange when the session opens. KWallet's
// ksecretd before KDE Frameworks 6.25 gets the exchange wrong for some keys
// (KDE bug 514194, fixed by kwallet commit 307db626):
//
// - When the shared secret starts with a zero byte, ksecretd derives a
//   different key. A lookup then returns NULL without an error: libsecret
//   cannot decrypt the value, and drops it. A store fails with "Can't find
//   session", because ksecretd cannot decrypt the secret.
// - When the client's public key starts with a zero byte, libsecret sends
//   127 bytes, and ksecretd refuses to open the session: "Client public key
//   size is invalid".
//
// Each happens for about 1 session in 256. libsecret keeps one session per
// process, so without a new session every read and write in the process
// fails. See retryOnBadSession.
class BadSessionError : public LibsecretError {
public:
  using LibsecretError::LibsecretError;
};

// Whether a libsecret error can come from a bad session (BadSessionError).
// ksecretd answers with InvalidArgs (session refused), InvalidObjectPath
// ("Can't find session", from CreateItem), or UnknownObject ("Can't find
// session", from GetSecret). GDBus has no code for InvalidObjectPath, so it
// arrives as G_IO_ERROR_DBUS_ERROR. Retrying any of these is safe: a store
// replaces the item, and the service rejected the call before it changed
// anything.
inline bool isBadSessionError(const GError *error) {
  return g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_INVALID_ARGS) ||
         g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_OBJECT) ||
         g_error_matches(error, G_IO_ERROR, G_IO_ERROR_DBUS_ERROR);
}

[[noreturn]] inline void throwSecretError(const char *context,
                                          const GError *error) {
  if (isBadSessionError(error)) {
    throw BadSessionError(context, error);
  }
  throw LibsecretError(context, error);
}

// Attempts per operation. A session is bad about 1 time in 128, so three
// bad sessions in a row are about 1 in 2 million.
inline constexpr int kSessionAttempts = 3;

// Runs op. After a BadSessionError, calls reconnect (which drops the
// session) and runs op again, up to `attempts` times in all. Then it throws
// the last error as a LibsecretError, so that an outer retry does not
// multiply the attempts. The session is dropped then too: the app's next
// call (for example "Try again") gets a new one.
template <typename Op, typename Reconnect>
auto retryOnBadSession(Op op, Reconnect reconnect,
                       int attempts = kSessionAttempts) -> decltype(op()) {
  for (int attempt = 1;; ++attempt) {
    try {
      return op();
    } catch (const BadSessionError &e) {
      reconnect();
      if (attempt >= attempts) {
        throw LibsecretError(e.code(), e.what());
      }
      g_message("flutter_secure_storage: %s; retrying with a new Secret "
                "Service session (attempt %d of %d)",
                e.what(), attempt + 1, attempts);
    }
  }
}

class SecretStorage {
  FHashTable m_attributes;
  std::string label;
  SecretSchema the_schema;

public:
  const char *getLabel() { return label.c_str(); }
  const char *getSchemaName() { return the_schema.name; }

  // Reassigning label can move its buffer, which would leave the_schema.name
  // (captured once in the constructor) dangling. Re-point it at the live one.
  void setLabel(const char *label) {
    this->label = label;
    the_schema.name = this->label.c_str();
  }

  SecretStorage(const char *_label = "default") : label(_label) {
    the_schema = {label.c_str(),
                  SECRET_SCHEMA_NONE,
                  {
                      {"account", SECRET_SCHEMA_ATTRIBUTE_STRING},
                  }};
  }

  void addAttribute(const char *key, const char *value) {
    m_attributes.insert(key, value);
  }

  bool addItem(const char *key, const char *value) {
    return withSessionRetry([&] {
      bool found = false;
      nlohmann::json root = readOnce(&found);
      root[key] = value;
      return storeOnce(root, /*verify=*/!found);
    });
  }

  std::string getItem(const char *key) {
    std::string result;
    nlohmann::json root = readFromKeyring();
    nlohmann::json value = root[key];
    if(value.is_string()){
      result = value.get<std::string>();
      return result;
    }
    return "";
  }

  void deleteItem(const char *key) {
    withSessionRetry([&] {
      nlohmann::json root = readOnce();
      if (!root.is_object() || !root.contains(key)) {
        return;
      }
      root.erase(key);
      storeOnce(root, /*verify=*/false);
    });
  }

  bool deleteKeyring() {
    return withSessionRetry([&] {
      if (!warmupKeyring()) {
        return true;
      }
      return storeOnce(nlohmann::json::object(), /*verify=*/false);
    });
  }

  bool storeToKeyring(nlohmann::json value) {
    return withSessionRetry(
        [&] { return storeOnce(value, /*verify=*/false); });
  }

  nlohmann::json readFromKeyring() {
    return withSessionRetry([&] { return readOnce(); });
  }

private:
  // Retries op with a new session after a BadSessionError.
  template <typename Op> static auto withSessionRetry(Op op) -> decltype(op()) {
    // Drops libsecret's default service and its session, also the one that
    // the Simple API (secret_password_*) uses. The next call opens a new one.
    return retryOnBadSession(op, [] { secret_service_disconnect(); });
  }

  // verify: read the value back after storing it. Use it when the store
  // creates the item. When ksecretd's key is wrong but the secret still
  // decrypts with valid padding (1 bad session in 256), ksecretd stores
  // garbage. Over an existing item the read before the store finds the bad
  // session first. Not for every store: with matching items in other
  // collections, the lookup can return another item than the one stored.
  bool storeOnce(const nlohmann::json &value, bool verify) {
    failIfUnlockDeclined();
    const std::string output = value.dump();
    g_autoptr(GError) err = nullptr;
    bool result = secret_password_storev_sync(
        &the_schema, m_attributes.getGHashTable(), nullptr, label.c_str(),
        output.c_str(), nullptr, &err);

    if (err) {
      noteUnlockDeclined(err);
      throwSecretError("secret_password_storev_sync", err);
    }

    // The file backend has no session to go wrong.
    if (verify && !shouldSkipKeyringWarmup()) {
      g_autoptr(GError) readErr = nullptr;
      secret_autofree gchar *stored = secret_password_lookupv_sync(
          &the_schema, m_attributes.getGHashTable(), nullptr, &readErr);
      if (readErr) {
        noteUnlockDeclined(readErr);
        throwSecretError("secret_password_lookupv_sync", readErr);
      }
      if (stored == nullptr || output != stored) {
        throw BadSessionError(
            "SecretUnreadable",
            "The stored value does not read back the same: the Secret "
            "Service session is bad (KDE bug 514194)");
      }
    }

    return result;
  }

  // found: set to whether an item for this app exists under the current
  // schema.
  nlohmann::json readOnce(bool *found = nullptr) {
    nlohmann::json value = nlohmann::json::object();
    bool haveItem = false;

    if (warmupKeyring()) {
      failIfUnlockDeclined();
      g_autoptr(GError) err = nullptr;
      secret_autofree gchar *result = secret_password_lookupv_sync(
          &the_schema, m_attributes.getGHashTable(), nullptr, &err);

      if (err) {
        noteUnlockDeclined(err);
        throwSecretError("secret_password_lookupv_sync", err);
      }
      if (result != NULL) {
        haveItem = true;
        if (strcmp(result, "") != 0) {
          try {
            value = nlohmann::json::parse(result);
          } catch (const nlohmann::json::parse_error &) {
            // libsecret does not check text/plain values: a secret that
            // decrypted with the wrong key can come back as garbage.
            throw BadSessionError(
                "SecretUnreadable",
                "The stored value is not JSON: the Secret Service session "
                "may be bad (KDE bug 514194)");
          }
        }
      } else if (!shouldSkipKeyringWarmup()) {
        // NULL is also what an item that did not decrypt looks like. Never
        // report that as "no data": a write would then store over it.
        failIfItemNotRead();
      }
    }
    // warmupKeyring() returning false (no default collection, nothing
    // matching this schema) looks just like a fresh profile, so check for
    // legacy data below in that case too, not just on an empty lookup.

    // Nothing under this schema yet: check for data left behind under an
    // older, incorrect schema value and bring it forward. Once anything has
    // been written under the current schema this is skipped for good.
    if (value.empty()) {
      migrateLegacySchemaData(value, /*createsItem=*/!haveItem);
    }

    if (found != nullptr) {
      *found = haveItem;
    }
    return value;
  }

  // Called when the lookup returned no value. Throws if an item for this app
  // is there anyway: BadSessionError for an unlocked item (its secret did not
  // decrypt), KeyringLocked for a locked one (the lookup could not unlock
  // it). Without an item, this is a fresh profile.
  void failIfItemNotRead() {
    g_autoptr(GError) err = nullptr;
    // No session needed: a search sends no secrets.
    SecretService *service =
        secret_service_get_sync(SECRET_SERVICE_NONE, nullptr, &err);
    if (!service) {
      throwSecretError("secret_service_get_sync", err);
    }
    GList *items = secret_service_search_sync(
        service, &the_schema, m_attributes.getGHashTable(), SECRET_SEARCH_ALL,
        nullptr, &err);
    g_object_unref(service);
    if (err) {
      throwSecretError("secret_service_search_sync", err);
    }
    bool unlocked = false;
    bool locked = false;
    for (GList *l = items; l != nullptr; l = l->next) {
      if (secret_item_get_locked(SECRET_ITEM(l->data))) {
        locked = true;
      } else {
        unlocked = true;
      }
    }
    if (items) {
      g_list_free_full(items, g_object_unref);
    }
    if (unlocked) {
      throw BadSessionError(
          "SecretUnreadable",
          "The keyring has an item for this app, but its value did not "
          "decrypt: the Secret Service session is bad (KDE bug 514194)");
    }
    if (locked) {
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }
  }

  // Older builds could end up storing items under a bogus xdg:schema value
  // instead of the intended "<application id>/FlutterSecureStorage". That
  // value depended on std::string's internal layout, so there's no safe way
  // to reconstruct it; instead this searches by the "account" attribute
  // alone (schema = nullptr skips libsecret's xdg:schema matching entirely,
  // see secret_service_search_sync) and pulls forward any match whose
  // xdg:schema isn't already the current one.
  //
  // Best-effort only: every failure path here just returns without
  // migrating rather than throwing, so a problem reaching legacy data never
  // breaks the read that triggered this.
  //
  // One exception: an unlocked legacy item whose secret did not load means
  // a bad session (BadSessionError), not a missing item. Skipping it would
  // let the next write store under the current schema without its data,
  // and after that this migration never runs again.
  void migrateLegacySchemaData(nlohmann::json &current, bool createsItem) {
    // Legacy items were written by the Simple API, so they are in the store
    // that it uses. With the file backend, that store is not the Secret
    // Service.
    if (shouldSkipKeyringWarmup()) {
      return;
    }

    g_autoptr(GError) err = nullptr;
    SecretService *service =
        secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, nullptr, &err);
    if (!service) {
      return;
    }

    GList *items = secret_service_search_sync(
        service, /*schema=*/nullptr, m_attributes.getGHashTable(),
        static_cast<SecretSearchFlags>(SECRET_SEARCH_ALL |
                                       SECRET_SEARCH_LOAD_SECRETS),
        nullptr, &err);
    g_object_unref(service);
    if (err) {
      return;
    }

    bool changed = false;
    for (GList *l = items; l != nullptr; l = l->next) {
      SecretItem *item = SECRET_ITEM(l->data);

      g_autoptr(GHashTable) item_attributes = secret_item_get_attributes(item);
      const char *item_schema = item_attributes == nullptr
          ? nullptr
          : static_cast<const char *>(
                g_hash_table_lookup(item_attributes, "xdg:schema"));
      if (item_schema != nullptr && strcmp(item_schema, the_schema.name) == 0) {
        continue;  // already under the current schema
      }

      SecretValue *secret_value = secret_item_get_secret(item);
      if (secret_value == nullptr) {
        if (!secret_item_get_locked(item)) {
          g_list_free_full(items, g_object_unref);
          throw BadSessionError(
              "SecretUnreadable",
              "A legacy item for this app did not decrypt: the Secret "
              "Service session is bad (KDE bug 514194)");
        }
        continue;  // locked
      }
      const gchar *raw = secret_value_get_text(secret_value);
      if (raw != nullptr && raw[0] != '\0') {
        try {
          nlohmann::json legacy = nlohmann::json::parse(raw);
          if (legacy.is_object()) {
            for (auto &entry : legacy.items()) {
              if (!current.contains(entry.key())) {
                current[entry.key()] = entry.value();
                changed = true;
              }
            }
          }
        } catch (const nlohmann::json::parse_error &) {
          // Not our JSON blob; leave it alone.
        }
      }
      secret_value_unref(secret_value);
    }
    if (items) {
      g_list_free_full(items, g_object_unref);
    }

    // Legacy items are left in place: this only copies data forward, it
    // never deletes, so a partial or repeated migration can't lose data.
    if (changed) {
      storeOnce(current, /*verify=*/createsItem);
    }
  }

  // Ensures the default keyring is accessible and distinguishes a locked
  // collection from other storage errors. A missing default collection is
  // the normal state of a fresh profile, not a locked keyring. Do not load
  // all collections here: some Secret Service backends fail when an
  // unrelated stale item exists in another collection.
  //
  // Skipped when libsecret's Simple API is on the portal file backend (see
  // shouldSkipKeyringWarmup): that backend has no collections to alias or lock,
  // so the guards below don't apply, and secret_password_lookupv_sync /
  // storev_sync still surface a locked backing store as KeyringLocked.
  //
  // With a locked collection this blocks until the user answers the unlock
  // dialog, so it, and every public method that calls it, must not run on the
  // GTK thread. The plugin runs them on its worker thread.
  bool warmupKeyring() {
    if (shouldSkipKeyringWarmup()) {
      return true;
    }

    g_autoptr(GError) err = nullptr;

    SecretService *service = secret_service_get_sync(
        SECRET_SERVICE_OPEN_SESSION, nullptr, &err);

    if (!service) {
      throwSecretError("secret_service_get_sync", err);
    }

    SecretCollection *collection = secret_collection_for_alias_sync(
        service, SECRET_COLLECTION_DEFAULT, SECRET_COLLECTION_NONE, nullptr, &err);

    if (!collection) {
      const bool missingDefaultCollection = err == nullptr;
      if (missingDefaultCollection) {
        g_autoptr(GError) searchError = nullptr;
        GList *matchingItems = secret_service_search_sync(
            service, &the_schema, m_attributes.getGHashTable(),
            SECRET_SEARCH_NONE, nullptr, &searchError);
        const bool hasMatchingItems = matchingItems != nullptr;
        if (matchingItems) {
          g_list_free_full(matchingItems, g_object_unref);
        }
        g_object_unref(service);

        // With no alias and no matching item this is a fresh profile. If data
        // exists elsewhere, fail closed before a write can create a second
        // default collection and orphan the original item.
        if (searchError) {
          throw LibsecretError("secret_service_search_sync", searchError);
        }
        if (hasMatchingItems) {
          throw LibsecretError("KeyringLocked", "KeyringLocked");
        }
        return false;
      }
      g_object_unref(service);
      throw LibsecretError("secret_collection_for_alias_sync", err);
    }

    if (!secret_collection_get_locked(collection)) {
      g_object_unref(collection);
      g_object_unref(service);
      return true;
    }

    // Ask the user at most once per process. Without this, every later
    // read or write (sign-in session, database key, ...) shows the unlock
    // dialog again right after the user cancelled it. A collection unlocked
    // some other way passes the check above and works normally.
    if (unlockDeclined()) {
      g_object_unref(collection);
      g_object_unref(service);
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }

    GList *to_unlock = g_list_append(nullptr, collection);
    GList *unlocked_out = nullptr;
    gint n = secret_service_unlock_sync(service, to_unlock, nullptr, &unlocked_out, nullptr);
    g_list_free(to_unlock);
    if (unlocked_out) {
      g_list_free_full(unlocked_out, g_object_unref);
    }
    const bool still_locked = n > 0 && collectionLockedNow(collection);
    g_object_unref(collection);
    g_object_unref(service);

    if (!unlockAnswerUnlocked(n, still_locked)) {
      unlockDeclined() = true;
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }

    return true;
  }

public:
  // Whether an Unlock call unlocked the collection. `count` is what
  // secret_service_unlock_sync returned: the number of paths the service
  // answered with, or -1 on an error. KWallet answers a cancelled prompt
  // with the path "/", so the count is 1 although nothing was unlocked.
  // `stillLocked` is the collection's Locked property, read afterwards.
  // Without this check the next lookup asked to unlock the item, a second
  // prompt (TEL-3230).
  static bool unlockAnswerUnlocked(gint count, bool stillLocked) {
    return count > 0 && !stillLocked;
  }

  // Whether a lookup or store failed because the user cancelled an unlock
  // prompt. In a Snap or Flatpak (Secret portal), libsecret reports "user
  // interaction cancelled" or "user interaction failed". KWallet answers a
  // cancelled item unlock with the path "/", and libsecret then fails to
  // load it: "Can't find item at path /".
  static bool isCancelledUnlockMessage(const char *message) {
    if (message == nullptr) {
      return false;
    }
    return strstr(message, "user interaction") != nullptr ||
           g_str_has_suffix(message, " path /");
  }

private:
  // The collection's Locked property as the service reports it now. libsecret
  // updates its cached copy only for the paths the service answered with, so
  // the cache cannot tell a cancelled prompt from an unlock that was answered
  // with another path for the same collection. On an error, report locked.
  static bool collectionLockedNow(SecretCollection *collection) {
    GDBusProxy *proxy = G_DBUS_PROXY(collection);
    g_autoptr(GError) err = nullptr;
    g_autoptr(GVariant) reply = g_dbus_connection_call_sync(
        g_dbus_proxy_get_connection(proxy), g_dbus_proxy_get_name(proxy),
        g_dbus_proxy_get_object_path(proxy), "org.freedesktop.DBus.Properties",
        "Get",
        g_variant_new("(ss)", "org.freedesktop.Secret.Collection", "Locked"),
        G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, -1, nullptr, &err);
    if (reply == nullptr) {
      return true;
    }
    g_autoptr(GVariant) locked = nullptr;
    g_variant_get(reply, "(v)", &locked);
    return !g_variant_is_of_type(locked, G_VARIANT_TYPE_BOOLEAN) ||
           g_variant_get_boolean(locked);
  }

  // Shared by every SecretStorage in the process. The plugin uses it from one
  // worker thread at a time; atomic so that other callers are safe too.
  static std::atomic<bool> &unlockDeclined() {
    static std::atomic<bool> declined(false);
    return declined;
  }

  // A lookup or store can show an unlock prompt of its own: through the
  // Secret portal (Snap, Flatpak), or for a locked item. When the user
  // cancels it, libsecret would ask again on the next call. Treat that like
  // a refused collection unlock: remember it, report KeyringLocked.
  static void noteUnlockDeclined(GError *err) {
    if (err != nullptr && isCancelledUnlockMessage(err->message)) {
      unlockDeclined() = true;
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }
  }

  static void failIfUnlockDeclined() {
    if (unlockDeclined()) {
      throw LibsecretError("KeyringLocked", "KeyringLocked");
    }
  }
};
