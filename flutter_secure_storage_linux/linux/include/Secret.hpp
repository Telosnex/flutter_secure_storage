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
    nlohmann::json root = readFromKeyring();
    root[key] = value;
    return storeToKeyring(root);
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
    nlohmann::json root = readFromKeyring();
    if (!root.is_object() || !root.contains(key)) {
      return;
    }
    root.erase(key);
    storeToKeyring(root);
  }

  bool deleteKeyring() {
    if (!warmupKeyring()) {
      return true;
    }
    return this->storeToKeyring(nlohmann::json::object());
  }

  bool storeToKeyring(nlohmann::json value) {
    failIfUnlockDeclined();
    const std::string output = value.dump();
    g_autoptr(GError) err = nullptr;
    bool result = secret_password_storev_sync(
        &the_schema, m_attributes.getGHashTable(), nullptr, label.c_str(),
        output.c_str(), nullptr, &err);

    if (err) {
      noteUnlockDeclined(err);
      throw LibsecretError("secret_password_storev_sync", err);
    }

    return result;
  }

  nlohmann::json readFromKeyring() {
    nlohmann::json value = nlohmann::json::object();

    if (warmupKeyring()) {
      failIfUnlockDeclined();
      g_autoptr(GError) err = nullptr;
      secret_autofree gchar *result = secret_password_lookupv_sync(
          &the_schema, m_attributes.getGHashTable(), nullptr, &err);

      if (err) {
        noteUnlockDeclined(err);
        throw LibsecretError("secret_password_lookupv_sync", err);
      }
      if(result != NULL && strcmp(result, "") != 0){
        value = nlohmann::json::parse(result);
      }
    }
    // warmupKeyring() returning false (no default collection, nothing
    // matching this schema) looks just like a fresh profile, so check for
    // legacy data below in that case too, not just on an empty lookup.

    // Nothing under this schema yet: check for data left behind under an
    // older, incorrect schema value and bring it forward. Once anything has
    // been written under the current schema this is skipped for good.
    if (value.empty()) {
      migrateLegacySchemaData(value);
    }

    return value;
  }

private:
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
  void migrateLegacySchemaData(nlohmann::json &current) {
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
        continue;  // locked, or the search above couldn't load it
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
      storeToKeyring(current);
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
      throw LibsecretError("secret_service_get_sync", err);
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
