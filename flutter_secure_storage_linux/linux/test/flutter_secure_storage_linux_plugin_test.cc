#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdlib>
#include <functional>
#include <memory>
#include <string>

#include "include/Secret.hpp"

namespace flutter_secure_storage_linux {
namespace test {

class SecretStorageTest : public ::testing::Test {
 protected:
  void SetUp() override {
    storage_ = std::make_unique<SecretStorage>("fss_native_test");
    storage_->addAttribute("account", "fss_native_test.secureStorage");
    storage_->deleteKeyring();
  }

  void TearDown() override { storage_->deleteKeyring(); }

  std::unique_ptr<SecretStorage> storage_;
};

// Validates that a string contains only valid UTF-8 sequences.
static bool isValidUtf8(const std::string& s) {
  const unsigned char* bytes = reinterpret_cast<const unsigned char*>(s.data());
  size_t i = 0;
  while (i < s.size()) {
    unsigned char c = bytes[i];
    int trailing = 0;
    if (c <= 0x7F) {
      ++i;
      continue;
    } else if ((c & 0xE0) == 0xC0) {
      trailing = 1;
    } else if ((c & 0xF0) == 0xE0) {
      trailing = 2;
    } else if ((c & 0xF8) == 0xF0) {
      trailing = 3;
    } else {
      return false;
    }
    ++i;
    for (int t = 0; t < trailing; ++t, ++i) {
      if (i >= s.size() || (bytes[i] & 0xC0) != 0x80) return false;
    }
  }
  return true;
}

TEST_F(SecretStorageTest, WriteAndReadRoundTrip) {
  ASSERT_TRUE(storage_->addItem("key1", "value1"));
  EXPECT_EQ(storage_->getItem("key1"), "value1");
}

TEST_F(SecretStorageTest, ReadMissingKeyReturnsEmpty) {
  EXPECT_EQ(storage_->getItem("nonexistent"), "");
}

TEST_F(SecretStorageTest, OverwriteReturnsNewValue) {
  storage_->addItem("k", "first");
  storage_->addItem("k", "second");
  EXPECT_EQ(storage_->getItem("k"), "second");
}

TEST_F(SecretStorageTest, ContainsKeyTrueAfterWrite) {
  storage_->addItem("k", "v");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_TRUE(data.contains("k"));
}

TEST_F(SecretStorageTest, ContainsKeyFalseForMissing) {
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.contains("nonexistent"));
}

TEST_F(SecretStorageTest, DeleteRemovesKey) {
  storage_->addItem("k", "v");
  storage_->deleteItem("k");
  EXPECT_EQ(storage_->getItem("k"), "");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.contains("k"));
}

TEST_F(SecretStorageTest, DeleteNonexistentIsNoOp) {
  EXPECT_NO_THROW(storage_->deleteItem("never_written"));
}

TEST_F(SecretStorageTest, DeleteAllClearsStorage) {
  storage_->addItem("a", "1");
  storage_->addItem("b", "2");
  storage_->deleteKeyring();
  EXPECT_EQ(storage_->getItem("a"), "");
  EXPECT_EQ(storage_->getItem("b"), "");
}

TEST_F(SecretStorageTest, ReadAllReturnsAllEntries) {
  storage_->addItem("k1", "v1");
  storage_->addItem("k2", "v2");
  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_EQ(data["k1"], "v1");
  EXPECT_EQ(data["k2"], "v2");
}

// deleteKeyring() must persist "{}" not "null". Storing "null" causes
// readFromKeyring() to return a null JSON value, which is undefined to
// iterate and inconsistent across nlohmann versions.
TEST_F(SecretStorageTest, DeleteKeyringStoresEmptyObjectNotNull) {
  storage_->addItem("k", "v");
  storage_->deleteKeyring();

  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_FALSE(data.is_null()) << "got: " << data.dump();
  EXPECT_TRUE(data.is_object());
  EXPECT_EQ(data.size(), 0u);
}

TEST_F(SecretStorageTest, IteratingItemsAfterDeleteKeyringIsEmptyAndSafe) {
  storage_->addItem("k", "v");
  storage_->deleteKeyring();

  nlohmann::json data = storage_->readFromKeyring();
  int count = 0;
  ASSERT_NO_THROW({
    for (const auto& item : data.items()) {
      (void)item;
      ++count;
    }
  });
  EXPECT_EQ(count, 0);
}

TEST_F(SecretStorageTest, WriteAndReadAfterDeleteKeyringIsCorrect) {
  storage_->addItem("before", "old");
  storage_->deleteKeyring();

  ASSERT_TRUE(storage_->addItem("after", "new"));
  EXPECT_EQ(storage_->getItem("after"), "new");
  EXPECT_EQ(storage_->getItem("before"), "");

  nlohmann::json data = storage_->readFromKeyring();
  EXPECT_TRUE(data.is_object());
  EXPECT_EQ(data.size(), 1u) << "got: " << data.dump();
}

TEST_F(SecretStorageTest, StoredValuesAreValidUtf8) {
  const std::string key = "utf8_key";
  const std::string value = "valid-utf8-\xC3\xA9-value";
  storage_->addItem(key.c_str(), value.c_str());

  const std::string result = storage_->getItem(key.c_str());
  EXPECT_EQ(result, value);
  EXPECT_TRUE(isValidUtf8(result));
  EXPECT_TRUE(isValidUtf8(key));
}

// Provides a path that exists (stand-in for /.flatpak-info) and one that does
// not, without depending on platform-specific files.
class ShouldSkipKeyringWarmupTest : public ::testing::Test {
 protected:
  void SetUp() override {
    char tmpl[] = "/tmp/fss_flatpak_info_XXXXXX";
    int fd = mkstemp(tmpl);
    ASSERT_NE(fd, -1);
    close(fd);
    existing_path_ = tmpl;
  }

  void TearDown() override { unlink(existing_path_.c_str()); }

  std::string existing_path_;
  static constexpr const char* kMissingPath = "/nonexistent/.flatpak-info";
};

TEST_F(ShouldSkipKeyringWarmupTest, NotSandboxedRunsWarmup) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, nullptr, false));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, nullptr, true));
}

TEST_F(ShouldSkipKeyringWarmupTest, SandboxedWithPortalSkips) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr, nullptr,
                                      true));
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", nullptr, true));
}

// libsecret treats a set but empty SNAP_NAME as a Snap.
TEST_F(ShouldSkipKeyringWarmupTest, EmptySnapNameIsSandboxed) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, "", nullptr, true));
}

TEST_F(ShouldSkipKeyringWarmupTest, SandboxedWithoutPortalRunsWarmup) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr,
                                       nullptr, false));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", nullptr, false));
}

// In a sandbox with the portal, libsecret ignores SECRET_BACKEND.
TEST_F(ShouldSkipKeyringWarmupTest, SandboxedWithPortalIgnoresSecretBackend) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", "service", true));
  EXPECT_TRUE(shouldSkipKeyringWarmup(existing_path_.c_str(), nullptr,
                                      "service", true));
}

TEST_F(ShouldSkipKeyringWarmupTest, SecretBackendFileSkips) {
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, nullptr, "file", false));
  EXPECT_TRUE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", "file", false));
}

TEST_F(ShouldSkipKeyringWarmupTest, OtherSecretBackendRunsWarmup) {
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, "service", true));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, nullptr, "something-else",
                                       true));
  EXPECT_FALSE(shouldSkipKeyringWarmup(kMissingPath, "my-snap", "service",
                                       false));
}

// KWallet answers a cancelled unlock prompt with the path "/": one path
// back, but the collection is still locked (TEL-3230).
TEST(UnlockAnswerTest, CountedPathWithCollectionStillLockedIsDeclined) {
  EXPECT_FALSE(SecretStorage::unlockAnswerUnlocked(1, true));
}

TEST(UnlockAnswerTest, NoPathOrErrorIsDeclined) {
  EXPECT_FALSE(SecretStorage::unlockAnswerUnlocked(0, true));
  EXPECT_FALSE(SecretStorage::unlockAnswerUnlocked(0, false));
  EXPECT_FALSE(SecretStorage::unlockAnswerUnlocked(-1, false));
}

TEST(UnlockAnswerTest, UnlockedCollectionIsAccepted) {
  EXPECT_TRUE(SecretStorage::unlockAnswerUnlocked(1, false));
}

TEST(CancelledUnlockMessageTest, RecognizesCancelledPrompts) {
  EXPECT_TRUE(SecretStorage::isCancelledUnlockMessage(
      "secret_password_lookupv_sync: Can't find item at path /"));
  EXPECT_TRUE(SecretStorage::isCancelledUnlockMessage(
      "secret_password_lookupv_sync: user interaction cancelled"));
  EXPECT_TRUE(SecretStorage::isCancelledUnlockMessage("user interaction failed"));
}

TEST(CancelledUnlockMessageTest, OtherErrorsAreNotCancelledPrompts) {
  EXPECT_FALSE(SecretStorage::isCancelledUnlockMessage(nullptr));
  EXPECT_FALSE(SecretStorage::isCancelledUnlockMessage(""));
  EXPECT_FALSE(SecretStorage::isCancelledUnlockMessage(
      "Can't find item at path /org/freedesktop/secrets/collection/login/1"));
  EXPECT_FALSE(SecretStorage::isCancelledUnlockMessage(
      "The name org.freedesktop.secrets was not provided by any .service files"));
}

// setLabel() used to leave the_schema.name pointing at label's old buffer.
// A short initial label fits small-string optimization; relabeling to
// something long enough to force a heap allocation used to leave the
// schema name dangling/stale instead of tracking the new value.
TEST(SecretStorageSchemaNameTest, SchemaNameTracksLabelAfterRelabel) {
  SecretStorage storage("x");
  const std::string long_label(
      "com.example.somewhat_long_application_id/FlutterSecureStorage");

  storage.setLabel(long_label.c_str());

  EXPECT_STREQ(storage.getSchemaName(), long_label.c_str());
  EXPECT_STREQ(storage.getSchemaName(), storage.getLabel());
}

// `legacy_` and `current_` share the same "account" attribute but use
// different schema names/labels, standing in for an old item stored under
// a stale schema value versus the current, correct one.
class SchemaMigrationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    // The migration reads the Secret Service. With the file backend it does
    // not run, and that backend does not keep items with different schema
    // names apart.
    if (shouldSkipKeyringWarmup()) {
      GTEST_SKIP() << "legacy schema migration needs the Secret Service backend";
    }
    legacy_ = std::make_unique<SecretStorage>("fss_migration_test.legacy_schema");
    legacy_->addAttribute("account", "fss_migration_test.secureStorage");
    legacy_->deleteKeyring();

    current_ = std::make_unique<SecretStorage>("fss_migration_test.current_schema");
    current_->addAttribute("account", "fss_migration_test.secureStorage");
    current_->deleteKeyring();
  }

  void TearDown() override {
    if (legacy_) legacy_->deleteKeyring();
    if (current_) current_->deleteKeyring();
  }

  std::unique_ptr<SecretStorage> legacy_;
  std::unique_ptr<SecretStorage> current_;
};

TEST_F(SchemaMigrationTest, LegacyDataUnderDifferentSchemaIsPulledForward) {
  ASSERT_TRUE(legacy_->addItem("legacy_key", "legacy_value"));

  EXPECT_EQ(current_->getItem("legacy_key"), "legacy_value");

  // Copied forward, not moved: the legacy item is left in place.
  EXPECT_EQ(legacy_->getItem("legacy_key"), "legacy_value");
}

TEST_F(SchemaMigrationTest, SkipsMigrationOnceCurrentSchemaHasAnyData) {
  ASSERT_TRUE(current_->addItem("unrelated", "value"));
  ASSERT_TRUE(legacy_->addItem("legacy_only_key", "legacy_value"));

  // Migration only runs while the current schema is still completely empty;
  // once it holds anything, later legacy writes must not appear in it.
  EXPECT_EQ(current_->getItem("legacy_only_key"), "");
}

TEST_F(SchemaMigrationTest, NoLegacyDataIsNoOp) {
  EXPECT_EQ(current_->getItem("missing"), "");
}

// KDE bug 514194: ksecretd before KDE Frameworks 6.25 sometimes derives a
// different session key from libsecret's, or refuses libsecret's key.
TEST(BadSessionErrorTest, RecognizesKsecretdSessionErrors) {
  g_autoptr(GError) invalidArgs = g_error_new_literal(
      G_DBUS_ERROR, G_DBUS_ERROR_INVALID_ARGS,
      "Client public key size is invalid");
  g_autoptr(GError) unknownObject = g_error_new_literal(
      G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_OBJECT, "Can't find session /s/1");
  // org.freedesktop.DBus.Error.InvalidObjectPath has no GDBus code.
  g_autoptr(GError) invalidPath = g_error_new_literal(
      G_IO_ERROR, G_IO_ERROR_DBUS_ERROR, "Can't find session /s/1");
  EXPECT_TRUE(isBadSessionError(invalidArgs));
  EXPECT_TRUE(isBadSessionError(unknownObject));
  EXPECT_TRUE(isBadSessionError(invalidPath));
}

TEST(BadSessionErrorTest, OtherErrorsAreNotSessionErrors) {
  g_autoptr(GError) locked = g_error_new_literal(
      SECRET_ERROR, SECRET_ERROR_IS_LOCKED, "Cannot get secret of a locked object");
  g_autoptr(GError) noService = g_error_new_literal(
      G_DBUS_ERROR, G_DBUS_ERROR_SERVICE_UNKNOWN,
      "The name org.freedesktop.secrets was not provided by any .service files");
  g_autoptr(GError) timeout =
      g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "Timeout");
  EXPECT_FALSE(isBadSessionError(nullptr));
  EXPECT_FALSE(isBadSessionError(locked));
  EXPECT_FALSE(isBadSessionError(noService));
  EXPECT_FALSE(isBadSessionError(timeout));
}

TEST(RetryOnBadSessionTest, RetriesWithANewSession) {
  int runs = 0;
  int reconnects = 0;
  const int result = retryOnBadSession(
      [&] {
        if (++runs < 3) {
          throw BadSessionError("SecretUnreadable", "bad session");
        }
        return 42;
      },
      [&] { ++reconnects; });
  EXPECT_EQ(result, 42);
  EXPECT_EQ(runs, 3);
  EXPECT_EQ(reconnects, 2);
}

TEST(RetryOnBadSessionTest, GivesUpAfterThreeAttempts) {
  int runs = 0;
  int reconnects = 0;
  try {
    retryOnBadSession(
        [&] {
          ++runs;
          throw BadSessionError("SecretUnreadable", "bad session");
        },
        [&] { ++reconnects; });
    FAIL() << "expected an exception";
  } catch (const BadSessionError &) {
    FAIL() << "an outer retry would run it again";
  } catch (const LibsecretError &e) {
    EXPECT_STREQ(e.code(), "SecretUnreadable");
    EXPECT_STREQ(e.what(), "bad session");
  }
  EXPECT_EQ(runs, kSessionAttempts);
  // The last reconnect gives the app's next call a new session.
  EXPECT_EQ(reconnects, kSessionAttempts);
}

TEST(RetryOnBadSessionTest, OtherErrorsAreNotRetried) {
  int runs = 0;
  int reconnects = 0;
  EXPECT_THROW(retryOnBadSession(
                   [&] {
                     ++runs;
                     throw LibsecretError("KeyringLocked", "KeyringLocked");
                   },
                   [&] { ++reconnects; }),
               LibsecretError);
  EXPECT_EQ(runs, 1);
  EXPECT_EQ(reconnects, 0);
}

TEST_F(SecretStorageTest, WorksAfterTheSessionIsDropped) {
  ASSERT_TRUE(storage_->addItem("k", "v"));
  secret_service_disconnect();
  EXPECT_EQ(storage_->getItem("k"), "v");
  ASSERT_TRUE(storage_->addItem("k2", "v2"));
  secret_service_disconnect();
  EXPECT_EQ(storage_->getItem("k"), "v");
  EXPECT_EQ(storage_->getItem("k2"), "v2");
}

// A value that did not decrypt (KDE bug 514194) comes back from the lookup
// as NULL, or as garbage when the padding happened to be valid. This stores
// bytes that are not JSON; gnome-keyring returns them as text, so these tests
// take the garbage path. The NULL path needs KWallet (the TEL-3278 stress
// check in the Telosnex repo).
class UnreadableItemTest : public SecretStorageTest {
 protected:
  void SetUp() override {
    if (shouldSkipKeyringWarmup()) {
      GTEST_SKIP() << "needs the Secret Service backend";
    }
    SecretStorageTest::SetUp();
    const SecretSchema schema = {
        storage_->getSchemaName(),
        SECRET_SCHEMA_NONE,
        {{"account", SECRET_SCHEMA_ATTRIBUTE_STRING}},
    };
    g_autoptr(GError) err = nullptr;
    g_autoptr(SecretService) service =
        secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, nullptr, &err);
    ASSERT_NE(service, nullptr) << err->message;
    g_autoptr(GHashTable) attributes =
        g_hash_table_new(g_str_hash, g_str_equal);
    g_hash_table_insert(attributes, (gpointer) "account",
                        (gpointer) "fss_native_test.secureStorage");
    g_autoptr(SecretValue) value =
        secret_value_new("\xff\xfe", 2, "application/octet-stream");
    ASSERT_TRUE(secret_service_store_sync(service, &schema, attributes,
                                          SECRET_COLLECTION_DEFAULT,
                                          storage_->getLabel(), value, nullptr,
                                          &err))
        << err->message;
  }

  void expectUnreadable(const std::function<void()> &op) {
    try {
      op();
      FAIL() << "expected SecretUnreadable";
    } catch (const LibsecretError &e) {
      EXPECT_STREQ(e.code(), "SecretUnreadable") << e.what();
    }
  }
};

TEST_F(UnreadableItemTest, ReadFailsInsteadOfReturningNoData) {
  expectUnreadable([&] { storage_->readFromKeyring(); });
  expectUnreadable([&] { storage_->getItem("k"); });
}

TEST_F(UnreadableItemTest, WriteDoesNotStoreOverIt) {
  expectUnreadable([&] { storage_->addItem("k", "v"); });
  expectUnreadable([&] { storage_->deleteItem("k"); });
}

// "Start fresh" in an app: deleteAll stores an empty object without reading.
TEST_F(UnreadableItemTest, DeleteAllReplacesIt) {
  ASSERT_TRUE(storage_->deleteKeyring());
  EXPECT_TRUE(storage_->readFromKeyring().empty());
  ASSERT_TRUE(storage_->addItem("k", "v"));
  EXPECT_EQ(storage_->getItem("k"), "v");
}

}  // namespace test
}  // namespace flutter_secure_storage_linux
