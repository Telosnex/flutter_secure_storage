import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage_platform_interface/flutter_secure_storage_platform_interface.dart';
import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';
import 'package:win32/win32.dart';

/// An extension on `Map<String, String>` to add support for specific
/// configuration options related to backward compatibility.
@visibleForTesting
extension OptionsExtension on Map<String, String> {
  /// Checks whether the `useBackwardCompatibility` flag is enabled in the map.
  ///
  /// Returns:
  /// - `true` if the value associated with the `useBackwardCompatibility` key
  ///   is not `'false'`.
  /// - `false` otherwise.
  bool get useBackwardCompatibility =>
      this['useBackwardCompatibility'] != 'false';
}

/// Serialises async critical sections without external dependencies.
///
/// Each [run] call waits for the previous one to finish (including error cases)
/// before starting the next, preventing concurrent read-modify-write races.
class _AsyncLock {
  Future<void> _last = Future.value();

  Future<T> run<T>(Future<T> Function() fn) {
    final next = _last.then((_) => fn());
    // Swallow errors so a failed operation does not poison future callers.
    _last = next.then<void>((_) {}, onError: (_) {});
    return next;
  }
}

/// The `FlutterSecureStorageWindows` class provides a Windows-specific
/// implementation of the `FlutterSecureStoragePlatform` interface.
///
/// This implementation uses a combination of a backward-compatible storage
/// mechanism and a platform-specific storage backend.
class FlutterSecureStorageWindows extends FlutterSecureStoragePlatform {
  /// Creates an instance of `FlutterSecureStorageWindows` with default
  /// configurations for both backward compatibility and platform-specific
  /// storage.
  FlutterSecureStorageWindows()
      : this._(
          MethodChannelFlutterSecureStorage(),
          DpapiJsonFileMapStorage(),
        );

  /// Internal constructor to initialize `FlutterSecureStorageWindows` with
  /// custom implementations for backward compatibility and platform-specific
  /// storage.
  ///
  /// Parameters:
  /// - [_backwardCompatible]: The storage mechanism used for backward
  ///   compatibility.
  /// - [_storage]: The platform-specific storage backend for Windows.
  FlutterSecureStorageWindows._(
    this._backwardCompatible,
    this._storage,
  );

  /// The storage implementation used for backward compatibility.
  final FlutterSecureStoragePlatform _backwardCompatible;

  /// The platform-specific storage implementation for Windows, using DPAPI.
  final MapStorage _storage;

  final _lock = _AsyncLock();

  /// Registers this plugin.
  static void registerWith() {
    FlutterSecureStoragePlatform.instance = FlutterSecureStorageWindows();
  }

  @override
  Future<bool> containsKey({
    required String key,
    required Map<String, String> options,
  }) =>
      _lock.run(() async {
        final map = await _storage.load(options);
        if (map.containsKey(key)) {
          return true;
        }

        if (options.useBackwardCompatibility) {
          return _backwardCompatible.containsKey(key: key, options: options);
        }

        return false;
      });

  @override
  Future<void> delete({
    required String key,
    required Map<String, String> options,
  }) =>
      _lock.run(() async {
        final map = await _storage.load(options);
        final initialSize = map.length;
        map.remove(key);
        if (map.length != initialSize) {
          await _storage.save(map, options);
        }

        if (options.useBackwardCompatibility) {
          await _backwardCompatible.delete(key: key, options: options);
        }
      });

  @override
  Future<void> deleteAll({required Map<String, String> options}) =>
      _lock.run(() async {
        await _storage.clear(options);

        if (options.useBackwardCompatibility) {
          await _backwardCompatible.deleteAll(options: options);
        }
      });

  @override
  Future<String?> read({
    required String key,
    required Map<String, String> options,
  }) =>
      _lock.run(() async {
        final map = await _storage.load(options);

        var result = map[key];
        if (options.useBackwardCompatibility) {
          if (result == null) {
            final compatible =
                await _backwardCompatible.read(key: key, options: options);
            if (compatible != null) {
              // Write back now, so the value should be retrieved from JSON file
              // next.
              result = map[key] = compatible;
              await _storage.save(map, options);
            }
          }

          // Clear old entry.
          await _backwardCompatible.delete(key: key, options: options);
        }

        return result;
      });

  @override
  Future<Map<String, String>> readAll({
    required Map<String, String> options,
  }) =>
      _lock.run(() async {
        final map = await _storage.load(options);
        if (!options.useBackwardCompatibility) {
          // Just return a map.
          return map;
        }

        final compatible = await _backwardCompatible.readAll(options: options);

        if (compatible.isEmpty) {
          return map;
        }

        for (final entry in compatible.entries) {
          map.putIfAbsent(entry.key, () => entry.value);
        }

        // Write back now, so the value should be retrieved from JSON file next.
        await _storage.save(map, options);

        // Clear old entries.
        await _backwardCompatible.deleteAll(options: options);

        return map;
      });

  @override
  Future<void> write({
    required String key,
    required String value,
    required Map<String, String> options,
  }) =>
      _lock.run(() async {
        final map = await _storage.load(options);
        map[key] = value;
        await _storage.save(map, options);

        if (options.useBackwardCompatibility) {
          // Clear old entry.
          await _backwardCompatible.delete(key: key, options: options);
        }
      });
}

/// Creates a custom instance of `FlutterSecureStorageWindows` for testing.
///
/// This factory function is annotated with `@visibleForTesting` to indicate
/// its intended use in testing scenarios. It allows specifying custom
/// implementations for backward compatibility and platform-specific storage.
///
/// Parameters:
/// - [backwardCompatible]: A custom implementation of
///   `FlutterSecureStoragePlatform` for backward-compatible storage behavior.
/// - [mapStorage]: A custom implementation of `MapStorage` for Windows secure
///   storage functionality.
///
/// Returns:
/// - An instance of `FlutterSecureStorageWindows` configured with the given
///   `backwardCompatible` and `mapStorage` implementations.
@visibleForTesting
FlutterSecureStorageWindows createFlutterSecureStorageWindows(
  FlutterSecureStoragePlatform backwardCompatible,
  MapStorage mapStorage,
) =>
    FlutterSecureStorageWindows._(backwardCompatible, mapStorage);

@visibleForTesting

/// An abstract class that defines the interface for map-based storage
/// implementations.
abstract class MapStorage {
  /// Loads a map of key-value pairs from the storage medium.
  ///
  /// Parameters:
  /// - [options]: A map of options to customize the load operation.
  FutureOr<Map<String, String>> load(Map<String, String> options);

  /// Saves a map of key-value pairs to the storage medium.
  ///
  /// Parameters:
  /// - [data]: A map containing the data to save.
  /// - [options]: A map of options to customize the save operation.
  FutureOr<void> save(Map<String, String> data, Map<String, String> options);

  /// Clears all key-value pairs from the storage medium.
  ///
  /// Parameters:
  /// - [options]: A map of options to customize the clear operation.
  FutureOr<void> clear(Map<String, String> options);
}

/// The file name used to store encrypted JSON data.
///
/// This constant is exposed for testing purposes.
@visibleForTesting
const String encryptedJsonFileName = 'flutter_secure_storage.dat';

/// A `MapStorage` implementation that uses DPAPI (Data Protection API) for
/// encryption and stores data in a JSON file on disk.
///
/// This implementation is specific to Windows platforms.
@visibleForTesting
class DpapiJsonFileMapStorage extends MapStorage {
  /// Creates an instance of `DpapiJsonFileMapStorage`.
  ///
  /// [localDirectory] and [roamingDirectory] are for tests; they default to
  /// path_provider's cache folder (Local AppData) and support folder
  /// (Roaming AppData).
  DpapiJsonFileMapStorage({
    Future<Directory> Function()? localDirectory,
    Future<Directory> Function()? roamingDirectory,
  })  : _localDirectory = localDirectory ?? getApplicationCacheDirectory,
        _roamingDirectory = roamingDirectory ?? getApplicationSupportDirectory;

  final Future<Directory> Function() _localDirectory;
  final Future<Directory> Function() _roamingDirectory;
  Future<String>? _jsonFilePath;

  /// Retrieves the canonical path to the encrypted JSON file used for storage.
  ///
  /// The file is in Local AppData (`%LOCALAPPDATA%\<company>\<product>`).
  /// Secrets belong to one PC: Roaming AppData is copied to the user's other
  /// PCs by roaming profiles and shared between PCs by Folder Redirection,
  /// where two PCs would overwrite each other's file. A file left in Roaming
  /// AppData by an older version is moved here once per process.
  ///
  /// Returns:
  /// - A [FutureOr] resolving to the file path as a string.
  FutureOr<String> _getJsonFilePath() =>
      _jsonFilePath ??= _resolveJsonFilePath().then((resolved) async {
        await cleanStaleTempFiles(File(resolved));
        return resolved;
      });

  /// The resolved file path, for tests.
  @visibleForTesting
  Future<String> get jsonFilePath async => _getJsonFilePath();

  Future<String> _resolveJsonFilePath() async {
    // No canonicalize: it lowercases on Windows, and a redirected Roaming
    // AppData can be on a case-sensitive share (Samba, NAS), where the
    // lowercased path does not exist. Compare with path.equals instead.
    final local = path.normalize(
      path.join((await _localDirectory()).path, encryptedJsonFileName),
    );
    String? roaming;
    try {
      roaming = path.normalize(
        path.join((await _roamingDirectory()).path, encryptedJsonFileName),
      );
      if (!path.equals(roaming, local)) {
        await moveRoamingFile(File(roaming), File(local));
      }
    } on Object catch (e) {
      debugPrint('Moving $encryptedJsonFileName to Local AppData failed. $e');
      // Keep using the old file this run rather than starting empty.
      if (roaming != null &&
          !File(local).existsSync() &&
          File(roaming).existsSync()) {
        return roaming;
      }
    }
    return local;
  }

  /// Moves [roaming] to [local]. If [local] already exists it wins and
  /// [roaming] is only deleted. Copies rather than renames, because a
  /// redirected Roaming AppData is often on another volume.
  @visibleForTesting
  static Future<void> moveRoamingFile(File roaming, File local) async {
    if (!roaming.existsSync()) return;
    if (!local.existsSync()) {
      local.parent.createSync(recursive: true);
      final tmp = File('${local.path}.tmp');
      await roaming.copy(tmp.path);
      await tmp.rename(local.path);
    }
    await roaming.delete();
  }

  /// Temp files older than this are left over from a crash and deleted.
  ///
  /// Younger ones can belong to a save in progress in another process.
  @visibleForTesting
  static const staleTempAge = Duration(minutes: 10);

  /// How many quarantined unreadable files are kept, newest first.
  @visibleForTesting
  static const keptCorruptFiles = 3;

  static int _tempCounter = 0;

  /// Writes [bytes] to [target] so that a crash or power loss at any point
  /// leaves either the old file or the new one, never an empty or partial
  /// file.
  ///
  /// The bytes go to a uniquely named temp file in the same directory, which
  /// is flushed to disk and then renamed over [target] in one step with
  /// [replace]. Writing [target] in place would truncate it first, so a kill
  /// during the write would leave an empty or partial file that [load] cannot
  /// decrypt.
  @visibleForTesting
  static Future<void> writeAtomically(
    File target,
    List<int> bytes, {
    void Function(String source, String target) replace = replaceFile,
    Future<void> Function(Duration) delay = Future.delayed,
  }) async {
    final temp = File(
      '${target.path}.$pid.${DateTime.now().microsecondsSinceEpoch}'
      '.${_tempCounter++}.tmp',
    );
    try {
      for (var attempt = 1;; attempt++) {
        try {
          await target.parent.create(recursive: true);
          await temp.writeAsBytes(bytes, flush: true);
          break;
        } on FileSystemException catch (e) {
          // Another process can delete the directory between create and
          // write. Retry a few times, then give up.
          if (attempt >= 3) rethrow;
          debugPrint('Writing ${temp.path} failed, retrying. $e');
        }
      }
      await _replaceWithRetry(temp.path, target.path, replace, delay);
    } on Object {
      try {
        if (temp.existsSync()) await temp.delete();
      } on FileSystemException catch (e) {
        debugPrint('Deleting ${temp.path} failed. $e');
      }
      rethrow;
    }
  }

  /// Retries [replace] while the target is briefly locked, for example by a
  /// reader in another app instance or by antivirus software.
  static Future<void> _replaceWithRetry(
    String source,
    String target,
    void Function(String source, String target) replace,
    Future<void> Function(Duration) delay,
  ) async {
    const attempts = 8;
    for (var attempt = 1;; attempt++) {
      try {
        replace(source, target);
        return;
      } on Object catch (e) {
        if (attempt >= attempts || !_isTransientReplaceError(e)) rethrow;
        debugPrint('Replacing $target failed, retrying. $e');
        await delay(Duration(milliseconds: 10 << attempt));
      }
    }
  }

  static bool _isTransientReplaceError(Object e) {
    if (e is WindowsException) {
      return e.hr == ERROR_ACCESS_DENIED.toHRESULT() ||
          e.hr == ERROR_SHARING_VIOLATION.toHRESULT() ||
          e.hr == ERROR_LOCK_VIOLATION.toHRESULT();
    }
    return e is FileSystemException;
  }

  /// Renames [source] over [target] in one step, replacing [target] if it
  /// exists.
  ///
  /// On Windows this is MoveFileEx with MOVEFILE_REPLACE_EXISTING and
  /// MOVEFILE_WRITE_THROUGH, which does not return until the rename is on
  /// disk. Both files are in the same directory, so NTFS renames them in one
  /// metadata operation. Elsewhere, for tests, it is a POSIX rename, which is
  /// also atomic.
  @visibleForTesting
  static void replaceFile(String source, String target) {
    if (!Platform.isWindows) {
      File(source).renameSync(target);
      return;
    }
    using((alloc) {
      final Win32Result(value: moved, error: moveError) = MoveFileEx(
        PCWSTR(source.toNativeUtf16(allocator: alloc)),
        PCWSTR(target.toNativeUtf16(allocator: alloc)),
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
      );
      if (!moved) {
        throw WindowsException(
          moveError.toHRESULT(),
          message: 'Failure on MoveFileEx()',
        );
      }
    });
  }

  /// Deletes temp files next to [target] that a crashed save left behind.
  @visibleForTesting
  static Future<void> cleanStaleTempFiles(
    File target, {
    DateTime? now,
  }) async {
    final cutoff = (now ?? DateTime.now()).subtract(staleTempAge);
    final prefix = '${path.basename(target.path)}.';
    try {
      if (!target.parent.existsSync()) return;
      for (final entity in target.parent.listSync(followLinks: false)) {
        final name = path.basename(entity.path);
        if (entity is! File ||
            !name.startsWith(prefix) ||
            !name.endsWith('.tmp')) {
          continue;
        }
        try {
          if (entity.lastModifiedSync().isBefore(cutoff)) {
            await entity.delete();
          }
        } on FileSystemException catch (e) {
          debugPrint('Deleting stale ${entity.path} failed. $e');
        }
      }
    } on FileSystemException catch (e) {
      debugPrint('Listing ${target.parent.path} failed. $e');
    }
  }

  /// Moves an unreadable [file] aside instead of deleting it, so that its
  /// bytes are not lost if the failure was not permanent, and keeps only the
  /// newest [keptCorruptFiles] such files.
  ///
  /// The next load then starts empty, as it did when the file was deleted.
  @visibleForTesting
  static Future<void> quarantineCorruptFile(File file, {DateTime? now}) async {
    final stamp = (now ?? DateTime.now()).toUtc().microsecondsSinceEpoch;
    final aside = '${file.path}.corrupt-$stamp';
    try {
      await file.rename(aside);
      debugPrint('Moved unreadable ${file.path} to $aside');
    } on FileSystemException catch (e) {
      debugPrint('Moving unreadable ${file.path} aside failed, deleting. $e');
      try {
        await file.delete();
      } on FileSystemException catch (e) {
        debugPrint('Deleting unreadable ${file.path} failed. $e');
      }
      return;
    }
    try {
      final prefix = '${path.basename(file.path)}.corrupt-';
      final kept = file.parent
          .listSync(followLinks: false)
          .whereType<File>()
          .where((f) => path.basename(f.path).startsWith(prefix))
          .toList()
        ..sort(
          (a, b) => int.parse(path.basename(b.path).substring(prefix.length))
              .compareTo(
            int.parse(path.basename(a.path).substring(prefix.length)),
          ),
        );
      for (final old in kept.skip(keptCorruptFiles)) {
        await old.delete();
      }
    } on Object catch (e) {
      debugPrint('Pruning unreadable files failed. $e');
    }
  }

  @override
  FutureOr<Map<String, String>> load(Map<String, String> options) async {
    final file = File(await _getJsonFilePath());
    if (!file.existsSync()) {
      return {};
    }

    late final Uint8List encryptedText;
    try {
      encryptedText = await file.readAsBytes();
    } on FileSystemException catch (e) {
      // Another process has been deleted a file or parent directory
      // since previous File.exists() call.
      // We can ignore it.
      debugPrint(
        'Reading file has been deleted by another process. $e',
      );
      return {};
    }

    late final String plainText;
    try {
      plainText = using((alloc) {
        final pEncryptedText = alloc<Uint8>(encryptedText.length);
        pEncryptedText
            .asTypedList(encryptedText.length)
            .setAll(0, encryptedText);

        // Specify size of the struct explicitly.
        final encryptedTextBlob =
            alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
        encryptedTextBlob.ref.cbData = encryptedText.length;
        encryptedTextBlob.ref.pbData = pEncryptedText;

        // Specify size of the struct explicitly.
        final plainTextBlob =
            alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
        final Win32Result(value: isUnprotected, error: unprotectError) =
            CryptUnprotectData(
          encryptedTextBlob,
          null,
          null,
          null,
          0,
          plainTextBlob,
        );
        if (!isUnprotected) {
          throw WindowsException(
            unprotectError.toHRESULT(),
            message: 'Failure on CryptUnprotectData()',
          );
        }

        if (plainTextBlob.ref.pbData.address == NULL) {
          throw WindowsException(
            ERROR_OUTOFMEMORY.toHRESULT(),
            message: 'Failure on CryptUnprotectData()',
          );
        }

        try {
          return utf8.decoder.convert(
            plainTextBlob.ref.pbData.asTypedList(plainTextBlob.ref.cbData),
          );
        } finally {
          if (plainTextBlob.ref.pbData.address != NULL) {
            final Win32Result(value: localFreeResult, error: localFreeError) =
                LocalFree(HLOCAL(plainTextBlob.ref.pbData.cast()));
            if (!localFreeResult.isNull) {
              debugPrint(
                'load: Failed to LocalFree with: '
                '${localFreeError.toHRESULT().toHexString()}',
              );
            }
          }
        }
      });
    } on FormatException catch (e) {
      // A file content should be malformed.
      debugPrint('Failed to decrypt data: $e File: ${file.path}');
      await quarantineCorruptFile(file);
      rethrow;
    } on WindowsException catch (e) {
      debugPrint('Failed to decrypt data: $e File: ${file.path}');
      // Out of memory says nothing about the file; keep it.
      if (e.hr != ERROR_OUTOFMEMORY.toHRESULT()) {
        await quarantineCorruptFile(file);
      }
      rethrow;
    }

    final dynamic decoded;
    try {
      decoded = jsonDecode(plainText);
    } on FormatException catch (e) {
      // A file content should be malformed.
      debugPrint('Failed to parse JSON: $e File: ${file.path}');
      await quarantineCorruptFile(file);
      rethrow;
    }

    if (decoded is! Map) {
      debugPrint('Failed to parse JSON: Not an object. File: ${file.path}');
      await quarantineCorruptFile(file);
      throw const FormatException('JSON is not an object.');
    }

    return {
      for (final e
          in decoded.entries.where((x) => x.key is String && x.value is String))
        e.key as String: e.value as String,
    };
  }

  @override
  FutureOr<void> save(
    Map<String, String> data,
    Map<String, String> options,
  ) async {
    final file = File(await _getJsonFilePath());
    final json = jsonEncode(data);
    final plainText = utf8.encode(json);

    await using<FutureOr<void>>((alloc) async {
      final pPlainText = alloc<Uint8>(plainText.length);
      pPlainText.asTypedList(plainText.length).setAll(0, plainText);

      // Specify size of the struct explicitly.
      final plainTextBlob =
          alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
      plainTextBlob.ref.cbData = plainText.length;
      plainTextBlob.ref.pbData = pPlainText;

      // Specify size of the struct explicitly.
      final encryptedTextBlob =
          alloc.allocate<CRYPT_INTEGER_BLOB>(sizeOf<CRYPT_INTEGER_BLOB>());
      final Win32Result(value: isProtected, error: protectError) =
          CryptProtectData(
        plainTextBlob,
        null,
        null,
        null,
        0,
        encryptedTextBlob,
      );
      if (!isProtected) {
        throw WindowsException(
          protectError.toHRESULT(),
          message: 'Failure on CryptProtectData()',
        );
      }

      if (encryptedTextBlob.ref.pbData.address == NULL) {
        throw WindowsException(
          ERROR_OUTOFMEMORY.toHRESULT(),
          message: 'Failure on CryptProtectData()',
        );
      }

      try {
        // Copy out of the DPAPI buffer, which is freed below.
        final encryptedText = Uint8List.fromList(
          encryptedTextBlob.ref.pbData
              .asTypedList(encryptedTextBlob.ref.cbData),
        );
        await writeAtomically(file, encryptedText);
      } finally {
        if (encryptedTextBlob.ref.pbData.address != NULL) {
          final Win32Result(value: localFreeResult, error: localFreeError) =
              LocalFree(HLOCAL(encryptedTextBlob.ref.pbData.cast()));
          if (!localFreeResult.isNull) {
            debugPrint(
              'save: Failed to LocalFree with: '
              '${localFreeError.toHRESULT().toHexString()}',
            );
          }
        }
      }
    });
  }

  @override
  FutureOr<void> clear(Map<String, String> options) async {
    final file = File(await _getJsonFilePath());
    if (file.existsSync()) {
      try {
        await file.delete();
      } on FileSystemException catch (e) {
        // Another process has been deleted a file or parent directory
        // since previous File.exists() call.
        // We can ignore it.
        debugPrint(
          'Deleting file has been deleted by another process. $e',
        );
      }
    }
  }
}
