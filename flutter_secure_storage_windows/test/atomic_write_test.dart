// File handling of DpapiJsonFileMapStorage that does not need DPAPI. Runs on
// any OS; on Windows the default replace is MoveFileEx, elsewhere a rename.
import 'dart:io';

import 'package:flutter_secure_storage_windows/src/flutter_secure_storage_windows_ffi.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;
import 'package:win32/win32.dart';

void main() {
  late Directory dir;
  late File target;

  setUp(() {
    dir = Directory.systemTemp.createTempSync('fss_atomic_');
    target = File(path.join(dir.path, encryptedJsonFileName));
  });

  tearDown(() {
    if (dir.existsSync()) dir.deleteSync(recursive: true);
  });

  List<String> names() =>
      dir.listSync().map((e) => path.basename(e.path)).toList()..sort();

  Future<void> noDelay(Duration _) async {}

  group('writeAtomically', () {
    test('creates the file and its directory, and leaves no temp file',
        () async {
      target = File(path.join(dir.path, 'sub', encryptedJsonFileName));
      await DpapiJsonFileMapStorage.writeAtomically(target, [1, 2, 3]);
      expect(target.readAsBytesSync(), [1, 2, 3]);
      expect(
        target.parent.listSync().map((e) => path.basename(e.path)),
        [encryptedJsonFileName],
      );
    });

    test('replaces an existing file', () async {
      target.writeAsBytesSync([9, 9, 9, 9, 9]);
      await DpapiJsonFileMapStorage.writeAtomically(target, [1, 2]);
      expect(target.readAsBytesSync(), [1, 2]);
      expect(names(), [encryptedJsonFileName]);
    });

    test('the new bytes are complete on disk before the replace', () async {
      target.writeAsBytesSync([9]);
      final bytes = List.generate(1 << 20, (i) => i & 0xff);
      await DpapiJsonFileMapStorage.writeAtomically(
        target,
        bytes,
        replace: (source, destination) {
          // A crash here leaves the old file and a complete temp file.
          expect(path.dirname(source), dir.path);
          expect(File(source).readAsBytesSync(), bytes);
          expect(File(destination).readAsBytesSync(), [9]);
          DpapiJsonFileMapStorage.replaceFile(source, destination);
        },
      );
      expect(target.readAsBytesSync(), bytes);
    });

    test('a failed replace keeps the old file and removes the temp file',
        () async {
      target.writeAsBytesSync([9, 9]);
      await expectLater(
        DpapiJsonFileMapStorage.writeAtomically(
          target,
          [1],
          replace: (_, __) => throw StateError('disk gone'),
          delay: noDelay,
        ),
        throwsStateError,
      );
      expect(target.readAsBytesSync(), [9, 9]);
      expect(names(), [encryptedJsonFileName]);
    });

    test('retries while the file is briefly locked', () async {
      target.writeAsBytesSync([9]);
      var calls = 0;
      final delays = <Duration>[];
      await DpapiJsonFileMapStorage.writeAtomically(
        target,
        [1],
        replace: (source, destination) {
          if (++calls < 3) {
            throw WindowsException(
              ERROR_SHARING_VIOLATION.toHRESULT(),
              message: 'test',
            );
          }
          DpapiJsonFileMapStorage.replaceFile(source, destination);
        },
        delay: (d) async => delays.add(d),
      );
      expect(calls, 3);
      expect(delays, hasLength(2));
      expect(target.readAsBytesSync(), [1]);
      expect(names(), [encryptedJsonFileName]);
    });

    test('gives up after repeated lock errors', () async {
      target.writeAsBytesSync([9]);
      var calls = 0;
      await expectLater(
        DpapiJsonFileMapStorage.writeAtomically(
          target,
          [1],
          replace: (_, __) {
            calls++;
            throw WindowsException(
              ERROR_ACCESS_DENIED.toHRESULT(),
              message: 'test',
            );
          },
          delay: noDelay,
        ),
        throwsA(isA<WindowsException>()),
      );
      expect(calls, 8);
      expect(target.readAsBytesSync(), [9]);
      expect(names(), [encryptedJsonFileName]);
    });

    test('does not retry other errors', () async {
      var calls = 0;
      await expectLater(
        DpapiJsonFileMapStorage.writeAtomically(
          target,
          [1],
          replace: (_, __) {
            calls++;
            throw WindowsException(
              ERROR_DISK_FULL.toHRESULT(),
              message: 'test',
            );
          },
          delay: noDelay,
        ),
        throwsA(isA<WindowsException>()),
      );
      expect(calls, 1);
    });

    test('concurrent writes each leave a complete file', () async {
      await Future.wait([
        for (var i = 0; i < 20; i++)
          DpapiJsonFileMapStorage.writeAtomically(
            target,
            List.filled(4096, i),
          ),
      ]);
      final bytes = target.readAsBytesSync();
      expect(bytes, hasLength(4096));
      expect(bytes.toSet(), hasLength(1));
      expect(names(), [encryptedJsonFileName]);
    });
  });

  group('cleanStaleTempFiles', () {
    test('deletes old temp files only', () async {
      final now = DateTime.now();
      final old = now.subtract(
        DpapiJsonFileMapStorage.staleTempAge + const Duration(minutes: 1),
      );
      File oldFile(String name) => File(path.join(dir.path, name))
        ..writeAsBytesSync([0])
        ..setLastModifiedSync(old);
      target
        ..writeAsBytesSync([1])
        ..setLastModifiedSync(old);
      oldFile('$encryptedJsonFileName.123.456.0.tmp');
      oldFile('$encryptedJsonFileName.tmp');
      oldFile('other.dat.1.tmp');
      oldFile('$encryptedJsonFileName.corrupt-1');
      File(path.join(dir.path, '$encryptedJsonFileName.123.789.1.tmp'))
          .writeAsBytesSync([0]);

      await DpapiJsonFileMapStorage.cleanStaleTempFiles(target, now: now);

      expect(names(), [
        encryptedJsonFileName,
        '$encryptedJsonFileName.123.789.1.tmp',
        '$encryptedJsonFileName.corrupt-1',
        'other.dat.1.tmp',
      ]);
    });

    test('ignores a missing directory', () async {
      await DpapiJsonFileMapStorage.cleanStaleTempFiles(
        File(path.join(dir.path, 'missing', encryptedJsonFileName)),
      );
    });
  });

  group('quarantineCorruptFile', () {
    test('moves the file aside and keeps its bytes', () async {
      target.writeAsBytesSync([7, 7]);
      await DpapiJsonFileMapStorage.quarantineCorruptFile(target);
      expect(target.existsSync(), isFalse);
      final aside = names().single;
      expect(aside, startsWith('$encryptedJsonFileName.corrupt-'));
      expect(File(path.join(dir.path, aside)).readAsBytesSync(), [7, 7]);
    });

    test('keeps only the newest files', () async {
      final start = DateTime.utc(2026);
      for (var i = 0; i < 5; i++) {
        target.writeAsBytesSync([i]);
        await DpapiJsonFileMapStorage.quarantineCorruptFile(
          target,
          now: start.add(Duration(seconds: i)),
        );
      }
      final kept = names();
      expect(kept, hasLength(DpapiJsonFileMapStorage.keptCorruptFiles));
      final newest = [
        for (final name in kept)
          File(path.join(dir.path, name)).readAsBytesSync().single,
      ]..sort();
      expect(newest, [2, 3, 4]);
    });
  });
}
