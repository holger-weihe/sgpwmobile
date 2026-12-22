import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/services/data_encryption_service.dart';
import 'package:sgpwmobile/services/tls_trust.dart';

/// Produces data exactly the way the old (v1) implementation did.
String legacyEncrypt(String plaintext, String username) {
  final key = encrypt.Key(
    Uint8List.fromList(sha256.convert(utf8.encode(username)).bytes),
  );
  final iv = encrypt.IV.fromSecureRandom(16);
  final encrypted = encrypt.Encrypter(encrypt.AES(key)).encrypt(plaintext, iv: iv);
  return jsonEncode({
    'encrypted': encrypted.base64,
    'iv': base64Url.encode(iv.bytes),
  });
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
  });

  group('DataEncryptionService', () {
    test('round-trips with the v2 (AES-GCM, random key) format', () async {
      final service = DataEncryptionService();
      final cipher = await service.encryptData('S3cr3t!:with:colons', 'alice');

      final parsed = jsonDecode(cipher) as Map<String, dynamic>;
      expect(parsed['v'], 2);
      expect(cipher, isNot(contains('S3cr3t')));
      expect(service.isLegacyFormat(cipher), isFalse);
      expect(await service.decryptData(cipher, 'alice'), 'S3cr3t!:with:colons');
    });

    test('key is random and persisted, not derived from the username', () async {
      final service = DataEncryptionService();
      final cipher = await service.encryptData('pw', 'alice');

      // A fresh instance reads the same key back from secure storage
      expect(await DataEncryptionService().decryptData(cipher, 'alice'), 'pw');

      // Knowing the username alone (the old key derivation) is not enough
      final parsed = jsonDecode(cipher) as Map<String, dynamic>;
      final usernameKey = encrypt.Key(
        Uint8List.fromList(sha256.convert(utf8.encode('alice')).bytes),
      );
      expect(
        () => encrypt.Encrypter(encrypt.AES(usernameKey, mode: encrypt.AESMode.gcm))
            .decrypt64(parsed['ct'] as String, iv: encrypt.IV(base64.decode(parsed['iv'] as String))),
        throwsA(anything),
      );
    });

    test('each user gets a different key', () async {
      final service = DataEncryptionService();
      final cipher = await service.encryptData('pw', 'alice');
      expect(() => service.decryptData(cipher, 'bob'), throwsA(isA<EncryptionException>()));
    });

    test('detects tampering', () async {
      final service = DataEncryptionService();
      final parsed = jsonDecode(await service.encryptData('pw', 'alice')) as Map<String, dynamic>;
      final ct = base64.decode(parsed['ct'] as String);
      ct[0] ^= 0x01;
      parsed['ct'] = base64.encode(ct);
      expect(
        () => service.decryptData(jsonEncode(parsed), 'alice'),
        throwsA(isA<EncryptionException>()),
      );
    });

    test('still reads legacy v1 data and flags it for re-encryption', () async {
      final service = DataEncryptionService();
      final legacy = legacyEncrypt('old-password', 'alice');

      expect(service.isLegacyFormat(legacy), isTrue);
      expect(await service.decryptData(legacy, 'alice'), 'old-password');
    });

    test('deleteKey makes existing data unreadable', () async {
      final service = DataEncryptionService();
      final cipher = await service.encryptData('pw', 'alice');
      await service.deleteKey('alice');
      expect(
        () => DataEncryptionService().decryptData(cipher, 'alice'),
        throwsA(isA<EncryptionException>()),
      );
    });
  });

  group('TlsTrust fingerprints', () {
    test('normalize ignores case and separators', () {
      expect(TlsTrust.normalizeFingerprint('AB:cd:01'), 'abcd01');
      expect(TlsTrust.normalizeFingerprint('ab cd 01'), 'abcd01');
    });

    test('format produces colon-separated upper-case pairs', () {
      expect(TlsTrust.formatFingerprint('abcd01'), 'AB:CD:01');
    });
  });
}
