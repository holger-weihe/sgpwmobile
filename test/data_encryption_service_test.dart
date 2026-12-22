import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:flutter/services.dart';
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

/// Stands in for the Android Keystore key: wraps with its own random AES
/// key per user, and can be told to fail the next call like the real
/// fingerprint prompt would.
class FakeBiometricKeyProtector implements BiometricKeyProtector {
  final Map<String, encrypt.Key> keys = {};
  String? nextError;
  int unwrapCalls = 0;

  void _maybeFail() {
    final error = nextError;
    nextError = null;
    if (error != null) throw BiometricKeyException(error);
  }

  @override
  Future<bool> isSupported() async => true;

  @override
  Future<Map<String, String>> wrap(String username, List<int> key, {required String reason}) async {
    _maybeFail();
    final k = keys[username] = encrypt.Key.fromSecureRandom(32);
    final iv = encrypt.IV.fromSecureRandom(12);
    final ct = encrypt.Encrypter(encrypt.AES(k, mode: encrypt.AESMode.gcm)).encryptBytes(key, iv: iv);
    return {'iv': base64.encode(iv.bytes), 'ct': ct.base64};
  }

  @override
  Future<Uint8List> unwrap(String username, Map<String, String> wrap, {required String reason}) async {
    unwrapCalls++;
    try {
      _maybeFail();
    } on BiometricKeyException catch (e) {
      if (e.code == BiometricKeyException.invalidated) keys.remove(username);
      rethrow;
    }
    final k = keys[username];
    if (k == null) throw BiometricKeyException(BiometricKeyException.notSetUp);
    return Uint8List.fromList(
      encrypt.Encrypter(encrypt.AES(k, mode: encrypt.AESMode.gcm)).decryptBytes(
        encrypt.Encrypted.fromBase64(wrap['ct']!),
        iv: encrypt.IV(base64.decode(wrap['iv']!)),
      ),
    );
  }

  @override
  Future<void> delete(String username) async {
    keys.remove(username);
  }
}

/// Stands in for platforms without a biometric-bound key.
class UnsupportedBiometricKeyProtector implements BiometricKeyProtector {
  @override
  Future<bool> isSupported() async => false;
  @override
  Future<Map<String, String>> wrap(String u, List<int> k, {required String reason}) =>
      throw UnimplementedError();
  @override
  Future<Uint8List> unwrap(String u, Map<String, String> w, {required String reason}) =>
      throw UnimplementedError();
  @override
  Future<void> delete(String u) => throw UnimplementedError();
}

const storage = FlutterSecureStorage();

/// Low PBKDF2 cost keeps the tests fast; the app uses the default.
DataEncryptionService newService([BiometricKeyProtector? protector]) => DataEncryptionService(
      biometricKeyProtector: protector ?? UnsupportedBiometricKeyProtector(),
      pbkdf2Iterations: 1000,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    DataEncryptionService.lockAll();
  });

  group('DataEncryptionService', () {
    test('encrypting and decrypting needs an unlocked key', () async {
      final service = newService();
      expect(() => service.encryptData('pw', 'alice'), throwsA(isA<EncryptionLockedException>()));

      await service.unlockWithPassword('alice', 'app-password');
      final cipher = await service.encryptData('pw', 'alice');

      DataEncryptionService.lock('alice');
      expect(() => service.decryptData(cipher, 'alice'), throwsA(isA<EncryptionLockedException>()));
    });

    test('round-trips with the v2 (AES-GCM, random key) format', () async {
      final service = newService();
      await service.unlockWithPassword('alice', 'app-password');
      final cipher = await service.encryptData('S3cr3t!:with:colons', 'alice');

      final parsed = jsonDecode(cipher) as Map<String, dynamic>;
      expect(parsed['v'], 2);
      expect(cipher, isNot(contains('S3cr3t')));
      expect(service.isLegacyFormat(cipher), isFalse);
      expect(await service.decryptData(cipher, 'alice'), 'S3cr3t!:with:colons');
    });

    test('the data key is stored only wrapped by the password', () async {
      final service = newService();
      await service.unlockWithPassword('alice', 'app-password');
      final cipher = await service.encryptData('pw', 'alice');

      final stored = await storage.readAll();
      expect(stored.keys, ['dek_pw_alice']);
      final wrap = jsonDecode(stored['dek_pw_alice']!) as Map<String, dynamic>;
      expect(wrap['kdf'], 'pbkdf2-sha256');

      // A new session unlocks the same key with the password
      DataEncryptionService.lockAll();
      await newService().unlockWithPassword('alice', 'app-password');
      expect(await newService().decryptData(cipher, 'alice'), 'pw');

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

    test('adopts a data key stored unwrapped by an earlier version, then deletes it', () async {
      final oldKey = encrypt.Key.fromSecureRandom(32);
      await storage.write(key: 'data_encryption_key_v2_alice', value: base64.encode(oldKey.bytes));
      final iv = encrypt.IV.fromSecureRandom(12);
      final oldCipher = jsonEncode({
        'v': 2,
        'iv': base64.encode(iv.bytes),
        'ct': encrypt.Encrypter(encrypt.AES(oldKey, mode: encrypt.AESMode.gcm))
            .encrypt('cached', iv: iv)
            .base64,
      });

      final service = newService();
      await service.unlockWithPassword('alice', 'app-password');

      expect(await service.decryptData(oldCipher, 'alice'), 'cached');
      expect(await storage.read(key: 'data_encryption_key_v2_alice'), isNull);
      expect(await storage.read(key: 'dek_pw_alice'), isNotNull);
    });

    test('changing the password re-wraps the same key', () async {
      final service = newService();
      await service.unlockWithPassword('alice', 'old-password');
      final cipher = await service.encryptData('pw', 'alice');

      await service.changePassword('alice', 'old-password', 'new-password');
      DataEncryptionService.lockAll();
      await service.unlockWithPassword('alice', 'new-password');
      expect(await service.decryptData(cipher, 'alice'), 'pw');
    });

    test('each user gets a different key', () async {
      final service = newService();
      await service.unlockWithPassword('alice', 'app-password');
      await service.unlockWithPassword('bob', 'app-password');
      final cipher = await service.encryptData('pw', 'alice');
      expect(() => service.decryptData(cipher, 'bob'), throwsA(isA<EncryptionException>()));
    });

    test('detects tampering', () async {
      final service = newService();
      await service.unlockWithPassword('alice', 'app-password');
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
      final service = newService();
      final legacy = legacyEncrypt('old-password', 'alice');

      expect(service.isLegacyFormat(legacy), isTrue);
      expect(await service.decryptData(legacy, 'alice'), 'old-password');
    });

    test('deleteKey removes all key material and makes data unreadable', () async {
      final protector = FakeBiometricKeyProtector();
      final service = newService(protector);
      await service.unlockWithPassword('alice', 'app-password');
      await service.enableBiometric('alice', reason: 'test');
      final cipher = await service.encryptData('pw', 'alice');

      await service.deleteKey('alice');
      expect(await storage.readAll(), isEmpty);
      expect(protector.keys, isEmpty);

      await service.unlockWithPassword('alice', 'app-password'); // new key
      expect(() => service.decryptData(cipher, 'alice'), throwsA(isA<EncryptionException>()));
    });
  });

  group('Fingerprint-bound data key', () {
    test('fingerprint unlocks the same key; nothing readable is stored', () async {
      final protector = FakeBiometricKeyProtector();
      final service = newService(protector);
      await service.unlockWithPassword('alice', 'app-password');
      final cipher = await service.encryptData('pw', 'alice');
      await service.enableBiometric('alice', reason: 'test');

      final stored = await storage.readAll();
      expect(stored.keys.toSet(), {'dek_pw_alice', 'dek_bio_alice'});

      DataEncryptionService.lockAll();
      await service.unlockWithBiometric('alice', reason: 'test');
      expect(await service.decryptData(cipher, 'alice'), 'pw');
      expect(protector.unwrapCalls, 1);
    });

    test('without a biometric-bound key (other platforms), biometric login uses device storage', () async {
      final service = newService(UnsupportedBiometricKeyProtector());
      await service.unlockWithPassword('alice', 'app-password');
      final cipher = await service.encryptData('pw', 'alice');
      await service.enableBiometric('alice', reason: 'test');
      expect(await storage.read(key: 'dek_device_alice'), isNotNull);

      DataEncryptionService.lockAll();
      await service.unlockWithBiometric('alice', reason: 'test');
      expect(await service.decryptData(cipher, 'alice'), 'pw');
    });

    test('enabling needs the key to be unlocked first', () async {
      final service = newService(FakeBiometricKeyProtector());
      expect(
        () => service.enableBiometric('alice', reason: 'test'),
        throwsA(isA<EncryptionLockedException>()),
      );
    });

    test('a cancelled fingerprint leaves the key locked', () async {
      final protector = FakeBiometricKeyProtector();
      final service = newService(protector);
      await service.unlockWithPassword('alice', 'app-password');
      await service.enableBiometric('alice', reason: 'test');
      DataEncryptionService.lockAll();

      protector.nextError = BiometricKeyException.cancelled;
      await expectLater(
        service.unlockWithBiometric('alice', reason: 'test'),
        throwsA(isA<BiometricKeyException>()
            .having((e) => e.code, 'code', BiometricKeyException.cancelled)),
      );
      expect(service.isUnlocked('alice'), isFalse);
      expect(await service.hasBiometricKey('alice'), isTrue);
    });

    test('changed device fingerprints remove the fingerprint wrap', () async {
      final protector = FakeBiometricKeyProtector();
      final service = newService(protector);
      await service.unlockWithPassword('alice', 'app-password');
      await service.enableBiometric('alice', reason: 'test');
      DataEncryptionService.lockAll();

      protector.nextError = BiometricKeyException.invalidated;
      await expectLater(
        service.unlockWithBiometric('alice', reason: 'test'),
        throwsA(isA<BiometricKeyException>()),
      );
      expect(await service.hasBiometricKey('alice'), isFalse);
      expect(protector.keys, isEmpty);

      // Password login still works
      await service.unlockWithPassword('alice', 'app-password');
      expect(service.isUnlocked('alice'), isTrue);
    });

    test('without a fingerprint wrap, fingerprint unlock reports not set up', () async {
      final service = newService(FakeBiometricKeyProtector());
      await expectLater(
        service.unlockWithBiometric('alice', reason: 'test'),
        throwsA(isA<BiometricKeyException>()
            .having((e) => e.code, 'code', BiometricKeyException.notSetUp)),
      );
    });

    test('disableBiometric deletes the wrap and the fingerprint key', () async {
      final protector = FakeBiometricKeyProtector();
      final service = newService(protector);
      await service.unlockWithPassword('alice', 'app-password');
      await service.enableBiometric('alice', reason: 'test');

      await service.disableBiometric('alice');
      expect(await service.hasBiometricKey('alice'), isFalse);
      expect(protector.keys, isEmpty);
    });
  });

  group('PlatformBiometricKeyProtector channel calls', () {
    const channel = MethodChannel('com.example.sgpwmobile/biometric');
    final calls = <MethodCall>[];

    setUp(() {
      calls.clear();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        switch (call.method) {
          case 'wrapKey':
            return {'domainState': 'c3RhdGU='};
          case 'unwrapKey':
            if ((call.arguments as Map)['domainState'] == 'changed') {
              throw PlatformException(code: BiometricKeyException.invalidated);
            }
            return base64.encode([1, 2, 3]);
        }
        return null;
      });
    });

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    test('wrap sends the key and returns what the platform replied', () async {
      final wrap = await PlatformBiometricKeyProtector().wrap('alice', [1, 2, 3], reason: 'r');
      expect(wrap, {'domainState': 'c3RhdGU='});
      expect(calls.single.method, 'wrapKey');
      expect(calls.single.arguments, {'username': 'alice', 'data': base64.encode([1, 2, 3]), 'reason': 'r'});
    });

    test('unwrap passes the whole stored wrap back (iOS domainState, Android iv/ct)', () async {
      final key = await PlatformBiometricKeyProtector()
          .unwrap('alice', {'domainState': 'c3RhdGU=', 'iv': 'aXY=', 'ct': 'Y3Q='}, reason: 'r');
      expect(key, [1, 2, 3]);
      expect(calls.single.arguments, {
        'username': 'alice',
        'reason': 'r',
        'domainState': 'c3RhdGU=',
        'iv': 'aXY=',
        'ct': 'Y3Q=',
      });
    });

    test('platform error codes become BiometricKeyException codes', () async {
      await expectLater(
        PlatformBiometricKeyProtector().unwrap('alice', {'domainState': 'changed'}, reason: 'r'),
        throwsA(isA<BiometricKeyException>()
            .having((e) => e.code, 'code', BiometricKeyException.invalidated)),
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
