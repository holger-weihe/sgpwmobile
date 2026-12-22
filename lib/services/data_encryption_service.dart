import 'dart:convert';
import 'dart:io' show Platform;
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:pointycastle/export.dart' as pc;
import '../utils/app_log.dart';

/// Encrypts sensitive data stored in the local database (cached passwords).
///
/// Each local user has a random 256-bit data key. The data key is never
/// stored as is; it is only stored wrapped (encrypted) by:
///
/// * the user's app password: AES-256-GCM with a key derived by
///   PBKDF2-HMAC-SHA256, see [unlockWithPassword];
/// * on Android, when fingerprint login is on: an Android Keystore key that
///   can only be used after a strong fingerprint check, and that Android
///   deletes when the device's fingerprints change, see [unlockWithBiometric].
///
/// After a successful login the data key is held in memory until [lock].
/// While a user is locked, [encryptData] and [decryptData] throw
/// [EncryptionLockedException].
///
/// Data format (v2): `{"v":2,"iv":"<base64 12-byte nonce>","ct":"<base64 ciphertext+tag>"}`
///
/// Legacy data format (v1, no "v" field) used AES-CTR with a key derived only
/// from SHA-256(username). It is still readable so existing caches can be
/// migrated, see [isLegacyFormat]; new data is never written in that format.
class DataEncryptionService {
  /// Earlier versions stored the data key itself here (protected only by the
  /// device). It is wrapped by the password on the next password login and
  /// then deleted.
  static const String _legacyKeyPrefix = 'data_encryption_key_v2_';
  static const String _passwordWrapPrefix = 'dek_pw_';
  static const String _biometricWrapPrefix = 'dek_bio_';

  /// On platforms without a fingerprint-bound key (iOS), fingerprint login
  /// keeps the data key here, protected by the device's secure storage only.
  static const String _deviceKeyPrefix = 'dek_device_';

  static const int _currentVersion = 2;
  // Stored in each wrap, so it can be raised later without a migration.
  static const int defaultPbkdf2Iterations = 100000;

  /// Unlocked data keys, shared by all instances (several screens create
  /// their own instance).
  static final Map<String, encrypt.Key> _unlockedKeys = {};

  final FlutterSecureStorage _storage;
  final BiometricKeyProtector _biometric;
  final int _pbkdf2Iterations;

  DataEncryptionService({
    FlutterSecureStorage? storage,
    BiometricKeyProtector? biometricKeyProtector,
    int pbkdf2Iterations = defaultPbkdf2Iterations,
  })  : _storage = storage ??
            const FlutterSecureStorage(
              iOptions: IOSOptions(
                // Not synced to iCloud / not restored onto another device
                accessibility: KeychainAccessibility.first_unlock_this_device,
              ),
            ),
        _biometric = biometricKeyProtector ?? AndroidBiometricKeyProtector(),
        _pbkdf2Iterations = pbkdf2Iterations;

  // ---------------------------------------------------------------------------
  // Unlocking and locking
  // ---------------------------------------------------------------------------

  bool isUnlocked(String username) => _unlockedKeys.containsKey(username);

  /// Forget the user's data key (on logout).
  static void lock(String username) => _unlockedKeys.remove(username);

  /// Forget all data keys.
  static void lockAll() => _unlockedKeys.clear();

  /// Unlock the user's data key with their app password. Call after the
  /// password was verified (login, registration).
  ///
  /// Creates the data key on first use, or adopts the key an earlier version
  /// stored unwrapped, and stores it wrapped by [password].
  Future<void> unlockWithPassword(String username, String password) async {
    final wrapJson = await _storage.read(key: '$_passwordWrapPrefix$username');
    if (wrapJson != null) {
      try {
        _unlockedKeys[username] = await _unwrapWithPassword(wrapJson, password);
        await _deleteLegacyKey(username);
        return;
      } catch (e) {
        // Only possible if the wrap is damaged: the password was verified.
        appLog('[CRYPTO] Password-wrapped data key unreadable: ${e.runtimeType}');
      }
    }

    var key = await _readLegacyKey(username);
    if (key == null) {
      // New user, or the old key is lost. Anything encrypted before can't be
      // read any more; cached passwords are simply fetched again online.
      key = encrypt.Key.fromSecureRandom(32);
      await _deleteBiometricWraps(username);
    }
    await _storage.write(
      key: '$_passwordWrapPrefix$username',
      value: await _wrapWithPassword(key, password),
    );
    await _deleteLegacyKey(username);
    _unlockedKeys[username] = key;
  }

  /// Re-wrap the data key after the app password changed.
  Future<void> changePassword(String username, String oldPassword, String newPassword) async {
    if (!isUnlocked(username)) {
      await unlockWithPassword(username, oldPassword);
    }
    await _storage.write(
      key: '$_passwordWrapPrefix$username',
      value: await _wrapWithPassword(_unlockedKeys[username]!, newPassword),
    );
  }

  /// Whether this platform binds the data key to the fingerprint (Android).
  /// Elsewhere fingerprint login keeps the data key in device storage, and
  /// the caller must check the fingerprint itself.
  Future<bool> usesBiometricBoundKey() => _biometric.isSupported();

  /// Whether fingerprint login has a wrapped data key for this user.
  Future<bool> hasBiometricKey(String username) async {
    if (await _biometric.isSupported()) {
      return await _storage.read(key: '$_biometricWrapPrefix$username') != null;
    }
    return await _storage.read(key: '$_deviceKeyPrefix$username') != null;
  }

  /// Store the (unlocked) data key for fingerprint login. On Android this
  /// shows the fingerprint prompt: the key is wrapped by a new Keystore key
  /// that only a fingerprint can unlock.
  ///
  /// Throws [BiometricKeyException] if cancelled or not possible.
  Future<void> enableBiometric(String username, {required String reason}) async {
    final key = _unlockedKeys[username];
    if (key == null) throw EncryptionLockedException();

    if (await _biometric.isSupported()) {
      final wrap = await _biometric.wrap(username, key.bytes, reason: reason);
      await _storage.write(key: '$_biometricWrapPrefix$username', value: jsonEncode(wrap));
    } else {
      await _storage.write(key: '$_deviceKeyPrefix$username', value: base64.encode(key.bytes));
    }
  }

  /// Remove what fingerprint login needs to unlock the data key.
  Future<void> disableBiometric(String username) => _deleteBiometricWraps(username);

  /// Unlock the user's data key for fingerprint login.
  ///
  /// On Android this shows the fingerprint prompt itself, and a successful
  /// unlock is the proof that the user's fingerprint was recognised.
  /// Elsewhere the caller must have checked the fingerprint first.
  ///
  /// Throws [BiometricKeyException]; code [BiometricKeyException.invalidated]
  /// means the device's fingerprints changed and the stored wrap was deleted.
  Future<void> unlockWithBiometric(String username, {required String reason}) async {
    if (await _biometric.isSupported()) {
      final wrapJson = await _storage.read(key: '$_biometricWrapPrefix$username');
      if (wrapJson == null) {
        throw BiometricKeyException(BiometricKeyException.notSetUp);
      }
      final wrap = Map<String, String>.from(jsonDecode(wrapJson) as Map);
      try {
        final bytes = await _biometric.unwrap(username, wrap, reason: reason);
        _unlockedKeys[username] = encrypt.Key(bytes);
      } on BiometricKeyException catch (e) {
        if (e.code == BiometricKeyException.invalidated) {
          await _deleteBiometricWraps(username);
        }
        rethrow;
      }
      return;
    }

    final stored = await _storage.read(key: '$_deviceKeyPrefix$username');
    if (stored == null) {
      throw BiometricKeyException(BiometricKeyException.notSetUp);
    }
    _unlockedKeys[username] = encrypt.Key(base64.decode(stored));
  }

  /// Delete all of the user's key material (call when the local user is
  /// deleted). Anything still encrypted with it becomes permanently unreadable.
  Future<void> deleteKey(String username) async {
    _unlockedKeys.remove(username);
    await _storage.delete(key: '$_passwordWrapPrefix$username');
    await _deleteLegacyKey(username);
    await _deleteBiometricWraps(username);
  }

  // ---------------------------------------------------------------------------
  // Key wrapping
  // ---------------------------------------------------------------------------

  Future<String> _wrapWithPassword(encrypt.Key key, String password) async {
    final salt = encrypt.IV.fromSecureRandom(16).bytes;
    final kek = await _deriveKek(password, salt, _pbkdf2Iterations);
    final iv = encrypt.IV.fromSecureRandom(12);
    final encrypter = encrypt.Encrypter(encrypt.AES(encrypt.Key(kek), mode: encrypt.AESMode.gcm));
    final wrapped = encrypter.encryptBytes(key.bytes, iv: iv);
    return jsonEncode({
      'v': 1,
      'kdf': 'pbkdf2-sha256',
      'iter': _pbkdf2Iterations,
      'salt': base64.encode(salt),
      'iv': base64.encode(iv.bytes),
      'ct': wrapped.base64,
    });
  }

  Future<encrypt.Key> _unwrapWithPassword(String wrapJson, String password) async {
    final wrap = jsonDecode(wrapJson) as Map<String, dynamic>;
    final kek = await _deriveKek(
      password,
      base64.decode(wrap['salt'] as String),
      wrap['iter'] as int,
    );
    final encrypter = encrypt.Encrypter(encrypt.AES(encrypt.Key(kek), mode: encrypt.AESMode.gcm));
    final bytes = encrypter.decryptBytes(
      encrypt.Encrypted.fromBase64(wrap['ct'] as String),
      iv: encrypt.IV(base64.decode(wrap['iv'] as String)),
    );
    return encrypt.Key(Uint8List.fromList(bytes));
  }

  /// PBKDF2 is slow on purpose; run it off the UI thread.
  static Future<Uint8List> _deriveKek(String password, Uint8List salt, int iterations) =>
      compute(_pbkdf2, _KdfInput(password, salt, iterations));

  Future<encrypt.Key?> _readLegacyKey(String username) async {
    try {
      final stored = await _storage.read(key: '$_legacyKeyPrefix$username');
      return stored == null ? null : encrypt.Key(base64.decode(stored));
    } catch (e) {
      appLog('[CRYPTO] Legacy data key unreadable: ${e.runtimeType}');
      return null;
    }
  }

  Future<void> _deleteLegacyKey(String username) =>
      _storage.delete(key: '$_legacyKeyPrefix$username');

  Future<void> _deleteBiometricWraps(String username) async {
    await _storage.delete(key: '$_biometricWrapPrefix$username');
    await _storage.delete(key: '$_deviceKeyPrefix$username');
    try {
      if (await _biometric.isSupported()) {
        await _biometric.delete(username);
      }
    } catch (e) {
      appLog('[CRYPTO] Could not delete fingerprint key: ${e.runtimeType}');
    }
  }

  // ---------------------------------------------------------------------------
  // Data encryption
  // ---------------------------------------------------------------------------

  encrypt.Key _getKey(String username) {
    final key = _unlockedKeys[username];
    if (key == null) throw EncryptionLockedException();
    return key;
  }

  /// Encrypt sensitive data (like cached passwords).
  Future<String> encryptData(String plaintext, String username) async {
    final key = _getKey(username);
    try {
      final iv = encrypt.IV.fromSecureRandom(12); // 96-bit nonce for GCM
      final encrypter = encrypt.Encrypter(encrypt.AES(key, mode: encrypt.AESMode.gcm));
      final encrypted = encrypter.encrypt(plaintext, iv: iv);

      return jsonEncode({
        'v': _currentVersion,
        'iv': base64.encode(iv.bytes),
        'ct': encrypted.base64,
      });
    } catch (e) {
      throw EncryptionException('Failed to encrypt data: ${e.runtimeType}');
    }
  }

  /// Decrypt data produced by [encryptData] (or the legacy v1 format).
  Future<String> decryptData(String encryptedJson, String username) async {
    try {
      final data = jsonDecode(encryptedJson) as Map<String, dynamic>;

      if (data['v'] == _currentVersion) {
        final key = _getKey(username);
        final encrypter = encrypt.Encrypter(encrypt.AES(key, mode: encrypt.AESMode.gcm));
        return encrypter.decrypt64(
          data['ct'] as String,
          iv: encrypt.IV(base64.decode(data['iv'] as String)),
        );
      }

      return _decryptLegacy(data, username);
    } on EncryptionLockedException {
      rethrow;
    } catch (e) {
      // Do not include the underlying message: it may echo input data
      throw EncryptionException('Failed to decrypt data: ${e.runtimeType}');
    }
  }

  /// True if [encryptedJson] uses the old, insecure format and should be
  /// re-encrypted with [encryptData].
  bool isLegacyFormat(String encryptedJson) {
    try {
      final data = jsonDecode(encryptedJson) as Map<String, dynamic>;
      return data['v'] != _currentVersion;
    } catch (_) {
      return false;
    }
  }

  /// v1: AES-CTR (encrypt package default "sic" mode) with SHA-256(username).
  /// Read-only; kept solely to migrate existing caches.
  String _decryptLegacy(Map<String, dynamic> data, String username) {
    final legacyKey = encrypt.Key(
      Uint8List.fromList(sha256.convert(utf8.encode(username)).bytes),
    );
    final encrypter = encrypt.Encrypter(encrypt.AES(legacyKey));
    final iv = encrypt.IV(base64Url.decode(data['iv'] as String));
    return encrypter.decrypt64(data['encrypted'] as String, iv: iv);
  }

  /// Encrypt a map of data to JSON
  Future<String> encryptMap(Map<String, dynamic> data, String username) =>
      encryptData(jsonEncode(data), username);

  /// Decrypt a JSON string back to a map
  Future<Map<String, dynamic>> decryptMap(String encryptedJson, String username) async =>
      jsonDecode(await decryptData(encryptedJson, username)) as Map<String, dynamic>;

  /// Encrypt a list of strings
  Future<String> encryptList(List<String> data, String username) =>
      encryptData(jsonEncode(data), username);

  /// Decrypt a JSON string back to a list of strings
  Future<List<String>> decryptList(String encryptedJson, String username) async =>
      List<String>.from(jsonDecode(await decryptData(encryptedJson, username)) as List);

  /// Validate that encrypted data can be decrypted with the given username
  Future<bool> validateEncryption(String encryptedJson, String username) async {
    try {
      await decryptData(encryptedJson, username);
      return true;
    } catch (e) {
      return false;
    }
  }
}

class _KdfInput {
  final String password;
  final Uint8List salt;
  final int iterations;
  const _KdfInput(this.password, this.salt, this.iterations);
}

Uint8List _pbkdf2(_KdfInput input) {
  final derivator = pc.PBKDF2KeyDerivator(pc.HMac(pc.SHA256Digest(), 64))
    ..init(pc.Pbkdf2Parameters(input.salt, input.iterations, 32));
  return derivator.process(Uint8List.fromList(utf8.encode(input.password)));
}

/// Wraps the data key with a key that only a fingerprint can unlock.
abstract class BiometricKeyProtector {
  /// Whether this platform has a fingerprint-bound key.
  Future<bool> isSupported();

  /// Encrypt [key] with a new fingerprint-bound key for [username].
  /// Shows the fingerprint prompt.
  Future<Map<String, String>> wrap(String username, List<int> key, {required String reason});

  /// Decrypt a [wrap] made by [wrap]. Shows the fingerprint prompt.
  Future<Uint8List> unwrap(String username, Map<String, String> wrap, {required String reason});

  /// Delete the fingerprint-bound key for [username].
  Future<void> delete(String username);
}

/// Android Keystore key that requires a strong fingerprint check for every
/// use (see MainActivity.kt). Not available on other platforms.
class AndroidBiometricKeyProtector implements BiometricKeyProtector {
  static const _channel = MethodChannel('com.example.sgpwmobile/biometric');

  @override
  Future<bool> isSupported() async => !kIsWeb && Platform.isAndroid;

  @override
  Future<Map<String, String>> wrap(String username, List<int> key, {required String reason}) async {
    try {
      final result = await _channel.invokeMapMethod<String, String>('wrapKey', {
        'username': username,
        'data': base64.encode(key),
        'reason': reason,
      });
      if (result == null) throw BiometricKeyException(BiometricKeyException.failed);
      return result;
    } on PlatformException catch (e) {
      throw BiometricKeyException(e.code);
    }
  }

  @override
  Future<Uint8List> unwrap(String username, Map<String, String> wrap, {required String reason}) async {
    try {
      final data = await _channel.invokeMethod<String>('unwrapKey', {
        'username': username,
        'iv': wrap['iv'],
        'ct': wrap['ct'],
        'reason': reason,
      });
      if (data == null) throw BiometricKeyException(BiometricKeyException.failed);
      return base64.decode(data);
    } on PlatformException catch (e) {
      throw BiometricKeyException(e.code);
    }
  }

  @override
  Future<void> delete(String username) async {
    await _channel.invokeMethod<void>('deleteKey', {'username': username});
  }
}

/// Exception for encryption-related errors
class EncryptionException implements Exception {
  final String message;

  EncryptionException(this.message);

  @override
  String toString() => 'EncryptionException: $message';
}

/// The user's data key isn't unlocked (not logged in, or logged out).
class EncryptionLockedException implements Exception {
  @override
  String toString() => 'EncryptionLockedException: data key is locked';
}

/// Fingerprint key operation failed. [code] is one of the constants below
/// (the same codes the Android side reports).
class BiometricKeyException implements Exception {
  static const cancelled = 'CANCELLED';
  static const lockout = 'LOCKOUT';
  static const notAvailable = 'NOT_AVAILABLE';
  static const invalidated = 'KEY_INVALIDATED';
  static const notSetUp = 'NOT_SET_UP';
  static const failed = 'FAILED';

  final String code;

  BiometricKeyException(this.code);

  String get userMessage {
    switch (code) {
      case cancelled:
        return 'Fingerprint check cancelled.';
      case lockout:
        return 'Too many attempts. Try again later or log in with your password.';
      case notAvailable:
        return 'Fingerprint login isn\'t available on this device. Check that a fingerprint is enrolled.';
      case invalidated:
        return 'The fingerprints on this device changed, so fingerprint login was turned off. '
            'Log in with your password and turn fingerprint login on again.';
      case notSetUp:
        return 'Fingerprint login needs to be set up again. '
            'Log in with your password, then turn fingerprint login on in Account settings.';
      default:
        return 'Fingerprint login failed. Try again or log in with your password.';
    }
  }

  @override
  String toString() => 'BiometricKeyException: $code';
}
