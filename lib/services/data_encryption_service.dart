import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import '../utils/app_log.dart';

/// Encrypts sensitive data stored in the local database (cached passwords).
///
/// Each local user gets a random 256-bit key, created on first use and kept
/// in platform secure storage (Android Keystore-backed storage / iOS
/// Keychain, this device only). Data is encrypted with AES-256-GCM, so
/// tampering is detected on decryption.
///
/// Format (v2): `{"v":2,"iv":"<base64 12-byte nonce>","ct":"<base64 ciphertext+tag>"}`
///
/// Legacy format (v1, no "v" field) used AES-CTR with a key derived only from
/// SHA-256(username), which anyone with the database could recompute. It is
/// still readable so existing caches can be migrated, see [isLegacyFormat];
/// new data is never written in that format.
class DataEncryptionService {
  static const String _keyPrefix = 'data_encryption_key_v2_';
  static const int _currentVersion = 2;

  final FlutterSecureStorage _storage;
  final Map<String, encrypt.Key> _keyCache = {};
  final Map<String, Future<encrypt.Key>> _pendingKeys = {};

  DataEncryptionService({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              iOptions: IOSOptions(
                // Not synced to iCloud / not restored onto another device
                accessibility: KeychainAccessibility.first_unlock_this_device,
              ),
            );

  String _storageKey(String username) => '$_keyPrefix$username';

  /// Returns the user's data key, creating and storing it on first use.
  Future<encrypt.Key> _getKey(String username) {
    final cached = _keyCache[username];
    if (cached != null) return Future.value(cached);
    // Serialize concurrent first-use calls so only one key is ever created
    // Note: block body on purpose. An arrow returning remove()'s result would
    // hand whenComplete this very future to wait on, deadlocking it.
    return _pendingKeys[username] ??= _loadOrCreateKey(username).whenComplete(() {
      _pendingKeys.remove(username);
    });
  }

  Future<encrypt.Key> _loadOrCreateKey(String username) async {
    final storageKey = _storageKey(username);
    String? stored;
    try {
      stored = await _storage.read(key: storageKey);
    } catch (e) {
      // e.g. Android backup restored the preferences but not the Keystore
      // entry. The old key is unrecoverable; previously cached data simply
      // becomes undecryptable (a cache miss) and is re-fetched when online.
      appLog('[CRYPTO] Stored data key unreadable, creating a new one: $e');
      await _storage.delete(key: storageKey);
    }

    encrypt.Key key;
    if (stored != null) {
      key = encrypt.Key(base64.decode(stored));
    } else {
      key = encrypt.Key.fromSecureRandom(32);
      await _storage.write(key: storageKey, value: base64.encode(key.bytes));
    }
    _keyCache[username] = key;
    return key;
  }

  /// Delete the user's data key (call when the local user is deleted).
  /// Anything still encrypted with it becomes permanently unreadable.
  Future<void> deleteKey(String username) async {
    _keyCache.remove(username);
    await _storage.delete(key: _storageKey(username));
  }

  /// Encrypt sensitive data (like cached passwords).
  Future<String> encryptData(String plaintext, String username) async {
    try {
      final key = await _getKey(username);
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
        final key = await _getKey(username);
        final encrypter = encrypt.Encrypter(encrypt.AES(key, mode: encrypt.AESMode.gcm));
        return encrypter.decrypt64(
          data['ct'] as String,
          iv: encrypt.IV(base64.decode(data['iv'] as String)),
        );
      }

      return _decryptLegacy(data, username);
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

/// Exception for encryption-related errors
class EncryptionException implements Exception {
  final String message;

  EncryptionException(this.message);

  @override
  String toString() => 'EncryptionException: $message';
}
