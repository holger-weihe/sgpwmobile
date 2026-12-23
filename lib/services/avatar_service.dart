import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'dart:convert';
import 'dart:io';
import 'package:sgpwmobile/utils/app_log.dart';

class AvatarService {
  static const String _prefix = 'user_avatar_';

  /// Longest side, in pixels, an avatar is scaled down to when picked. The
  /// largest avatar shown is 100 dp wide, about 350 px on a dense screen.
  static const double maxDimension = 384;

  /// JPEG quality used when the picked image is recompressed.
  static const int jpegQuality = 85;
  final FlutterSecureStorage _secureStorage;

  AvatarService() : _secureStorage = const FlutterSecureStorage();

  /// Get avatar for user as base64 encoded string
  Future<String?> getAvatar(String username) async {
    final key = _getAvatarKey(username);
    try {
      return await _secureStorage.read(key: key);
    } catch (e) {
      appLog('Error retrieving avatar for $username: $e');
      return null;
    }
  }

  /// Save avatar from file path as base64 encoded string
  Future<void> saveAvatar(String username, String filePath) async {
    try {
      final file = File(filePath);
      final bytes = await file.readAsBytes();
      final base64String = base64Encode(bytes);
      final key = _getAvatarKey(username);
      await _secureStorage.write(key: key, value: base64String);
      appLog('[AVATAR] Saved avatar for $username (${bytes.length} bytes)');
    } catch (e) {
      appLog('Error saving avatar for $username: $e');
      rethrow;
    }
  }

  /// Delete avatar for user
  Future<void> deleteAvatar(String username) async {
    final key = _getAvatarKey(username);
    try {
      await _secureStorage.delete(key: key);
    } catch (e) {
      appLog('Error deleting avatar for $username: $e');
    }
  }

  /// Decode base64 avatar to bytes
  static List<int>? decodeAvatar(String base64String) {
    try {
      return base64Decode(base64String);
    } catch (e) {
      appLog('Error decoding avatar: $e');
      return null;
    }
  }

  String _getAvatarKey(String username) => '$_prefix$username';
}
