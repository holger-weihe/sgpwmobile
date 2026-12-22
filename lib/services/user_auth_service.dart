import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import '../models/user.dart';
import 'data_encryption_service.dart';
import 'database_service.dart';
import '../utils/pbkdf2.dart';

/// Service for handling user authentication and password management
class UserAuthService {
  final DatabaseService _databaseService;
  final DataEncryptionService _encryptionService;
  final int _hashIterations;

  // Password policy constants
  static const int minPasswordLength = 8;
  static const String _hashScheme = 'pbkdf2-sha256';
  // Stored in each hash, so it can be raised later: older hashes are
  // replaced at the next successful login.
  static const int defaultHashIterations = 100000;

  UserAuthService({
    required DatabaseService databaseService,
    DataEncryptionService? encryptionService,
    int hashIterations = defaultHashIterations,
  })  : _databaseService = databaseService,
        _encryptionService = encryptionService ?? DataEncryptionService(),
        _hashIterations = hashIterations;

  /// Validates password against policy requirements
  /// Returns a validation result with any error message
  ValidationResult validatePassword(String password) {
    if (password.isEmpty) {
      return ValidationResult(
        isValid: false,
        message: 'Password cannot be empty',
      );
    }

    if (password.length < minPasswordLength) {
      return ValidationResult(
        isValid: false,
        message: 'Password must be at least $minPasswordLength characters long',
      );
    }

    final hasUppercase = password.contains(RegExp(r'[A-Z]'));
    final hasLowercase = password.contains(RegExp(r'[a-z]'));
    final hasDigits = password.contains(RegExp(r'\d'));
    final hasSpecialChars = password.contains(RegExp(r'[!@#$%^&*()_\-+=\[\]{}:;,.<>?/\\|`~]'));

    if (!hasUppercase) {
      return ValidationResult(
        isValid: false,
        message: 'Password must contain at least one uppercase letter',
      );
    }

    if (!hasLowercase) {
      return ValidationResult(
        isValid: false,
        message: 'Password must contain at least one lowercase letter',
      );
    }

    if (!hasDigits) {
      return ValidationResult(
        isValid: false,
        message: 'Password must contain at least one digit',
      );
    }

    if (!hasSpecialChars) {
      return ValidationResult(
        isValid: false,
        message: 'Password must contain at least one special character',
      );
    }

    return ValidationResult(isValid: true);
  }

  /// Hash a password: PBKDF2-HMAC-SHA256 with a random 16-byte salt.
  /// Format: `pbkdf2-sha256$<iterations>$<base64 salt>$<base64 hash>`
  Future<String> _hashPassword(String password) async {
    final random = Random.secure();
    final salt = Uint8List.fromList(List<int>.generate(16, (_) => random.nextInt(256)));
    final hash = await pbkdf2Sha256(password, salt, _hashIterations);
    return '$_hashScheme\$$_hashIterations\$${base64.encode(salt)}\$${base64.encode(hash)}';
  }

  /// Verify a password against a stored hash (current or legacy format).
  Future<bool> _verifyPassword(String password, String passwordHash) async {
    try {
      if (passwordHash.startsWith('$_hashScheme\$')) {
        final parts = passwordHash.split('\$');
        if (parts.length != 4) return false;
        final iterations = int.parse(parts[1]);
        final salt = base64.decode(parts[2]);
        final expected = base64.decode(parts[3]);
        final actual = await pbkdf2Sha256(password, salt, iterations, length: expected.length);
        return constantTimeEquals(actual, expected);
      }
      return _verifyLegacyPassword(password, passwordHash);
    } catch (_) {
      return false;
    }
  }

  /// True if [passwordHash] should be replaced at the next successful login.
  bool _needsRehash(String passwordHash) {
    if (!passwordHash.startsWith('$_hashScheme\$')) return true;
    final parts = passwordHash.split('\$');
    return parts.length != 4 || (int.tryParse(parts[1]) ?? 0) < _hashIterations;
  }

  /// Format used by earlier versions: `<salt>:<hex>`, 10,000 rounds of
  /// SHA-256 over hex string + salt. Only verified, never written.
  static bool _verifyLegacyPassword(String password, String passwordHash) {
    final parts = passwordHash.split(':');
    if (parts.length != 2) return false;
    final salt = parts[0];
    var hash = password;
    for (var i = 0; i < 10000; i++) {
      hash = sha256.convert(utf8.encode(hash + salt)).toString();
    }
    return constantTimeEquals(utf8.encode(hash), utf8.encode(parts[1]));
  }

  /// Register a new user
  /// Returns RegisterResult with success/error information
  Future<AuthResult> register({
    required String username,
    required String password,
    String? serverAddress,
  }) async {
    try {
      // Validate inputs
      if (username.isEmpty || username.length < 3) {
        return AuthResult(
          success: false,
          message: 'Username must be at least 3 characters long',
        );
      }

      // Check if username already exists
      final existingUser = await _databaseService.getUser(username);
      if (existingUser != null) {
        return AuthResult(
          success: false,
          message: 'Username already exists',
        );
      }

      // Validate password
      final passwordValidation = validatePassword(password);
      if (!passwordValidation.isValid) {
        return AuthResult(
          success: false,
          message: passwordValidation.message,
        );
      }

      // Hash the password
      final passwordHash = await _hashPassword(password);

      // Create new user
      final user = User(
        username: username,
        passwordHash: passwordHash,
        serverAddress: serverAddress,
        biometricEnabled: false,
        createdAt: DateTime.now(),
      );

      // Save to database
      await _databaseService.insertUser(user);

      return AuthResult(
        success: true,
        message: 'User registered successfully',
        user: user,
      );
    } catch (e) {
      return AuthResult(
        success: false,
        message: 'Registration failed: ${e.toString()}',
      );
    }
  }

  /// Login a user with password
  /// Returns AuthResult with user if successful
  Future<AuthResult> login({
    required String username,
    required String password,
  }) async {
    try {
      // Retrieve user from database
      final user = await _databaseService.getUser(username);

      if (user == null) {
        return AuthResult(
          success: false,
          message: 'User not found',
        );
      }

      // Verify password
      if (!await _verifyPassword(password, user.passwordHash)) {
        return AuthResult(
          success: false,
          message: 'Invalid password',
        );
      }

      // Replace a hash in an older or weaker format now that we have the password
      if (_needsRehash(user.passwordHash)) {
        await _databaseService.updateUser(
          user.copyWith(passwordHash: await _hashPassword(password)),
        );
      }

      // Unlock the data key that protects this user's cached passwords
      await _encryptionService.unlockWithPassword(username, password);

      // Update last login time
      await _databaseService.updateLastLogin(username);

      // Return updated user
      final updatedUser = await _databaseService.getUser(username);

      return AuthResult(
        success: true,
        message: 'Login successful',
        user: updatedUser,
      );
    } catch (e) {
      return AuthResult(
        success: false,
        message: 'Login failed: ${e.toString()}',
      );
    }
  }

  /// Change user's password
  Future<AuthResult> changePassword({
    required String username,
    required String oldPassword,
    required String newPassword,
  }) async {
    try {
      // Retrieve user
      final user = await _databaseService.getUser(username);

      if (user == null) {
        return AuthResult(
          success: false,
          message: 'User not found',
        );
      }

      // Verify old password
      if (!await _verifyPassword(oldPassword, user.passwordHash)) {
        return AuthResult(
          success: false,
          message: 'Current password is incorrect',
        );
      }

      // Validate new password
      final passwordValidation = validatePassword(newPassword);
      if (!passwordValidation.isValid) {
        return AuthResult(
          success: false,
          message: passwordValidation.message,
        );
      }

      // Prevent reusing the same password
      if (oldPassword == newPassword) {
        return AuthResult(
          success: false,
          message: 'New password must be different from current password',
        );
      }

      // Hash the new password
      final newPasswordHash = await _hashPassword(newPassword);

      // Update password in database
      // Re-wrap the data key with the new password. If this or the update
      // below fails, login still works; at worst the offline cache is rebuilt.
      await _encryptionService.changePassword(username, oldPassword, newPassword);

      final updatedUser = user.copyWith(passwordHash: newPasswordHash);
      await _databaseService.updateUser(updatedUser);

      return AuthResult(
        success: true,
        message: 'Password changed successfully',
        user: updatedUser,
      );
    } catch (e) {
      return AuthResult(
        success: false,
        message: 'Password change failed: ${e.toString()}',
      );
    }
  }

  /// Delete a user (user can only delete themselves)
  /// All associated data will be cascaded deleted
  Future<AuthResult> deleteUser({
    required String username,
    required String password,
  }) async {
    try {
      // Retrieve user
      final user = await _databaseService.getUser(username);

      if (user == null) {
        return AuthResult(
          success: false,
          message: 'User not found',
        );
      }

      // Verify password for security
      if (!await _verifyPassword(password, user.passwordHash)) {
        return AuthResult(
          success: false,
          message: 'Password is incorrect. User not deleted.',
        );
      }

      // Delete user and all associated data
      await _databaseService.deleteUser(username);

      return AuthResult(
        success: true,
        message: 'User deleted successfully',
      );
    } catch (e) {
      return AuthResult(
        success: false,
        message: 'User deletion failed: ${e.toString()}',
      );
    }
  }

  /// Get all users (for user selection/switching)
  Future<List<User>> getAllUsers() async {
    return await _databaseService.getAllUsers();
  }

  /// Get a specific user
  Future<User?> getUser(String username) async {
    return await _databaseService.getUser(username);
  }
}

/// Result of validation
class ValidationResult {
  final bool isValid;
  final String message;

  ValidationResult({
    required this.isValid,
    this.message = '',
  });
}

/// Result of authentication operation
class AuthResult {
  final bool success;
  final String message;
  final User? user;

  AuthResult({
    required this.success,
    required this.message,
    this.user,
  });

  @override
  String toString() => 'AuthResult(success: $success, message: $message)';
}
