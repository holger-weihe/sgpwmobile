import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';
import '../models/user.dart';
import 'data_encryption_service.dart';
import 'database_service.dart';
import 'package:sgpwmobile/utils/app_log.dart';

/// Service for handling biometric authentication.
///
/// Biometric login also unlocks the user's data key. On Android and iOS the
/// data key is held by a platform key that only biometrics can unlock (Keystore
/// key / Face ID or Touch ID Keychain item), so the check and the unlock are
/// one step.
class BiometricAuthService {
  final DatabaseService _databaseService;
  final DataEncryptionService _encryptionService;
  final LocalAuthentication _localAuth = LocalAuthentication();
  static const platform = MethodChannel('com.example.sgpwmobile/biometric');

  BiometricAuthService({
    required DatabaseService databaseService,
    DataEncryptionService? encryptionService,
  })  : _databaseService = databaseService,
        _encryptionService = encryptionService ?? DataEncryptionService();

  /// Check if device supports biometric authentication
  Future<bool> canUseBiometric() async {
    try {
      final canCheck = await _localAuth.canCheckBiometrics;
      return canCheck;
    } catch (e) {
      return false;
    }
  }

  /// Get list of available biometric types on device
  Future<List<BiometricType>> getAvailableBiometrics() async {
    try {
      return await _localAuth.getAvailableBiometrics();
    } catch (e) {
      return [];
    }
  }

  /// Turn on biometric login for a logged-in user. Asks for Face ID or a
  /// fingerprint and stores the user's data key so that only biometrics
  /// can unlock it.
  Future<BiometricResult> enrollBiometric({
    required String username,
  }) async {
    try {
      final user = await _databaseService.getUser(username);
      if (user == null) {
        return BiometricResult(
          success: false,
          message: 'User not found',
        );
      }

      final reason = 'Turn on biometric login for $username';
      if (!await _encryptionService.usesBiometricBoundKey()) {
        // No biometric-bound key on this platform: check biometrics here
        final ok = await _authenticateWithBiometric(reason: reason);
        if (!ok) {
          return BiometricResult(
            success: false,
            message: 'Face ID or fingerprint check failed or was cancelled.',
          );
        }
      }
      await _encryptionService.enableBiometric(username, reason: reason);

      final updatedUser = user.copyWith(biometricEnabled: true);
      await _databaseService.updateUser(updatedUser);

      return BiometricResult(
        success: true,
        message: 'Biometric login turned on.',
      );
    } on BiometricKeyException catch (e) {
      return BiometricResult(success: false, message: e.userMessage);
    } on EncryptionLockedException {
      return BiometricResult(
        success: false,
        message: 'Log in with your password first, then turn on biometric login.',
      );
    } catch (e) {
      appLog('Error enrolling biometric: $e');
      return BiometricResult(
        success: false,
        message: 'Failed to enroll biometric: ${e.toString()}',
      );
    }
  }

  /// Disable biometric for a user
  Future<BiometricResult> disableBiometric({
    required String username,
  }) async {
    try {
      final user = await _databaseService.getUser(username);
      if (user == null) {
        return BiometricResult(
          success: false,
          message: 'User not found',
        );
      }

      await _encryptionService.disableBiometric(username);
      final updatedUser = user.copyWith(biometricEnabled: false);
      await _databaseService.updateUser(updatedUser);

      return BiometricResult(
        success: true,
        message: 'Biometric authentication disabled',
      );
    } catch (e) {
      return BiometricResult(
        success: false,
        message: 'Failed to disable biometric: ${e.toString()}',
      );
    }
  }

  /// Authenticate user with biometric
  /// This is called when user wants to login with biometric instead of password
  Future<BiometricAuthResult> authenticateUser({
    required String username,
  }) async {
    try {
      // Check if user exists and has biometric enabled
      final user = await _databaseService.getUser(username);
      if (user == null) {
        return BiometricAuthResult(
          success: false,
          message: 'User not found',
        );
      }

      if (!user.biometricEnabled) {
        return BiometricAuthResult(
          success: false,
          message: 'Biometric authentication is not enabled for this user',
        );
      }

      // Check biometric availability first
      appLog('Checking biometric availability...');
      final canCheck = await _localAuth.canCheckBiometrics;
      if (!canCheck) {
        appLog('Device cannot check biometrics');
        return BiometricAuthResult(
          success: false,
          message: 'Biometric authentication is not available on this device',
        );
      }

      final availableBiometrics = await _localAuth.getAvailableBiometrics();
      appLog('Available biometrics: $availableBiometrics');
      if (availableBiometrics.isEmpty) {
        return BiometricAuthResult(
          success: false,
          message: 'No biometric data enrolled on device. Please enroll fingerprints first.',
        );
      }

      appLog('Attempting biometric authentication for user: $username');
      final reason = 'Authenticate as $username';
      try {
        if (!await _encryptionService.usesBiometricBoundKey()) {
          // No biometric-bound key on this platform: check biometrics here
          final isAuthenticated = await _authenticateWithBiometric(
            reason: reason,
            sensitiveTransaction: true,
          );
          if (!isAuthenticated) {
            return BiometricAuthResult(
              success: false,
              message: 'Biometric authentication failed. Please try again or use password login.',
            );
          }
        }
        // On Android and iOS this shows the biometric prompt: only a
        // recognised face or fingerprint can unlock the data key, which is
        // the login check.
        await _encryptionService.unlockWithBiometric(username, reason: reason);
      } on BiometricKeyException catch (e) {
        if (e.code == BiometricKeyException.invalidated ||
            e.code == BiometricKeyException.notSetUp) {
          // Nothing left to unlock with: biometric login must be set up again
          await _encryptionService.disableBiometric(username);
          await _databaseService.updateUser(user.copyWith(biometricEnabled: false));
        }
        return BiometricAuthResult(success: false, message: e.userMessage);
      }

      // Update last login time
      await _databaseService.updateLastLogin(username);
      final updatedUser = await _databaseService.getUser(username);

      return BiometricAuthResult(
        success: true,
        message: 'Biometric authentication successful',
        user: updatedUser,
      );
    } catch (e) {
      appLog('Error in authenticateUser: $e');
      return BiometricAuthResult(
        success: false,
        message: 'Authentication error: ${e.toString()}',
      );
    }
  }

  /// Perform biometric authentication
  Future<bool> _authenticateWithBiometric({
    required String reason,
    bool sensitiveTransaction = false,
  }) async {
    try {
      appLog('Starting biometric authentication: $reason');
      
      // Try native method channel first (AndroidX BiometricPrompt)
      try {
        appLog('Attempting native biometric authentication...');
        final result = await platform.invokeMethod<bool>(
          'authenticate',
          {'reason': reason},
        );
        appLog('Native biometric authentication result: $result');
        if (result != null) {
          return result;
        }
      } catch (e) {
        appLog('Native biometric authentication failed: $e');
        appLog('Falling back to local_auth plugin...');
      }

      // Fallback to local_auth if native channel fails
      appLog('Checking if device can check biometrics...');
      
      final canCheck = await _localAuth.canCheckBiometrics;
      appLog('canCheckBiometrics: $canCheck');
      
      if (!canCheck) {
        appLog('Device cannot check biometrics');
        return false;
      }
      
      appLog('Getting available biometrics...');
      final availableBiometrics = await _localAuth.getAvailableBiometrics();
      appLog('Available biometrics: $availableBiometrics');
      
      if (availableBiometrics.isEmpty) {
        appLog('No biometrics available on device');
        return false;
      }
      
      appLog('Calling local_auth authenticate with reason: $reason');
      final result = await _localAuth.authenticate(
        localizedReason: reason,
      );
      appLog('Biometric authentication result: $result');
      return result;
    } on PlatformException catch (e) {
      appLog('PlatformException in biometric auth: ${e.code} - ${e.message}');
      return false;
    } catch (e) {
      appLog('Biometric authentication error: $e');
      appLog('Error type: ${e.runtimeType}');
      return false;
    }
  }

  /// Check if a specific biometric type is available
  Future<bool> isBiometricTypeAvailable(BiometricType type) async {
    try {
      final available = await _localAuth.getAvailableBiometrics();
      return available.contains(type);
    } catch (e) {
      return false;
    }
  }
}

/// Result of biometric operation
class BiometricResult {
  final bool success;
  final String message;

  BiometricResult({
    required this.success,
    required this.message,
  });

  @override
  String toString() => 'BiometricResult(success: $success, message: $message)';
}

/// Result of biometric authentication
class BiometricAuthResult {
  final bool success;
  final String message;
  final User? user;

  BiometricAuthResult({
    required this.success,
    required this.message,
    this.user,
  });

  @override
  String toString() =>
      'BiometricAuthResult(success: $success, message: $message)';
}
