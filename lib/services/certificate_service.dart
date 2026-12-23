import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:sgpwmobile/utils/app_log.dart';

/// A certificate file could not be imported; [message] is written for the user.
class CertificateImportException implements Exception {
  final String message;

  /// True when the file's password was wrong (the user may try again).
  final bool wrongPassword;

  CertificateImportException(this.message, {this.wrongPassword = false});

  @override
  String toString() => message;
}

/// A client certificate and its private key, both PEM.
class CertificateAndKey {
  final String certificate;
  final String privateKey;
  const CertificateAndKey(this.certificate, this.privateKey);
}

class CertificateService {
  /// Native channel (Android) that also does the mutual-TLS requests.
  static const MethodChannel _tlsChannel = MethodChannel('com.example.sgpwmobile/tls');

  /// File extensions of PFX/PKCS#12 files (certificate and key in one file).
  static const pkcs12Extensions = ['pfx', 'p12'];

  static bool isPkcs12FileName(String name) {
    final dot = name.lastIndexOf('.');
    return dot >= 0 && pkcs12Extensions.contains(name.substring(dot + 1).toLowerCase());
  }

  /// Converts a PFX/PKCS#12 file into the PEM certificate and PKCS#8 PEM
  /// private key the app stores. Done natively; only Android supports it, as
  /// certificate login itself is Android-only.
  static Future<CertificateAndKey> importPkcs12(Uint8List data, String password) async {
    try {
      final result = await _tlsChannel.invokeMapMethod<String, String>(
        'importPkcs12',
        {'data': data, 'password': password},
      );
      final certificate = result?['certificate'];
      final privateKey = result?['privateKey'];
      if (certificate == null || privateKey == null) {
        throw CertificateImportException('The file could not be read.');
      }
      return CertificateAndKey(certificate, privateKey);
    } on MissingPluginException {
      throw CertificateImportException(
        'PFX files can only be imported on Android. Use a PEM certificate and key instead.',
      );
    } on PlatformException catch (e) {
      appLog('[CERT] PFX import failed: ${e.code}');
      switch (e.code) {
        case 'BAD_PASSWORD':
          throw CertificateImportException(
            'The password for this file is wrong.',
            wrongPassword: true,
          );
        case 'NO_KEY':
          throw CertificateImportException(
            'This file contains no private key. Export the certificate together with its private key.',
          );
        case 'NO_CERTIFICATE':
          throw CertificateImportException('This file contains no certificate for its private key.');
        default:
          throw CertificateImportException('This is not a valid PFX/PKCS#12 file.');
      }
    }
  }

  /// The first PEM block of [type] (e.g. "CERTIFICATE") in [content], or null.
  static String? _pemBlock(String content, String type) {
    final match = RegExp(
      '-----BEGIN $type-----[\\s\\S]*?-----END $type-----',
    ).firstMatch(content);
    return match?.group(0);
  }

  /// The first certificate in a PEM file, or null.
  static String? extractPemCertificate(String content) =>
      _pemBlock(content, 'CERTIFICATE');

  /// The first private key (PKCS#8 or PKCS#1 RSA) in a PEM file, or null.
  /// Lets a single PEM file that holds both certificate and key be used.
  static String? extractPemPrivateKey(String content) =>
      _pemBlock(content, 'PRIVATE KEY') ?? _pemBlock(content, 'RSA PRIVATE KEY');
  static const String _certificateKeyPrefix = 'safeguard_certificate_';
  static const String _privateKeyKeyPrefix = 'safeguard_private_key_';
  
  // Legacy keys for backward compatibility
  static const String _legacyCertificateKey = 'safeguard_certificate';
  static const String _legacyPrivateKeyKey = 'safeguard_private_key';

  final FlutterSecureStorage _storage;

  CertificateService({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  /// Generate per-user key for storing certificate
  String _getCertificateKey(String username) => '$_certificateKeyPrefix$username';

  /// Generate per-user key for storing private key
  String _getPrivateKeyKey(String username) => '$_privateKeyKeyPrefix$username';

  /// Save certificate and private key to secure storage (per-user)
  Future<void> saveCertificateAndKey({
    required String certificate,
    required String privateKey,
    String? username,
  }) async {
    try {
      final certKey = username != null ? _getCertificateKey(username) : _legacyCertificateKey;
      final keyKey = username != null ? _getPrivateKeyKey(username) : _legacyPrivateKeyKey;
      
      await Future.wait([
        _storage.write(key: certKey, value: certificate),
        _storage.write(key: keyKey, value: privateKey),
      ]);
    } catch (e) {
      throw Exception('Failed to save certificate: $e');
    }
  }

  /// Retrieve certificate from secure storage (per-user)
  Future<String?> getCertificate({String? username}) async {
    try {
      final key = username != null ? _getCertificateKey(username) : _legacyCertificateKey;
      return await _storage.read(key: key);
    } catch (e) {
      throw Exception('Failed to retrieve certificate: $e');
    }
  }

  /// Retrieve private key from secure storage (per-user)
  Future<String?> getPrivateKey({String? username}) async {
    try {
      final key = username != null ? _getPrivateKeyKey(username) : _legacyPrivateKeyKey;
      return await _storage.read(key: key);
    } catch (e) {
      throw Exception('Failed to retrieve private key: $e');
    }
  }

  /// Check if certificate and key are stored (per-user)
  Future<bool> hasStoredCertificates({String? username}) async {
    try {
      final cert = await getCertificate(username: username);
      final key = await getPrivateKey(username: username);
      return cert != null && key != null;
    } catch (e) {
      return false;
    }
  }

  /// Delete stored certificate and key (per-user)
  Future<void> deleteCertificates({String? username}) async {
    try {
      final certKey = username != null ? _getCertificateKey(username) : _legacyCertificateKey;
      final keyKey = username != null ? _getPrivateKeyKey(username) : _legacyPrivateKeyKey;
      
      await Future.wait([
        _storage.delete(key: certKey),
        _storage.delete(key: keyKey),
      ]);
    } catch (e) {
      throw Exception('Failed to delete certificates: $e');
    }
  }

  /// Get the raw certificate content without PEM headers
  static String getRawCertificateContent(String pemCert) {
    return pemCert
        .replaceAll('-----BEGIN CERTIFICATE-----', '')
        .replaceAll('-----END CERTIFICATE-----', '')
        .replaceAll(RegExp(r'\s'), '');
  }

  /// Simple certificate identifier (for debugging/logging)
  static String getCertificateIdentifier(String pemCert) {
    final raw = getRawCertificateContent(pemCert);
    if (raw.length > 32) {
      return raw.substring(0, 32);
    }
    return raw;
  }

  /// Calculate SHA-1 thumbprint of the certificate (DER format)
  /// Returns the thumbprint as a hex string (lowercase, no separators)
  static String getCertificateThumbprint(String pemCert) {
    try {
      // Extract base64 content from PEM format
      final base64Content = pemCert
          .replaceAll('-----BEGIN CERTIFICATE-----', '')
          .replaceAll('-----END CERTIFICATE-----', '')
          .replaceAll(RegExp(r'\s'), '');
      
      // Decode base64 to get DER bytes
      final derBytes = base64.decode(base64Content);
      
      // Calculate SHA-1 hash of DER bytes
      final sha1Hash = sha1.convert(derBytes);
      
      // Return as hex string
      return sha1Hash.toString();
    } catch (e) {
      appLog('[CERT] Error calculating thumbprint: $e');
      return '';
    }
  }

  /// Get thumbprint formatted with colons (XX:XX:XX:...)
  static String getCertificateThumbprintFormatted(String pemCert) {
    final thumbprint = getCertificateThumbprint(pemCert);
    if (thumbprint.isEmpty) return '';
    
    // Add colons between each pair of hex digits
    return RegExp(r'.{1,2}')
        .allMatches(thumbprint)
        .map((m) => m.group(0))
        .join(':')
        .toUpperCase();
  }
}
