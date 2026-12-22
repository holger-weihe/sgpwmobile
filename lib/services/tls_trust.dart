import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';

/// Central TLS trust policy for every connection to the Safeguard appliance.
///
/// Server certificates are always verified against the platform trust store
/// (including hostname). A certificate that fails that check is accepted only
/// if its SHA-256 fingerprint matches the one the user explicitly pinned for
/// this appliance (typical for the appliance's built-in self-signed cert).
class TlsTrust {
  TlsTrust._();

  /// SHA-256 fingerprint of a certificate's DER encoding, formatted as
  /// upper-case hex pairs separated by colons (AB:CD:...).
  static String fingerprintOf(X509Certificate cert) =>
      formatFingerprint(sha256.convert(cert.der).toString());

  static String formatFingerprint(String hex) {
    final clean = normalizeFingerprint(hex).toUpperCase();
    final pairs = <String>[];
    for (var i = 0; i + 1 < clean.length; i += 2) {
      pairs.add(clean.substring(i, i + 2));
    }
    return pairs.join(':');
  }

  /// Lower-case hex without separators, for comparison.
  static String normalizeFingerprint(String fingerprint) =>
      fingerprint.replaceAll(RegExp(r'[^0-9a-fA-F]'), '').toLowerCase();

  static bool matchesPin(X509Certificate cert, String? pinnedSha256) {
    if (pinnedSha256 == null || pinnedSha256.trim().isEmpty) return false;
    return normalizeFingerprint(fingerprintOf(cert)) ==
        normalizeFingerprint(pinnedSha256);
  }

  /// HttpClient that verifies normally and falls back to the pin only.
  static HttpClient createHttpClient({
    String? pinnedSha256,
    SecurityContext? context,
  }) {
    final client = HttpClient(context: context);
    client.badCertificateCallback =
        (X509Certificate cert, String host, int port) =>
            matchesPin(cert, pinnedSha256);
    return client;
  }

  /// Dio instance using [createHttpClient].
  static Dio createDio({
    String? pinnedSha256,
    Duration timeout = const Duration(seconds: 15),
    bool acceptAnyStatus = true,
  }) {
    final dio = Dio(BaseOptions(
      connectTimeout: timeout,
      receiveTimeout: timeout,
      validateStatus: acceptAnyStatus ? (status) => status != null : null,
    ));
    dio.httpClientAdapter = IOHttpClientAdapter(
      createHttpClient: () => createHttpClient(pinnedSha256: pinnedSha256),
    );
    return dio;
  }

  /// Connects to [serverAddress] and returns the certificate it presents,
  /// plus whether the platform trust store accepts it for that host.
  /// Used by setup to show the user what they are about to pin.
  static Future<ServerCertificateInfo> inspectServer(String serverAddress) async {
    final uri = _parseServer(serverAddress);
    X509Certificate? untrustedCert;

    SecureSocket? socket;
    try {
      socket = await SecureSocket.connect(
        uri.host,
        uri.port,
        timeout: const Duration(seconds: 10),
        onBadCertificate: (cert) {
          untrustedCert = cert;
          return false;
        },
      );
      final cert = socket.peerCertificate;
      if (cert == null) {
        throw const TlsException('Server did not present a certificate');
      }
      return ServerCertificateInfo(certificate: cert, trustedBySystem: true);
    } on HandshakeException {
      if (untrustedCert != null) {
        return ServerCertificateInfo(
          certificate: untrustedCert!,
          trustedBySystem: false,
        );
      }
      rethrow;
    } finally {
      socket?.destroy();
    }
  }

  static Uri _parseServer(String serverAddress) {
    var address = serverAddress.trim();
    if (!address.startsWith('http://') && !address.startsWith('https://')) {
      address = 'https://$address';
    }
    final uri = Uri.parse(address);
    return uri.hasPort ? uri : uri.replace(port: 443);
  }

  /// True if [error] (or its message) indicates a certificate verification
  /// failure, so the UI can point the user to the certificate check.
  static bool isCertificateError(Object error) {
    final text = error.toString();
    return error is HandshakeException ||
        text.contains('CERTIFICATE_VERIFY_FAILED') ||
        text.contains('HandshakeException') ||
        text.contains('SSLHandshakeException') ||
        text.contains('CertPathValidatorException') ||
        text.contains('not pinned');
  }
}

class ServerCertificateInfo {
  final X509Certificate certificate;
  final bool trustedBySystem;

  ServerCertificateInfo({
    required this.certificate,
    required this.trustedBySystem,
  });

  String get sha256Fingerprint => TlsTrust.fingerprintOf(certificate);
  String get subject => certificate.subject;
  String get issuer => certificate.issuer;
  DateTime get validFrom => certificate.startValidity;
  DateTime get validUntil => certificate.endValidity;
}
