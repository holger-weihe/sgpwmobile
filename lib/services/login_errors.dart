import 'dart:convert';

import 'tls_trust.dart';

/// A Safeguard login failure whose [message] is written for the user.
class SafeguardLoginException implements Exception {
  final String message;
  SafeguardLoginException(this.message);
  @override
  String toString() => message;
}

/// The user cancelled a login (closed the password or browser login dialog).
/// Not an error to report: the app just stays where it was.
class LoginCancelledException implements Exception {
  @override
  String toString() => 'Login cancelled';
}

/// Turns an rSTS token endpoint error response into a message for the user.
///
/// [data] is the response body: a decoded JSON map, a JSON string, or null.
String rstsErrorMessage(int? statusCode, Object? data) {
  String? error;
  String? description;
  Object? body = data;
  if (body is String && body.trim().startsWith('{')) {
    try {
      body = jsonDecode(body);
    } catch (_) {
      // Not JSON: fall through to the generic message.
    }
  }
  if (body is Map) {
    error = body['error']?.toString();
    description = body['error_description']?.toString().trim();
  }

  if (error == 'unsupported_grant_type' ||
      (description != null &&
          description.toLowerCase().contains('grant type is not allowed'))) {
    return 'This appliance does not allow password login. Ask your Safeguard '
        'administrator to allow it, or use browser login instead.';
  }
  // rSTS reports a wrong password as invalid_request with "Access denied.".
  if (error == 'invalid_grant' ||
      (description != null &&
          description.toLowerCase().replaceAll('.', '') == 'access denied')) {
    return 'The username or password is wrong, or the account is locked or '
        'disabled.';
  }
  if (description != null && description.isNotEmpty) {
    return 'The appliance rejected the login: $description';
  }
  return statusCode != null
      ? 'The appliance rejected the login (HTTP $statusCode).'
      : 'The appliance rejected the login.';
}

/// Shown when the appliance's TLS certificate is not trusted.
const untrustedCertificateMessage =
    'The appliance\'s certificate is not trusted. Open Safeguard Setup and '
    'use "Check server certificate" to review and trust it.';

/// A message for the user from any login error: the text of a
/// [SafeguardLoginException], [untrustedCertificateMessage] for a TLS
/// certificate failure, otherwise the error text without the "Exception: "
/// prefixes that nested rethrows add.
String loginErrorMessage(Object error) {
  if (error is SafeguardLoginException) return error.message;
  if (TlsTrust.isCertificateError(error)) return untrustedCertificateMessage;
  return error.toString().replaceAll('Exception: ', '').trim();
}
