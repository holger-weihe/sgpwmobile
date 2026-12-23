import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/services/login_errors.dart';

void main() {
  group('rstsErrorMessage', () {
    test('password grant disabled on the appliance (real rSTS response)', () {
      final message = rstsErrorMessage(400, {
        'error': 'invalid_request',
        'error_description':
            'OAuth2 resource owner password credentials grant type is not allowed.',
        'success': false,
      });
      expect(message, contains('does not allow password login'));
      expect(message, contains('browser login'));
      expect(message, isNot(contains('{')));
    });

    test('unsupported_grant_type', () {
      expect(
        rstsErrorMessage(400, {'error': 'unsupported_grant_type'}),
        contains('does not allow password login'),
      );
    });

    test('wrong credentials', () {
      expect(
        rstsErrorMessage(400, {
          'error': 'invalid_grant',
          'error_description': 'Access denied.',
        }),
        contains('username or password is wrong'),
      );
    });

    test('wrong password as rSTS reports it (real response)', () {
      expect(
        rstsErrorMessage(400, {
          'error': 'invalid_request',
          'error_description': 'Access denied.',
          'success': false,
        }),
        contains('username or password is wrong'),
      );
    });

    test('other errors show the server description, not the raw body', () {
      final message = rstsErrorMessage(400, {
        'error': 'invalid_scope',
        'error_description': 'Unknown provider.',
      });
      expect(message, 'The appliance rejected the login: Unknown provider.');
    });

    test('JSON string body is decoded', () {
      expect(
        rstsErrorMessage(
            400, '{"error":"invalid_grant","error_description":"x"}'),
        contains('username or password is wrong'),
      );
    });

    test('no usable body falls back to the status code', () {
      expect(rstsErrorMessage(503, '<html>busy</html>'),
          'The appliance rejected the login (HTTP 503).');
      expect(rstsErrorMessage(null, null),
          'The appliance rejected the login.');
    });
  });

  group('loginErrorMessage', () {
    test('returns the text of a SafeguardLoginException', () {
      expect(loginErrorMessage(SafeguardLoginException('Plain text.')),
          'Plain text.');
    });

    test('strips nested "Exception: " prefixes', () {
      final nested = Exception(
          'Password authentication failed: ${Exception('Token verification failed')}');
      expect(loginErrorMessage(nested),
          'Password authentication failed: Token verification failed');
    });

    test('points to the certificate check for an untrusted certificate', () {
      // The text the vault showed after an upgrade, before the certificate
      // was trusted in Setup.
      final tlsError = Exception(
          'Password authentication failed: DioException [unknown]: null\n'
          'Error: HandshakeException: Handshake error in client (OS Error: \n'
          '\tCERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate');
      expect(loginErrorMessage(tlsError), untrustedCertificateMessage);
    });
  });
}
