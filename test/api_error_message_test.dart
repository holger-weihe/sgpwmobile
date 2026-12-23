import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/models/api_request.dart';

void main() {
  group('apiErrorMessage', () {
    test('uses the Safeguard Message and Code from a JSON error', () {
      // The reply the appliance sent for GET /service/core/v4/Users as a normal user.
      const body =
          '{"Code":60108,"Message":"Authorization is required for this request.","InnerError":null}';
      expect(
        apiErrorMessage(403, body),
        'HTTP 403 Forbidden: Authorization is required for this request. (code 60108)',
      );
    });

    test('falls back to the HTTP status when the body is empty', () {
      expect(apiErrorMessage(404, ''), 'HTTP 404 Not Found');
      expect(apiErrorMessage(404, null), 'HTTP 404 Not Found');
      expect(apiErrorMessage(404, '   '), 'HTTP 404 Not Found');
    });

    test('shows an unknown status without a reason phrase', () {
      expect(apiErrorMessage(418, ''), 'HTTP 418');
    });

    test('shows a plain-text body as it is', () {
      expect(apiErrorMessage(500, 'Something broke'),
          'HTTP 500 Internal Server Error: Something broke');
    });

    test('shortens a long body', () {
      final message = apiErrorMessage(502, 'x' * 1000);
      expect(message.length, lessThan(340));
      expect(message.endsWith('…'), isTrue);
    });

    test('uses error_description from an OAuth-style error', () {
      expect(
        apiErrorMessage(400, '{"error":"invalid_request","error_description":"Access denied."}'),
        'HTTP 400 Bad Request: Access denied.',
      );
    });

    test('shows JSON without a Message as it is', () {
      expect(apiErrorMessage(409, '{"Foo":1}'), 'HTTP 409 Conflict: {"Foo":1}');
    });
  });
}
