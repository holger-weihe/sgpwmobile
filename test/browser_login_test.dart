import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/services/browser_login.dart';
import 'package:sgpwmobile/services/login_errors.dart';
import 'package:sgpwmobile/services/certificate_service.dart';
import 'package:sgpwmobile/services/safeguard_service.dart';

/// Sends a GET to the loopback listener, as the browser would after the
/// rSTS redirect. Returns the HTTP status.
Future<int> _browserGet(int port, String pathAndQuery) async {
  final client = HttpClient();
  try {
    final request = await client.getUrl(Uri.parse('http://127.0.0.1:$port$pathAndQuery'));
    final response = await request.close();
    await response.drain<void>();
    return response.statusCode;
  } finally {
    client.close(force: true);
  }
}

void main() {
  group('PkcePair', () {
    test('S256 challenge matches the RFC 7636 example', () {
      expect(
        PkcePair.challengeFor('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      );
    });

    test('generated verifier is 80 base64url characters and unique', () {
      final a = PkcePair.generate();
      final b = PkcePair.generate();
      expect(a.verifier.length, 80);
      expect(RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(a.verifier), isTrue);
      expect(a.verifier, isNot(b.verifier));
      expect(a.challenge, PkcePair.challengeFor(a.verifier));
    });
  });

  group('buildRstsAuthorizeUri', () {
    test('builds the rSTS login URL for a loopback listener', () {
      final uri = buildRstsAuthorizeUri(
        serverAddress: 'spp.example.com/',
        codeChallenge: 'CHALLENGE',
        port: 49152,
      );
      expect(uri.scheme, 'https');
      expect(uri.host, 'spp.example.com');
      expect(uri.path, '/RSTS/Login');
      expect(uri.queryParameters, {
        'response_type': 'code',
        'code_challenge_method': 'S256',
        'code_challenge': 'CHALLENGE',
        'redirect_uri': 'urn:InstalledApplicationTcpListener',
        'port': '49152',
      });
    });

    test('keeps an explicit port and adds provider and username hints', () {
      final uri = buildRstsAuthorizeUri(
        serverAddress: 'https://10.0.0.5:8443',
        codeChallenge: 'C',
        port: 1234,
        rstsProviderId: 'ad.example.com',
        username: 'alice',
      );
      expect(uri.port, 8443);
      expect(uri.queryParameters['primaryProviderId'], 'ad.example.com');
      expect(uri.queryParameters['login_hint'], 'alice');
    });
  });

  group('LoopbackCodeReceiver', () {
    test('returns the code from the rSTS redirect', () async {
      final receiver = await LoopbackCodeReceiver.start();
      expect(await _browserGet(receiver.port, '/?oauth=abc123'), 200);
      expect(await receiver.code, 'abc123');
    });

    test('ignores other requests and keeps waiting', () async {
      final receiver = await LoopbackCodeReceiver.start();
      expect(await _browserGet(receiver.port, '/favicon.ico'), 404);
      expect(await _browserGet(receiver.port, '/?foo=bar'), 404);
      expect(await _browserGet(receiver.port, '/?oauth=right'), 200);
      expect(await receiver.code, 'right');
    });

    test('fails on an error redirect', () async {
      final receiver = await LoopbackCodeReceiver.start();
      final code = receiver.code;
      expect(await _browserGet(receiver.port, '/?error=access_denied'), 200);
      await expectLater(code, throwsA(isA<BrowserLoginException>()));
    });

    test('fails when cancelled or timed out', () async {
      final cancelled = await LoopbackCodeReceiver.start();
      final cancelledCode = cancelled.code;
      cancelled.close();
      await expectLater(
          cancelledCode,
          throwsA(allOf(isA<BrowserLoginCancelledException>(),
              isA<LoginCancelledException>())));

      final timedOut = await LoopbackCodeReceiver.start(
          timeout: const Duration(milliseconds: 50));
      await expectLater(
          timedOut.code,
          throwsA(allOf(isA<BrowserLoginException>(),
              isNot(isA<LoginCancelledException>()))));
    });

    test('gives up soon after the user is back without a code', () async {
      final receiver = await LoopbackCodeReceiver.start();
      receiver.cancelUnlessCodeWithin(const Duration(milliseconds: 50));
      await expectLater(
          receiver.code, throwsA(isA<BrowserLoginCancelledException>()));
    });

    test('a code that arrives within the grace period still wins', () async {
      final receiver = await LoopbackCodeReceiver.start();
      receiver.cancelUnlessCodeWithin(const Duration(seconds: 5));
      expect(await _browserGet(receiver.port, '/?oauth=late-but-ok'), 200);
      expect(await receiver.code, 'late-but-ok');
    });

    test('being back after the code has arrived changes nothing', () async {
      final receiver = await LoopbackCodeReceiver.start();
      expect(await _browserGet(receiver.port, '/?oauth=done'), 200);
      receiver.cancelUnlessCodeWithin(Duration.zero);
      expect(await receiver.code, 'done');
    });
  });

  group('SafeguardService.authenticateWithBrowser', () {
    SafeguardService serviceFor(String address) => SafeguardService(
          serverAddress: address,
          certificateService: CertificateService(),
        );

    test('fails when no browser can be opened', () async {
      final service = serviceFor('spp.example.com');
      await expectLater(
        service.authenticateWithBrowser(openBrowser: (_) async => false),
        throwsA(isA<BrowserLoginException>()),
      );
    });

    test('is cancelled soon after the user returns without logging in',
        () async {
      final service = serviceFor('spp.example.com');
      final returns = StreamController<void>();
      final stopwatch = Stopwatch()..start();
      final login = service.authenticateWithBrowser(
        openBrowser: (_) async {
          // The user closes the login page without logging in.
          returns.add(null);
          return true;
        },
        returnedToApp: returns.stream,
        returnGrace: const Duration(milliseconds: 50),
      );
      await expectLater(login, throwsA(isA<LoginCancelledException>()));
      expect(stopwatch.elapsed, lessThan(const Duration(seconds: 5)));
      expect(returns.hasListener, isFalse);
      await returns.close();
    });

    test('waits for the foreground before exchanging the code', () async {
      // Nothing listens on port 1, so the exchange fails once it runs.
      final service = serviceFor('127.0.0.1:1');
      final foreground = Completer<void>();
      var waited = false;
      var finished = false;
      final login = service.authenticateWithBrowser(
        openBrowser: (url) async {
          final port = int.parse(url.queryParameters['port']!);
          await _browserGet(port, '/?oauth=the-code');
          return true;
        },
        untilInForeground: () {
          waited = true;
          return foreground.future;
        },
      ).whenComplete(() => finished = true);
      login.ignore();

      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(waited, isTrue);
      expect(finished, isFalse);

      foreground.complete();
      await expectLater(
        login,
        throwsA(isA<BrowserLoginException>().having(
            (e) => e.message, 'message', contains('reach the appliance'))),
      );
    });

    test('a cancel while waiting for the foreground stops the login',
        () async {
      final service = serviceFor('127.0.0.1:1');
      final cancel = Completer<void>();
      final login = service.authenticateWithBrowser(
        openBrowser: (url) async {
          final port = int.parse(url.queryParameters['port']!);
          await _browserGet(port, '/?oauth=the-code');
          cancel.complete();
          return true;
        },
        cancel: cancel.future,
        untilInForeground: () => Completer<void>().future,
      );
      await expectLater(login, throwsA(isA<BrowserLoginCancelledException>()));
    });

    test('is cancelled at once when the caller cancels', () async {
      final service = serviceFor('spp.example.com');
      final cancel = Completer<void>();
      final login = service.authenticateWithBrowser(
        openBrowser: (_) async {
          cancel.complete();
          return true;
        },
        cancel: cancel.future,
      );
      await expectLater(login, throwsA(isA<BrowserLoginCancelledException>()));
    });

    test('opens the login URL, receives the code, then exchanges it', () async {
      // Nothing listens on port 1, so the flow gets as far as the code
      // exchange and fails there.
      final service = serviceFor('127.0.0.1:1');
      Uri? opened;
      var closed = false;

      final login = service.authenticateWithBrowser(
        openBrowser: (url) async {
          opened = url;
          // Act as the browser after a successful login.
          final port = int.parse(url.queryParameters['port']!);
          await _browserGet(port, '/?oauth=the-code');
          return true;
        },
        closeBrowser: () async => closed = true,
      );

      await expectLater(
        login,
        throwsA(isA<BrowserLoginException>().having(
            (e) => e.message, 'message', contains('reach the appliance'))),
      );
      expect(opened!.path, '/RSTS/Login');
      expect(opened!.queryParameters['code_challenge']!.length, 43);
      expect(closed, isTrue);
    });
  });
}
