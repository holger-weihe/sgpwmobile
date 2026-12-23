import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

import '../utils/app_log.dart';
import 'login_errors.dart';

/// Building blocks for Safeguard's interactive browser login: the OAuth 2.0
/// authorization code flow with PKCE (RFC 7636), as the rSTS implements it
/// for installed applications (the same flow safeguard-ps uses for
/// `Connect-Safeguard -Browser`):
///
/// 1. The app listens on a loopback port.
/// 2. It opens the rSTS login page in a browser:
///    ```
///    https://APPLIANCE/RSTS/Login?response_type=code
///      &code_challenge_method=S256&code_challenge=CHALLENGE
///      &redirect_uri=urn:InstalledApplicationTcpListener&port=PORT
///    ```
/// 3. After the user logs in, the rSTS sends the browser to
///    `http://localhost:PORT/?oauth=CODE`.
/// 4. The app exchanges the code and the PKCE verifier at
///    `/RSTS/oauth2/token` for an rSTS access token.

/// A PKCE code verifier and its S256 code challenge.
class PkcePair {
  final String verifier;
  final String challenge;

  const PkcePair(this.verifier, this.challenge);

  /// New random verifier: 60 random bytes, base64url without padding
  /// (80 characters, within RFC 7636's 43 to 128).
  factory PkcePair.generate([Random? random]) {
    final rng = random ?? Random.secure();
    final bytes = List<int>.generate(60, (_) => rng.nextInt(256));
    final verifier = _base64UrlNoPad(bytes);
    return PkcePair(verifier, challengeFor(verifier));
  }

  /// S256 challenge: base64url(SHA-256(ASCII(verifier))) without padding.
  static String challengeFor(String verifier) =>
      _base64UrlNoPad(sha256.convert(ascii.encode(verifier)).bytes);

  static String _base64UrlNoPad(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');
}

/// The redirect URI the rSTS uses for a loopback listener on the device.
const String rstsLoopbackRedirectUri = 'urn:InstalledApplicationTcpListener';

/// The redirect URI sent with the token exchange (as safeguard-ps does).
const String rstsInstalledAppRedirectUri = 'urn:InstalledApplication';

/// The rSTS login page URL that starts the browser login.
///
/// [rstsProviderId] preselects an identity provider and [username] fills in
/// the login name; both are optional.
Uri buildRstsAuthorizeUri({
  required String serverAddress,
  required String codeChallenge,
  required int port,
  String? rstsProviderId,
  String? username,
}) {
  var base = serverAddress.trim();
  if (!base.startsWith('http://') && !base.startsWith('https://')) {
    base = 'https://$base';
  }
  while (base.endsWith('/')) {
    base = base.substring(0, base.length - 1);
  }
  final authority = Uri.parse(base);
  return Uri(
    scheme: 'https',
    host: authority.host,
    port: authority.hasPort ? authority.port : null,
    path: '/RSTS/Login',
    queryParameters: {
      'response_type': 'code',
      'code_challenge_method': 'S256',
      'code_challenge': codeChallenge,
      'redirect_uri': rstsLoopbackRedirectUri,
      'port': '$port',
      if (rstsProviderId != null && rstsProviderId.isNotEmpty)
        'primaryProviderId': rstsProviderId,
      if (username != null && username.isNotEmpty) 'login_hint': username,
    },
  );
}

/// Thrown when the browser login is cancelled, fails or times out.
class BrowserLoginException implements Exception {
  final String message;
  BrowserLoginException(this.message);
  @override
  String toString() => message;
}

/// The user left the browser login without finishing it, or cancelled it in
/// the app. It is both a [BrowserLoginException] and a
/// [LoginCancelledException], so callers can treat it as a plain cancel.
class BrowserLoginCancelledException extends BrowserLoginException
    implements LoginCancelledException {
  BrowserLoginCancelledException() : super('Browser login cancelled');
}

/// Waits on a loopback port for the rSTS redirect that carries the
/// authorization code.
///
/// Listens on 127.0.0.1 (and ::1 on the same port, where available, since
/// the browser may resolve `localhost` to either) on a random free port.
/// Only `GET /?oauth=<code>` completes the login; `GET /?error=...` fails
/// it; anything else gets a 404. The listener closes after the first
/// result, on [close], or after the timeout.
class LoopbackCodeReceiver {
  final List<HttpServer> _servers;
  final Completer<String> _code = Completer<String>();
  Timer? _timer;
  Timer? _graceTimer;

  LoopbackCodeReceiver._(this._servers) {
    // A failure (cancel, timeout) may happen before anyone waits for the
    // code; don't let it surface as an unhandled error. Callers that wait
    // on [code] still get it.
    _code.future.ignore();
  }

  /// The port to pass to the rSTS.
  int get port => _servers.first.port;

  /// Completes with the authorization code, or with a
  /// [BrowserLoginException].
  Future<String> get code => _code.future;

  static Future<LoopbackCodeReceiver> start({
    Duration timeout = const Duration(minutes: 5),
  }) async {
    final v4 = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final servers = <HttpServer>[v4];
    try {
      servers.add(await HttpServer.bind(InternetAddress.loopbackIPv6, v4.port,
          v6Only: true));
    } catch (_) {
      // No IPv6 loopback, or the port is taken there: IPv4 is enough.
    }
    final receiver = LoopbackCodeReceiver._(servers);
    for (final server in servers) {
      server.listen(receiver._handle, onError: (_) {});
    }
    receiver._timer = Timer(timeout, () {
      receiver._fail('The browser login timed out. Please try again.');
    });
    return receiver;
  }

  Future<void> _handle(HttpRequest request) async {
    final response = request.response;
    try {
      final params = request.uri.queryParameters;
      if (request.method != 'GET' || request.uri.path != '/' || _code.isCompleted) {
        response.statusCode = HttpStatus.notFound;
        return;
      }
      final code = params['oauth'];
      final error = params['error'];
      if (code != null && code.isNotEmpty) {
        _writePage(response, 'Login complete',
            'You are logged in. You can close this page and return to the app.');
        _complete(code);
      } else if (error != null) {
        _writePage(response, 'Login failed',
            'The login did not complete. You can close this page and return to the app.');
        final description = params['error_description'];
        _fail('Browser login failed: ${description ?? error}');
      } else {
        response.statusCode = HttpStatus.notFound;
      }
    } finally {
      await response.close();
    }
  }

  void _writePage(HttpResponse response, String title, String text) {
    response.statusCode = HttpStatus.ok;
    response.headers.contentType = ContentType.html;
    response.headers.set('Cache-Control', 'no-store');
    response.write('<!DOCTYPE html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>$title</title></head>'
        '<body style="font-family: sans-serif; padding: 2em;">'
        '<h2>$title</h2><p>$text</p></body></html>');
  }

  void _complete(String code) {
    if (_code.isCompleted) return;
    _code.complete(code);
    _shutDown();
  }

  void _fail(String message) => _failWith(BrowserLoginException(message));

  void _failWith(BrowserLoginException error) {
    if (_code.isCompleted) return;
    _code.completeError(error);
    _shutDown();
  }

  /// Stop waiting. A pending [code] fails with a
  /// [BrowserLoginCancelledException].
  void close() => _failWith(BrowserLoginCancelledException());

  /// The user is back in the app. If no code arrives within [grace], they
  /// left the login page without finishing it: stop waiting. After a
  /// finished login the rSTS redirect reaches the listener while the login
  /// page is still open, so the code is already there by then.
  void cancelUnlessCodeWithin(Duration grace) {
    if (_code.isCompleted) return;
    _graceTimer?.cancel();
    _graceTimer = Timer(grace, close);
  }

  void _shutDown() {
    _timer?.cancel();
    _graceTimer?.cancel();
    // Let the response to the browser go out before closing.
    Future<void>.delayed(const Duration(milliseconds: 200), () async {
      for (final server in _servers) {
        try {
          await server.close(force: true);
        } catch (e) {
          appLog('[BROWSER_LOGIN] Could not close listener: $e');
        }
      }
    });
  }
}
