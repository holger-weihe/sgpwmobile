import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import '../models/auth_token.dart';
import '../models/api_request.dart';
import '../models/account_tree.dart';
import '../models/cached_password.dart';
import 'certificate_service.dart';
import 'database_service.dart';
import 'data_encryption_service.dart';
import 'browser_auth_service.dart';
import 'tls_trust.dart';
import 'package:sgpwmobile/utils/app_log.dart';

class SafeguardService {
  final String serverAddress;
  final CertificateService certificateService;
  final DatabaseService? databaseService;
  final DataEncryptionService? dataEncryptionService;
  final String? username; // Current logged-in user

  /// SHA-256 fingerprint of the appliance certificate the user chose to trust
  /// (see TlsTrust). Null means only the OS trust store is accepted.
  final String? pinnedCertSha256;

  static const platform = MethodChannel('com.example.sgpwmobile/tls');
  
  AuthToken? _currentToken;
  AuthToken? _passwordAuthToken;
  BrowserAuthData? _browserAuthData;
  late Dio _dio;
  String? _certPath;
  String? _keyPath;

  SafeguardService({
    required this.serverAddress,
    required this.certificateService,
    this.databaseService,
    this.dataEncryptionService,
    this.username,
    this.pinnedCertSha256,
  }) {
    _dio = _createDioClient();
  }

  /// Create the default Dio client (verified TLS, optional certificate pin)
  Dio _createDioClient() {
    return TlsTrust.createDio(
      pinnedSha256: pinnedCertSha256,
      timeout: const Duration(seconds: 30),
      acceptAnyStatus: false,
    );
  }

  /// Write certificate and key PEM strings to temporary files
  /// Combines certificate and key into a single file for some SSL implementations
  Future<Map<String, String>> _writeCertificatesToTempFiles(String certPem, String keyPem) async {
    try {
      final tempDir = await getTemporaryDirectory();
      final certFile = File('${tempDir.path}/client_cert.pem');
      final keyFile = File('${tempDir.path}/client_key.pem');
      final combinedFile = File('${tempDir.path}/client_combined.pem');
      
      // Write separate files
      await certFile.writeAsString(certPem);
      await keyFile.writeAsString(keyPem);
      
      // Also write combined file (key + cert) - some SSL implementations prefer this
      final combined = '$keyPem\n$certPem';
      await combinedFile.writeAsString(combined);
      
      appLog('[TLS] Wrote certificate to: ${certFile.path}');
      appLog('[TLS] Wrote private key to: ${keyFile.path}');
      appLog('[TLS] Wrote combined cert+key to: ${combinedFile.path}');
      
      return {
        'certPath': certFile.path,
        'keyPath': keyFile.path,
        'combinedPath': combinedFile.path,
      };
    } catch (e) {
      appLog('[TLS] Error writing temporary certificate files: $e');
      rethrow;
    }
  }

  /// Get the full server URL
  String _getServerUrl(String path) {
    String base = serverAddress;
    if (!base.startsWith('http://') && !base.startsWith('https://')) {
      base = 'https://$base';
    }
    if (base.endsWith('/')) {
      base = base.substring(0, base.length - 1);
    }
    return '$base$path';
  }

  /// Generate PKCE code verifier (43-128 characters of unreserved characters)
  String _generateCodeVerifier() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    final random = math.Random.secure();
    return List.generate(128, (index) => chars[random.nextInt(chars.length)]).join();
  }

  /// Generate PKCE code challenge from verifier using SHA256
  String _generateCodeChallenge(String codeVerifier) {
    final bytes = utf8.encode(codeVerifier);
    final digest = sha256.convert(bytes);
    // Base64 URL encode without padding
    return base64Url.encode(digest.bytes).replaceAll('=', '');
  }

  /// Authenticate using OAuth2 with PKCE (simplified for cert-based auth)
  /// Since certificate proves identity, skip authorization code and request token directly
  Future<AuthToken> authenticateWithPkce() async {
    try {
      appLog('[AUTH_PKCE] Starting OAuth2 PKCE authentication with cert-based client...');
      
      // Generate PKCE parameters
      final codeVerifier = _generateCodeVerifier();
      final codeChallenge = _generateCodeChallenge(codeVerifier);
      appLog('[AUTH_PKCE] Generated code verifier (length: ${codeVerifier.length}) and challenge');
      
      // With certificate-based auth, request token directly without authorization code step
      final apiToken = await _requestOAuth2Token(codeVerifier, codeChallenge);
      appLog('[AUTH_PKCE] Got API token, expires at: ${apiToken.expiresAt}');
      
      _currentToken = apiToken;
      return apiToken;
    } catch (e) {
      appLog('[AUTH_PKCE] PKCE authentication failed: $e');
      throw Exception('PKCE authentication failed: $e');
    }
  }

  /// Request OAuth2 token directly using PKCE (cert auth proves identity, no auth code needed)
  Future<AuthToken> _requestOAuth2Token(String codeVerifier, String codeChallenge) async {
    try {
      // Try multiple possible OAuth2 token endpoints
      final possibleUrls = [
        _getServerUrl('/oauth2/token'),
        _getServerUrl('/RSTS/oauth2/token'),
      ];

      for (final url in possibleUrls) {
        try {
          appLog('[AUTH_PKCE] Attempting token request to: $url');
          final token = await _tryOAuth2TokenEndpoint(url, codeVerifier, codeChallenge);
          appLog('[AUTH_PKCE] Successfully obtained token from $url');
          return token;
        } catch (e) {
          appLog('[AUTH_PKCE] Token endpoint $url failed: $e');
          // Continue to next URL
        }
      }
      
      throw Exception('All OAuth2 token endpoints failed');
    } catch (e) {
      appLog('[AUTH_PKCE] Error requesting OAuth2 token: $e');
      rethrow;
    }
  }

  /// Try a specific OAuth2 token endpoint with PKCE
  Future<AuthToken> _tryOAuth2TokenEndpoint(
    String url,
    String codeVerifier,
    String codeChallenge,
  ) async {
    final headers = {
      'Accept': 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    };

    // With certificate-based auth, use client_credentials or implicit flow with PKCE
    final body = {
      'grant_type': 'client_credentials',  // Or 'implicit' with code_challenge
      'code_verifier': codeVerifier,
      'code_challenge': codeChallenge,
      'client_id': 'SPPMobileApp',
      'scope': 'openid profile offline_access',
    };

    final formBody = body.entries
        .map((e) => '${Uri.encodeComponent(e.key)}=${Uri.encodeComponent(e.value)}')
        .join('&');

    final response = await _makeNativeHttpsRequest(
      url: url,
      method: 'POST',
      headers: headers,
      body: formBody,
    );

    if (response['statusCode'] == 200) {
      final data = jsonDecode(response['body'] as String) as Map<String, dynamic>;
      appLog('[AUTH_PKCE] Token response received (contains: ${data.keys.join(', ')})');
      return AuthToken.fromJson(data);
    } else {
      throw Exception(
        'Token request failed (${response['statusCode']}): ${response['body']}',
      );
    }
  }

  /// Authenticate using username and password (Resource Owner Password Credentials)
  /// Three-step flow: RSTS token -> API token -> Verification
  /// Mirrors Java SDK pattern: Safeguard.connect(appliance, provider, username, password, null, true)
  /// Uses RstsProviderId from provider lookup for correct scope construction
  Future<AuthToken> authenticateWithPassword({
    required String providerName,
    required String rstsProviderId,
    required String username,
    required String password,
  }) async {
    try {
      appLog('[AUTH_PASSWORD] Starting password authentication for user: $username on provider: $providerName ($rstsProviderId)');
      
      // Step 1: Get RSTS token using password grant
      final rstsToken = await _requestRstsTokenWithPassword(rstsProviderId, username, password);
      appLog('[AUTH_PASSWORD] ✓ Got RSTS token (${rstsToken.length} chars)');
      
      // Step 2: Exchange RSTS token for Safeguard API token
      final apiToken = await _exchangeRstsTokenForApiToken(rstsToken);
      appLog('[AUTH_PASSWORD] ✓ Got API token, expires at: ${apiToken.expiresAt}');
      
      // Step 3: Verify token works
      await _verifyApiTokenWorks(apiToken.userToken);
      appLog('[AUTH_PASSWORD] ✓ Token verified successfully');
      
      _currentToken = apiToken;
      return apiToken;
    } catch (e) {
      appLog('[AUTH_PASSWORD] ✗ Password authentication failed: $e');
      throw Exception('Password authentication failed: $e');
    }
  }

  /// Request RSTS token using Resource Owner Password Credentials flow
  /// Uses Dio with relaxed certificate validation for self-signed certs
  Future<String> _requestRstsTokenWithPassword(
    String rstsProviderId,
    String username,
    String password,
  ) async {
    try {
      final rstsUrl = _getServerUrl('/RSTS/oauth2/token');
      appLog('[RSTS] Requesting token from: $rstsUrl');
      appLog('[RSTS] RstsProviderId: $rstsProviderId, Username: $username');
      
      // Verified TLS: system trust store, or the user-pinned appliance certificate
      final dio = TlsTrust.createDio(pinnedSha256: pinnedCertSha256);

      final body = {
        'grant_type': 'password',
        'username': username,
        'password': password,
        'scope': 'rsts:sts:primaryproviderid:$rstsProviderId',
      };

      final formBody = body.entries
          .map((e) => '${Uri.encodeComponent(e.key)}=${Uri.encodeComponent(e.value)}')
          .join('&');

      appLog('[RSTS] Sending password grant request...');
      final response = await dio.post(
        rstsUrl,
        data: formBody,
        options: Options(
          contentType: 'application/x-www-form-urlencoded',
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'SGPWMobile/1.0',
          },
        ),
      );

      appLog('[RSTS] Response status: ${response.statusCode}');
      
      if (response.statusCode == 200) {
        final data = response.data as Map<String, dynamic>;
        final token = data['access_token'] as String?;
        if (token != null && token.isNotEmpty) {
          appLog('[RSTS] ✓ Token obtained (${token.length} chars)');
          return token;
        }
        throw Exception('Response does not contain access_token');
      } else if (response.statusCode == 400) {
        final errorBody = response.data.toString();
        appLog('[RSTS] ✗ 400 Bad Request: $errorBody');
        if (errorBody.contains('invalid_grant')) {
          throw Exception(
            'Invalid credentials or Resource Owner Grant is disabled on the appliance. '
            'Please verify credentials or contact your Safeguard administrator.',
          );
        }
        throw Exception('Invalid request: $errorBody');
      } else {
        throw Exception(
          'RSTS token request failed (${response.statusCode}): ${response.data}',
        );
      }
    } on DioException catch (e) {
      appLog('[RSTS] ✗ DioException: $e');
      if (e.response?.statusCode == 400) {
        final errorBody = e.response?.data.toString() ?? '';
        if (errorBody.contains('invalid_grant')) {
          throw Exception(
            'Invalid credentials or Resource Owner Grant is disabled on the appliance. '
            'Please verify credentials or contact your Safeguard administrator.',
          );
        }
      }
      rethrow;
    } catch (e) {
      appLog('[RSTS] ✗ Error: $e');
      rethrow;
    }
  }

  /// Set browser authentication data captured from WebView
  void setBrowserAuthData(BrowserAuthData? authData) {
    _browserAuthData = authData;
    appLog('[AUTH] Browser auth data set: ${authData?.method}');
  }

  /// Set API token from password authentication for use in API requests
  /// This allows password-authenticated users to make API calls
  void setPasswordAuthToken(AuthToken? token) {
    _passwordAuthToken = token;
    if (token != null) {
      appLog('[AUTH] Password auth token set (expires: ${token.expiresAt})');
    } else {
      appLog('[AUTH] Password auth token cleared');
    }
  }

  /// Try to authenticate using browser-captured credentials first
  /// Falls back to certificate-based PKCE if browser auth fails
  Future<AuthToken?> authenticateWithBrowserOrPkce() async {
    try {
      appLog('[AUTH] Starting hybrid authentication (browser -> PKCE fallback)');
      
      // First, try using saved browser authentication
      if (_browserAuthData != null && _browserAuthData!.isValid && !_browserAuthData!.isExpired) {
        appLog('[AUTH] Using cached browser auth: ${_browserAuthData!.method}');
        final token = await _authenticateWithBrowserData(_browserAuthData!);
        if (token != null) {
          _currentToken = token;
          return token;
        }
      }
      
      // Check for recently saved browser auth in secure storage
      final browserAuthService = BrowserAuthService();
      final savedAuth = await browserAuthService.getSavedAuthData();
      if (savedAuth != null && savedAuth.isValid && !savedAuth.isExpired) {
        appLog('[AUTH] Using saved browser auth: ${savedAuth.method}');
        _browserAuthData = savedAuth;
        final token = await _authenticateWithBrowserData(savedAuth);
        if (token != null) {
          _currentToken = token;
          return token;
        }
      }
      
      // Fall back to PKCE with certificates
      appLog('[AUTH] Browser auth failed, falling back to PKCE');
      final token = await authenticateWithPkce();
      return token;
    } catch (e) {
      appLog('[AUTH] Hybrid authentication failed: $e');
      return null;
    }
  }

  /// Authenticate using captured browser credentials
  Future<AuthToken?> _authenticateWithBrowserData(BrowserAuthData browserAuth) async {
    try {
      appLog('[AUTH_BROWSER] Attempting authentication with ${browserAuth.method}');
      
      // **NEW PATH**: rSTS token from WebView browser auth
      if (browserAuth.method == 'webview_rsts_token' && browserAuth.token != null && browserAuth.token!.isNotEmpty) {
        appLog('[AUTH_BROWSER] 🔐 Got rSTS token from browser authentication (${browserAuth.token!.length} chars)');
        appLog('[AUTH_BROWSER] Exchanging rSTS token for SPP API token...');
        try {
          final token = await _exchangeRstsTokenForApiToken(browserAuth.token!);
          appLog('[AUTH_BROWSER] ✅ Successfully exchanged rSTS token for API token');
          return token;
        } catch (e) {
          appLog('[AUTH_BROWSER] ❌ Failed to exchange rSTS token: $e');
          appLog('[AUTH_BROWSER] Falling back to certificate authentication...');
          return null; // Fall back to certificates
        }
      }
      
      // **EXISTING PATH**: OAuth token captured directly (if any)
      if (browserAuth.token != null && browserAuth.token!.isNotEmpty && browserAuth.method != 'webview_session') {
        appLog('[AUTH_BROWSER] OAuth token captured (${browserAuth.token!.length} chars), validating token...');
        final token = await _validateBrowserToken(browserAuth.token!);
        if (token != null) {
          appLog('[AUTH_BROWSER] ✓ Token validation successful');
          return token;
        }
        appLog('[AUTH_BROWSER] Token validation failed');
      }
      
      // **FALLBACK**: WebView session only (without rSTS token)
      if (browserAuth.method == 'webview_session') {
        appLog('[AUTH_BROWSER] ⚠️ WebView session detected (no OAuth token available)');
        appLog('[AUTH_BROWSER] ℹ️ WebView cookies are isolated on Android and cannot be used by HTTP client');
        appLog('[AUTH_BROWSER] ℹ️ Certificate-based authentication is required');
        return null;
      }
      
      // **FALLBACK**: OAuth code exchange (if captured)
      if (browserAuth.oauthCode != null && browserAuth.oauthCode!.isNotEmpty) {
        appLog('[AUTH_BROWSER] Exchanging OAuth code...');
        final token = await _exchangeOAuthCode(browserAuth.oauthCode!, browserAuth.sessionId);
        if (token != null) {
          appLog('[AUTH_BROWSER] ✓ OAuth exchange successful');
          return token;
        }
      }
      
      // **FALLBACK**: Try using cookies/session
      if (browserAuth.cookies != null && browserAuth.cookies!.isNotEmpty) {
        appLog('[AUTH_BROWSER] Attempting session authentication with extracted cookies...');
        final token = await _authenticateWithCookies(browserAuth.cookies!);
        if (token != null) {
          appLog('[AUTH_BROWSER] ✓ Session authentication successful');
          return token;
        }
      }
      
      appLog('[AUTH_BROWSER] ✗ Browser authentication not available - use certificates instead');
      return null;
    } catch (e) {
      appLog('[AUTH_BROWSER] Error: $e');
      return null;
    }
  }

  /// Try authenticating using WebView session (system cookies or extracted cookies)
  Future<AuthToken?> _tryWebViewSessionAuth() async {
    try {
      appLog('[AUTH_BROWSER] Making request relying on WebView session...');
      
      // If we have extracted cookies, use them explicitly
      appLog('[AUTH_BROWSER] Checking for extracted cookies (present: ${_browserAuthData?.cookies != null})');
      if (_browserAuthData?.cookies != null && _browserAuthData!.cookies!.isNotEmpty && _browserAuthData!.cookies != 'webview-session-authenticated') {
        final cookieLength = _browserAuthData!.cookies!.length;
        appLog('[AUTH_BROWSER] Found extracted cookies: $cookieLength bytes');
        
        // Check if cookies are meaningful (more than just whitespace)
        if (cookieLength > 5) {
          appLog('[AUTH_BROWSER] Using explicit cookies from WebView extraction');
          final token = await _authenticateWithCookies(_browserAuthData!.cookies!);
          if (token != null) {
            appLog('[AUTH_BROWSER] ✓ Authentication succeeded with extracted cookies');
            return token;
          }
          appLog('[AUTH_BROWSER] ✗ Authentication failed even with extracted cookies');
        } else {
          appLog('[AUTH_BROWSER] ⚠️ Extracted cookies too small ($cookieLength bytes) - likely HttpOnly, cannot send via Cookie header');
          appLog('[AUTH_BROWSER] ℹ️ ANDROID LIMITATION: WebView session cookies isolated from system HTTP client');
        }
      } else {
        appLog('[AUTH_BROWSER] ⚠️ No meaningful cookies extracted (HttpOnly cookies not accessible to JavaScript)');
      }
      
      // Otherwise, rely on system HTTP client having access to system cookies
      appLog('[AUTH_BROWSER] Making unauthenticated request to rely on system cookies...');
      
      // Try to get /Me endpoint without explicit credentials
      // Dio should automatically send cookies from system cookie jar
      final response = await _dio.get(
        _getServerUrl('/service/core/v4/Me'),
        options: Options(
          headers: {
            'Content-Type': 'application/json',
          },
          validateStatus: (status) => status != null && status < 500,
        ),
      );
      
      appLog('[AUTH_BROWSER] /Me response status: ${response.statusCode}');
      
      if (response.statusCode == 200) {
        // User is authenticated, try to exchange for a real token
        appLog('[AUTH_BROWSER] ✓ User is authenticated via system cookies');
        
        // Try to get a token via OAuth or other means
        // For now, return a marker that indicates successful auth
        // The actual token will be obtained when needed
        try {
          // Try to call the OAuth endpoint or token endpoint with the session
          // For Safeguard, we might need to call /oauth2/token or /api/authenticate
          final tokenResponse = await _dio.post(
            _getServerUrl('/oauth2/token'),
            data: {
              'grant_type': 'client_credentials',
              'client_id': 'SPPMobileApp',
            },
            options: Options(
              validateStatus: (status) => status != null && status < 500,
            ),
          );
          
          if (tokenResponse.statusCode == 200) {
            appLog('[AUTH_BROWSER] ✓ Token obtained from OAuth endpoint');
            final tokenData = tokenResponse.data as Map<dynamic, dynamic>;
            return AuthToken.fromJson(Map<String, dynamic>.from(tokenData));
          }
        } catch (e) {
          appLog('[AUTH_BROWSER] Could not get token from OAuth: $e');
        }
        
        // If OAuth failed but /Me worked, that means session is valid
        // Return a marker token
        appLog('[AUTH_BROWSER] Session valid but no token obtained, creating marker token');
        return AuthToken(
          userToken: 'webview-session-authenticated',
          status: 'Success',
          webClientInactivityTimeout: 2880,
          desktopClientInactivityTimeout: 1440,
          issuedAt: DateTime.now(),
          expiresAt: DateTime.now().add(Duration(hours: 1)),
        );
      } else if (response.statusCode == 401) {
        appLog('[AUTH_BROWSER] 401 Unauthorized - WebView session not valid or cookies not transmitted');
        appLog('[AUTH_BROWSER] ⚠️ IMPORTANT: System HTTP client does not have access to WebView cookies');
        appLog('[AUTH_BROWSER] This is expected on Android - WebView has isolated cookie storage');
        return null;
      } else {
        appLog('[AUTH_BROWSER] /Me returned ${response.statusCode}: ${response.statusMessage}');
        return null;
      }
    } catch (e) {
      appLog('[AUTH_BROWSER] WebView session auth error: $e');
      return null;
    }
  }


  /// Validate a token with the Safeguard API
  Future<AuthToken?> _validateBrowserToken(String token) async {
    try {
      appLog('[AUTH_BROWSER] Validating OAuth token (${token.length} chars)...');
      
      // First, treat the JWT token as the auth token
      // Create a temporary AuthToken from the raw JWT
      try {
        // Try to use the token directly by calling /Me with it
        final headers = {
          'Authorization': 'Bearer $token',
          'Content-Type': 'application/json',
        };
        
        final response = await _dio.get(
          _getServerUrl('/service/core/v4/Me'),
          options: Options(
            headers: headers,
            validateStatus: (status) => status != null && status < 500,
          ),
        );
        
        if (response.statusCode == 200) {
          appLog('[AUTH_BROWSER] ✓ Token is valid - /Me endpoint authenticated successfully');
          // Token works! Create an AuthToken from it
          // The JWT itself IS the token we need
          return AuthToken(
            userToken: token,
            status: 'Success',
            webClientInactivityTimeout: 2880,
            desktopClientInactivityTimeout: 1440,
            issuedAt: DateTime.now(),
            expiresAt: DateTime.now().add(Duration(hours: 24)),
          );
        } else if (response.statusCode == 401) {
          appLog('[AUTH_BROWSER] Token validation failed: 401 Unauthorized');
          return null;
        } else {
          appLog('[AUTH_BROWSER] Token validation error: ${response.statusCode} ${response.statusMessage}');
        }
      } catch (e) {
        appLog('[AUTH_BROWSER] Error validating token: $e');
      }
      
      return null;
    } catch (e) {
      appLog('[AUTH_BROWSER] Token validation error: $e');
      return null;
    }
  }

  /// Exchange OAuth authorization code for token
  Future<AuthToken?> _exchangeOAuthCode(String code, String? state) async {
    try {
      final body = {
        'grant_type': 'authorization_code',
        'code': code,
        'state': state,
        'client_id': 'SPPMobileApp',
        'redirect_uri': 'sgpwmobile://oauth/callback',
      };
      
      final response = await _dio.post(
        _getServerUrl('/oauth2/token'),
        data: body,
      );
      
      if (response.statusCode == 200) {
        return AuthToken.fromJson(response.data);
      }
    } catch (e) {
      appLog('[AUTH_BROWSER] OAuth exchange error: $e');
    }
    
    return null;
  }

  /// Authenticate using browser cookies/session
  Future<AuthToken?> _authenticateWithCookies(String cookies) async {
    try {
      final headers = {
        'Cookie': cookies,
        'Content-Type': 'application/json',
      };
      
      // Request token using session cookies
      final response = await _dio.post(
        _getServerUrl('/api/authenticate'),
        options: Options(headers: headers),
      );
      
      if (response.statusCode == 200) {
        return AuthToken.fromJson(response.data);
      }
    } catch (e) {
      appLog('[AUTH_BROWSER] Cookie authentication error: $e');
    }
    
    return null;
  }

  /// Make API request with browser auth credentials if available
  Future<Response<T>> _makeRequestWithBrowserAuth<T>(
    String method,
    String url,
    Options? options,
    dynamic data,
  ) async {
    final finalOptions = options ?? Options();
    
    // Add browser auth headers if available
    if (_browserAuthData != null) {
      if (_browserAuthData!.token != null) {
        finalOptions.headers?['Authorization'] = 'Bearer ${_browserAuthData!.token}';
      }
      if (_browserAuthData!.cookies != null) {
        finalOptions.headers?['Cookie'] = _browserAuthData!.cookies!;
      }
    }
    
    return _dio.request<T>(
      url,
      data: data,
      options: finalOptions,
    );
  }

  /// Authenticate using browser auth (primary) or certificate-based OAuth 2.0 (fallback)
  /// username: optional username parameter for loading per-user certificate
  Future<AuthToken> authenticate({String? usernameParam}) async {
    try {
      final authUsername = usernameParam ?? username;
      appLog('[AUTH] Starting authentication process for user: $authUsername');
      
      // PRIMARY: Try browser authentication first (from captured browser login)
      appLog('[AUTH] Checking for browser authentication data...');
      
      // Try using cached browser auth
      if (_browserAuthData != null && _browserAuthData!.isValid && !_browserAuthData!.isExpired) {
        appLog('[AUTH] Using cached browser auth: ${_browserAuthData!.method}');
        final token = await _authenticateWithBrowserData(_browserAuthData!);
        if (token != null) {
          _currentToken = token;
          appLog('[AUTH] ✓ Browser authentication successful');
          return token;
        }
      }
      
      // Try loading recently saved browser auth from secure storage
      final browserAuthService = BrowserAuthService();
      final savedAuth = await browserAuthService.getSavedAuthData();
      if (savedAuth != null && savedAuth.isValid && !savedAuth.isExpired) {
        appLog('[AUTH] Using saved browser auth: ${savedAuth.method}');
        _browserAuthData = savedAuth;
        final token = await _authenticateWithBrowserData(savedAuth);
        if (token != null) {
          _currentToken = token;
          appLog('[AUTH] ✓ Browser authentication successful');
          return token;
        }
      }
      
      appLog('[AUTH] Browser auth not available or failed, attempting certificate-based auth...');
      
      // FALLBACK: Use certificate-based authentication if available
      // Load certificate and key from storage (may be per-user or global)
      final cert = await certificateService.getCertificate(username: authUsername);
      final key = await certificateService.getPrivateKey(username: authUsername);
      appLog('[AUTH] Certificate loaded - Cert: ${cert != null}, Key: ${key != null}');
      
      if (cert == null || key == null) {
        throw Exception(
          'Authentication failed: Browser session could not be used with HTTP client (Android limitation). '
          'No certificate found for certificate-based authentication. '
          'Please go to Setup and either: 1) Re-login via browser and try again, '
          'or 2) Upload an X.509 certificate and private key for certificate-based authentication.'
        );
      }

      // Set up mutual TLS by writing certs to temp files
      appLog('[AUTH] Setting up mutual TLS with client certificate...');
      final paths = await _writeCertificatesToTempFiles(cert, key);
      _certPath = paths['certPath'];
      _keyPath = paths['keyPath'];
      appLog('[AUTH] Certificates ready for native TLS');
      
      // Try OAuth2 PKCE flow first
      try {
        appLog('[AUTH] Attempting OAuth2 PKCE authentication...');
        return await authenticateWithPkce();
      } catch (e) {
        appLog('[AUTH] PKCE auth failed, falling back to certificate-based auth: $e');
        // Fallback to certificate-based authentication
        // Step 1: Get rSTS token using certificate-based mutual TLS
        appLog('[AUTH] Requesting rSTS token from ${_getServerUrl('/RSTS/oauth2/token')}');
        final rStsToken = await _getRstsToken();
        appLog('[AUTH] Got rSTS token (length: ${rStsToken.length})');
        
        // Step 2: Exchange for SPP API token
        appLog('[AUTH] Exchanging rSTS token for API token...');
        final apiToken = await _exchangeRstsTokenForApiToken(rStsToken);
        appLog('[AUTH] Got API token, expires at: ${apiToken.expiresAt}');
        
        _currentToken = apiToken;
        return apiToken;
      }
    } catch (e) {
      appLog('[AUTH] Authentication failed: $e');
      throw Exception('Authentication failed: $e');
    }
  }

  /// Make HTTPS request using native Android TLS implementation for mutual TLS
  Future<Map<String, dynamic>> _makeNativeHttpsRequest({
    required String url,
    required String method,
    required Map<String, String> headers,
    String? body,
    int timeout = 30000,
  }) async {
    try {
      if (_certPath == null || _keyPath == null) {
        throw Exception('Certificate paths not set. Call authenticate first.');
      }

      appLog('[NATIVE_TLS] Calling native method channel for $method request to $url');

      final result = await platform.invokeMethod<Map<dynamic, dynamic>>(
        'makeHttpsRequest',
        {
          'url': url,
          'method': method,
          'body': body,
          'headers': headers,
          'certPath': _certPath,
          'keyPath': _keyPath,
          'pinnedSha256': pinnedCertSha256,
          'timeout': timeout,
        },
      );

      if (result == null) {
        throw Exception('Native method returned null');
      }

      appLog('[NATIVE_TLS] Native request successful, status: ${result['statusCode']}');

      return {
        'statusCode': result['statusCode'] as int,
        'body': result['body'] as String,
        'headers': (result['headers'] as Map<dynamic, dynamic>?)?.cast<String, String>() ?? {},
      };
    } on PlatformException catch (e) {
      appLog('[NATIVE_TLS] Platform exception: ${e.code} - ${e.message}');
      throw Exception('Native TLS error: ${e.message}');
    } catch (e) {
      appLog('[NATIVE_TLS] Exception during native request: $e');
      throw Exception('Failed to make native HTTPS request: $e');
    }
  }

  /// Step 1: Get rSTS OAuth token using mutual TLS authentication
  /// Uses native Android TLS implementation for proper client certificate handling
  Future<String> _getRstsToken() async {
    final url = _getServerUrl('/RSTS/oauth2/token');
    
    // OAuth2 request body - certificate is presented via mutual TLS in handshake
    final body = {
      'grant_type': 'client_credentials',
      'scope': 'rsts:sts:primaryproviderid:certificate',
    };

    // Form-encode the body
    final formBody = body.entries
        .map((e) => '${Uri.encodeComponent(e.key)}=${Uri.encodeComponent(e.value)}')
        .join('&');

    try {
      appLog('[AUTH] Sending rSTS token request via native Android TLS to: $url');
      
      final headers = {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept': 'application/json',
      };

      // Use native implementation for mutual TLS
      final response = await _makeNativeHttpsRequest(
        url: url,
        method: 'POST',
        headers: headers,
        body: formBody,
      );

      appLog('[AUTH] rSTS response status: ${response['statusCode']}');
      final responseBody = response['body'] as String;
      appLog('[AUTH] rSTS response received (${responseBody.length} chars)');

      if (response['statusCode'] == 200) {
        final data = jsonDecode(responseBody) as Map<String, dynamic>;
        final accessToken = data['access_token'] as String?;
        if (accessToken == null) {
          throw Exception('No access token in response');
        }
        appLog('[AUTH] Successfully got rSTS token');
        return accessToken;
      } else {
        throw Exception(
          'rSTS authentication failed (${response['statusCode']}): $responseBody',
        );
      }
    } catch (e) {
      appLog('[AUTH] Exception during rSTS request: $e');
      throw Exception('Failed to get rSTS token: $e');
    }
  }

  /// Step 2: Exchange rSTS token for SPP API token using Dio
  /// Uses /service/core/v4/Token/LoginResponse endpoint
  Future<AuthToken> _exchangeRstsTokenForApiToken(String rStsToken) async {
    try {
      final url = _getServerUrl('/service/core/v4/Token/LoginResponse');
      appLog('[API_TOKEN] Exchanging RSTS token at: $url');
      
      // Verified TLS: system trust store, or the user-pinned appliance certificate
      final dio = TlsTrust.createDio(pinnedSha256: pinnedCertSha256);
      
      final body = {'StsAccessToken': rStsToken};

      appLog('[API_TOKEN] Sending token exchange request...');
      final response = await dio.post(
        url,
        data: jsonEncode(body),
        options: Options(
          contentType: 'application/json',
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'SGPWMobile/1.0',
          },
        ),
      );

      appLog('[API_TOKEN] Response status: ${response.statusCode}');
      
      if (response.statusCode == 200) {
        final data = response.data as Map<String, dynamic>;
        appLog('[API_TOKEN] ✓ Exchanged successfully, token expires at: ${data['UserTokenExpirationDate']}');
        return AuthToken.fromJson(data);
      } else {
        throw Exception(
          'SPP API token exchange failed (${response.statusCode}): ${response.data}',
        );
      }
    } on DioException catch (e) {
      appLog('[API_TOKEN] ✗ DioException: $e');
      throw Exception('Failed to exchange for API token: $e');
    } catch (e) {
      appLog('[API_TOKEN] ✗ Error: $e');
      throw Exception('Failed to exchange for API token: $e');
    }
  }

  /// Step 3: Verify that the API token is valid
  /// Calls /service/core/v4/Me endpoint to verify token and get user info
  Future<void> _verifyApiTokenWorks(String apiToken) async {
    try {
      final url = _getServerUrl('/service/core/v4/Me');
      appLog('[VERIFY] Verifying API token at: $url');
      
      // Verified TLS: system trust store, or the user-pinned appliance certificate
      final dio = TlsTrust.createDio(pinnedSha256: pinnedCertSha256);
      
      appLog('[VERIFY] Making request with API token...');
      final response = await dio.get(
        url,
        options: Options(
          headers: {
            'Accept': 'application/json',
            'Authorization': 'Bearer $apiToken',
            'User-Agent': 'SGPWMobile/1.0',
          },
        ),
      );

      appLog('[VERIFY] Response status: ${response.statusCode}');
      
      if (response.statusCode == 200) {
        final data = response.data as Map<String, dynamic>;
        final displayName = data['DisplayName'] ?? 'Unknown';
        appLog('[VERIFY] ✓ Token verified! User: $displayName');
      } else {
        throw Exception(
          'Token verification failed (${response.statusCode}): ${response.data}',
        );
      }
    } on DioException catch (e) {
      appLog('[VERIFY] ✗ DioException: $e');
      throw Exception('Token verification failed: $e');
    } catch (e) {
      appLog('[VERIFY] ✗ Error: $e');
      throw Exception('Token verification failed: $e');
    }
  }

  /// Execute an API request to Safeguard
  /// Prefers password authentication token if available, falls back to certificate authentication
  Future<ApiResponse> executeApiRequest(ApiRequest request) async {
    // Determine which token to use: prefer password auth token if available
    final token = _passwordAuthToken ?? _currentToken;
    
    if (token == null) {
      throw Exception('Not authenticated. Please authenticate first with password or certificate authentication.');
    }

    if (token.isExpired) {
      throw Exception('Token expired. Please re-authenticate.');
    }

    try {
      final url = _getServerUrl(request.endpoint);
      final headers = {
        'Authorization': 'Bearer ${token.userToken}',
        'Accept': 'application/json',
      };

      // Add content type for methods that have a body
      if (request.method != HttpMethod.get && request.method != HttpMethod.delete) {
        headers['Content-Type'] = 'application/json';
      }

      String? body;
      if (request.body != null) {
        body = request.body is String ? request.body : jsonEncode(request.body);
      }

      // Use Dio for password auth (accepts self-signed), native HTTPS for certificate auth
      appLog('[API] Executing ${request.method.value.toUpperCase()} request to $url');
      final authType = _passwordAuthToken != null ? 'password auth' : 'certificate auth';
      appLog('[API] Using $authType token');
      
      final isPasswordAuth = _passwordAuthToken != null;
      
      if (isPasswordAuth) {
        // For password auth, use Dio with self-signed cert acceptance
        appLog('[API] Using Dio HTTP client for password auth token');
        
        // Verified TLS: system trust store, or the user-pinned appliance certificate
        final dio = TlsTrust.createDio(pinnedSha256: pinnedCertSha256);
        
        late Response<String> response;
        
        if (request.method == HttpMethod.get) {
          response = await dio.get<String>(url, options: Options(headers: headers));
        } else if (request.method == HttpMethod.post) {
          response = await dio.post<String>(url, data: body, options: Options(headers: headers));
        } else if (request.method == HttpMethod.put) {
          response = await dio.put<String>(url, data: body, options: Options(headers: headers));
        } else if (request.method == HttpMethod.delete) {
          response = await dio.delete<String>(url, options: Options(headers: headers));
        } else {
          throw Exception('Unsupported HTTP method: ${request.method}');
        }
        
        appLog('[API] Response status: ${response.statusCode}');
        final responseBody = response.data ?? '';
        appLog('[API] Response body length: ${responseBody.length}');
        
        final isSuccess = response.statusCode != null && response.statusCode! >= 200 && response.statusCode! < 300;
        
        return ApiResponse(
          statusCode: response.statusCode ?? 0,
          body: responseBody,
          isSuccess: isSuccess,
          errorMessage: isSuccess ? null : 'API Error: ${response.data}',
        );
      } else {
        // For certificate auth, use native HTTPS
        appLog('[API] Using native HTTPS for certificate auth token');
        
        final response = await _makeNativeHttpsRequest(
          url: url,
          method: request.method.value.toUpperCase(),
          headers: headers,
          body: body,
        );
        
        appLog('[API] Response status: ${response['statusCode']}');
        appLog('[API] Response body length: ${(response['body'] as String).length}');

        final isSuccess = response['statusCode'] >= 200 && response['statusCode'] < 300;
        
        return ApiResponse(
          statusCode: response['statusCode'],
          body: response['body'],
          isSuccess: isSuccess,
          errorMessage: isSuccess ? null : 'API Error: ${response['body']}',
        );
      }
    } catch (e) {
      return ApiResponse(
        statusCode: 0,
        body: '',
        isSuccess: false,
        errorMessage: 'Error executing request: $e',
      );
    }
  }

  /// Debug: Check if certificate data is valid
  Future<void> debugCertificateStatus() async {
    try {
      final cert = await certificateService.getCertificate();
      final key = await certificateService.getPrivateKey();
      appLog('[DEBUG] Certificate loaded - Cert: ${cert != null}, Key: ${key != null}');
      if (cert != null) appLog('[DEBUG] Cert length: ${cert.length}');
      if (key != null) appLog('[DEBUG] Key length: ${key.length}');
    } catch (e) {
      appLog('[DEBUG] Error checking certificate: $e');
    }
  }

  /// Fetch folders from Safeguard API
  /// Returns map of folder ID to folder data
  Future<Map<String, dynamic>> getFolders(String endpoint) async {
    // Check both password auth token and certificate auth token
    final token = _passwordAuthToken ?? _currentToken;
    
    if (token == null) {
      throw Exception('Not authenticated. Please authenticate first.');
    }

    try {
      // Determine folders endpoint based on account endpoint
      String foldersEndpoint;
      if (endpoint.contains('EnterpriseAccounts')) {
        foldersEndpoint = '/service/core/v4/Me/EnterpriseFolders';
      } else {
        foldersEndpoint = '/service/core/v4/Me/Folders';
      }

      appLog('[FOLDERS] Fetching folders from $foldersEndpoint');
      
      final response = await executeApiRequest(
        ApiRequest(
          method: HttpMethod.get,
          endpoint: foldersEndpoint,
        ),
      );

      if (!response.isSuccess) {
        appLog('[FOLDERS] Failed to fetch folders: ${response.errorMessage}');
        return {};
      }

      final foldersData = jsonDecode(response.body);
      Map<String, dynamic> foldersMap = {};
      
      if (foldersData is List) {
        for (var folder in foldersData) {
          if (folder is Map<String, dynamic>) {
            final folderId = folder['Id']?.toString();
            if (folderId != null) {
              foldersMap[folderId] = folder;
              appLog('[FOLDERS] Found folder: ${folder['FolderName']} (ID: $folderId)');
            }
          }
        }
      }

      appLog('[FOLDERS] Fetched ${foldersMap.length} folders');
      return foldersMap;
    } catch (e) {
      appLog('[FOLDERS] Error fetching folders: $e');
      return {};
    }
  }

  /// Fetch accounts/enterprise accounts data from Safeguard API
  /// Returns AccountsDataResponse with accounts list and endpoint information
  Future<AccountsDataResponse> getAccountsData() async {
    // Check both password auth token and certificate auth token
    final token = _passwordAuthToken ?? _currentToken;
    
    if (token == null) {
      throw Exception('Not authenticated. Please authenticate first.');
    }

    if (token.isExpired) {
      throw Exception('Token expired. Please re-authenticate.');
    }

    try {
      final isPasswordAuth = _passwordAuthToken != null;
      final authType = isPasswordAuth ? 'PASSWORD' : 'CERTIFICATE';
      appLog('[ACCOUNTS] 📤 Using $authType auth token');
      appLog('[ACCOUNTS] Fetching account data from /service/core/v4/Me');
      
      // First, get the current user info to check what's available
      final userResponse = await executeApiRequest(
        ApiRequest(
          method: HttpMethod.get,
          endpoint: '/service/core/v4/Me',
        ),
      );

      if (!userResponse.isSuccess) {
        throw Exception('Failed to fetch /service/core/v4/Me: ${userResponse.errorMessage}');
      }

      final userData = jsonDecode(userResponse.body) as Map<String, dynamic>;
      appLog('[ACCOUNTS] User data keys: ${userData.keys.toList()}');
      appLog('[ACCOUNTS] User ID from API: ${userData['Id'] ?? userData['UserId'] ?? userData['UserName'] ?? "UNKNOWN"}');
      appLog('[ACCOUNTS] User DisplayName from API: ${userData['DisplayName'] ?? userData['Name'] ?? "UNKNOWN"}');
      
      // Extract tree from user preferences
      var treeData = _extractTreeFromPreferences(userData);
      
      // Determine which endpoint to use (Accounts or EnterpriseAccounts)
      String accountsEndpoint = '/service/core/v4/Me/Accounts';
      String folderName = 'Private Password Vault';
      
      // Try Accounts first
      var accountsResponse = await executeApiRequest(
        ApiRequest(
          method: HttpMethod.get,
          endpoint: accountsEndpoint,
        ),
      );

      // If Accounts endpoint doesn't exist or doesn't have data, try EnterpriseAccounts
      if (!accountsResponse.isSuccess) {
        appLog('[ACCOUNTS] /service/core/v4/Me/Accounts not available, trying EnterpriseAccounts');
        accountsEndpoint = '/service/core/v4/Me/EnterpriseAccounts';
        folderName = 'Enterprise Vault';
        accountsResponse = await executeApiRequest(
          ApiRequest(
            method: HttpMethod.get,
            endpoint: accountsEndpoint,
          ),
        );
      }

      if (!accountsResponse.isSuccess) {
        throw Exception('Neither Accounts nor EnterpriseAccounts endpoint available: ${accountsResponse.errorMessage}');
      }

      appLog('[ACCOUNTS] Successfully fetched from $accountsEndpoint');
      
      // Parse the response - handle both direct list and wrapped list scenarios
      final accountsData = jsonDecode(accountsResponse.body);
      
      List<dynamic> accounts = [];
      if (accountsData is List) {
        accounts = accountsData;
      } else if (accountsData is Map<String, dynamic>) {
        // Sometimes response is wrapped in a property like 'Accounts' or 'Items'
        accounts = accountsData.values.firstWhere(
          (v) => v is List,
          orElse: () => [],
        ) as List<dynamic>;
      }

      appLog('[ACCOUNTS] Fetched ${accounts.length} accounts from $folderName');
      if (accounts.isNotEmpty) {
        final accountIds = accounts.take(5).map((a) => (a is Map ? a['Id'] ?? a['id'] : 'unknown')).toList();
        appLog('[ACCOUNTS] Account IDs (first 5): $accountIds');
      }

      return AccountsDataResponse(
        accounts: accounts,
        endpoint: accountsEndpoint,
        folderName: folderName,
        treeData: treeData,
      );
    } catch (e) {
      appLog('[ACCOUNTS] Error fetching account data: $e');
      throw Exception('Failed to fetch account data: $e');
    }
  }

  /// Fetch password for a specific account
  /// endpoint: '/service/core/v4/Me/Accounts' or '/service/core/v4/Me/EnterpriseAccounts'
  /// accountId: The ID of the account
  Future<Map<String, dynamic>?> getAccountPassword(String endpoint, String accountId) async {
    // Check both password auth token and certificate auth token
    final token = _passwordAuthToken ?? _currentToken;
    
    if (token == null) {
      throw Exception('Not authenticated. Please authenticate first.');
    }

    if (token.isExpired) {
      throw Exception('Token expired. Please re-authenticate.');
    }

    try {
      // Determine the correct endpoint based on the account type
      String passwordEndpoint;
      if (endpoint.contains('EnterpriseAccounts')) {
        passwordEndpoint = '/service/core/v4/Me/EnterpriseAccounts/$accountId/Password';
      } else {
        passwordEndpoint = '/service/core/v4/Me/Accounts/$accountId/Password';
      }

      appLog('[ACCOUNTS] Fetching password from $passwordEndpoint');
      
      final response = await executeApiRequest(
        ApiRequest(
          method: HttpMethod.get,
          endpoint: passwordEndpoint,
        ),
      );

      if (!response.isSuccess) {
        appLog('[ACCOUNTS] Failed to fetch password: ${response.errorMessage}');
        return null;
      }

      appLog('[ACCOUNTS] Password response body type: ${response.body.runtimeType}');
      
      // The password endpoint returns either a plain string or a JSON object
      dynamic passwordData;
      try {
        // Try parsing as JSON first
        passwordData = jsonDecode(response.body);
      } catch (e) {
        // If not JSON, treat as plain string password
        passwordData = response.body;
      }
      
      // Normalize to always return a Map with 'Password' key
      if (passwordData is String) {
        appLog('[ACCOUNTS] Password response is a plain string, wrapping it');
        return {'Password': passwordData};
      } else if (passwordData is Map<String, dynamic>) {
        appLog('[ACCOUNTS] Successfully fetched password data');
        return passwordData;
      } else {
        appLog('[ACCOUNTS] Unexpected password response type: ${passwordData.runtimeType}');
        return null;
      }
    } catch (e) {
      appLog('[ACCOUNTS] Error fetching account password: $e');
      return null;
    }
  }

  /// Get current authentication token
  AuthToken? get currentToken => _currentToken;

  /// Get password authentication token (for preservation across service recreation)
  AuthToken? get passwordAuthToken => _passwordAuthToken;

  /// Check if authenticated (either password or certificate-based)
  bool get isAuthenticated {
    final hasPasswordAuth = _passwordAuthToken != null && !_passwordAuthToken!.isExpired;
    final hasCertAuth = _currentToken != null && !_currentToken!.isExpired;
    return hasPasswordAuth || hasCertAuth;
  }

  /// Store account tree structure in database for a user
  Future<void> storeAccountTree(List<AccountTree> accountTree, {String? usernameParam}) async {
    if (databaseService == null) {
      appLog('[DB] DatabaseService not available, skipping account tree storage');
      return;
    }

    try {
      final targetUsername = usernameParam ?? username;
      if (targetUsername == null) {
        appLog('[DB] No username available for storing account tree');
        return;
      }

      // Delete existing tree for this user
      await databaseService!.deleteAccountTreeForUser(targetUsername);
      
      // Insert new tree
      await databaseService!.insertAccountTreeNodes(accountTree);
      appLog('[DB] Stored ${accountTree.length} account tree nodes for user $targetUsername');
    } catch (e) {
      appLog('[DB] Error storing account tree: $e');
    }
  }

  /// Store account tree from API response (recursive)
  Future<void> storeAccountTreeFromResponse(
    List<dynamic> accounts, {
    String? usernameParam,
  }) async {
    if (databaseService == null) {
      appLog('[DB] DatabaseService not available, skipping account tree storage');
      return;
    }

    try {
      final targetUsername = usernameParam ?? username;
      if (targetUsername == null) {
        appLog('[DB] No username available for storing account tree');
        return;
      }

      final nodesList = <AccountTree>[];
      _buildAccountTreeFromResponse(accounts, targetUsername, null, nodesList, 0);
      
      await storeAccountTree(nodesList, usernameParam: targetUsername);
    } catch (e) {
      appLog('[DB] Error storing account tree from response: $e');
    }
  }

  /// Recursively build account tree from API response
  void _buildAccountTreeFromResponse(
    List<dynamic> items,
    String username,
    String? parentId,
    List<AccountTree> nodesList,
    int depth,
  ) {
    for (final item in items) {
      if (item is! Map<String, dynamic>) continue;

      final node = AccountTree.fromApiResponse(
        username,
        item,
        parentId: parentId,
        depth: depth,
      );
      nodesList.add(node);

      // Recursively add children
      final children = item['Children'] as List<dynamic>?;
      if (children != null && children.isNotEmpty) {
        _buildAccountTreeFromResponse(
          children,
          username,
          item['ID'] as String?,
          nodesList,
          depth + 1,
        );
      }
    }
  }

  /// Cache a retrieved password with encryption
  Future<void> cachePassword({
    required String accountId,
    required String accountName,
    required String passwordValue,
    String? usernameParam,
    DateTime? accountExpirationDate,
    DateTime? accountCreatedDate,
  }) async {
    if (databaseService == null || dataEncryptionService == null) {
      appLog('[DB] Services not available, skipping password caching');
      return;
    }

    try {
      final targetUsername = usernameParam ?? username;
      appLog('[DB_CACHE] Starting password cache: accountId=$accountId, username=$targetUsername, accountExpirationDate=$accountExpirationDate');
      
      if (targetUsername == null) {
        appLog('[DB_CACHE] ERROR: No username available for caching password');
        return;
      }

      // Encrypt the password for this user
      appLog('[DB_CACHE] Encrypting password for username=$targetUsername');
      final encryptedPassword = await dataEncryptionService!.encryptData(
        passwordValue,
        targetUsername,
      );
      appLog('[DB_CACHE] Encrypted password length=${encryptedPassword.length}');

      // Set cache expiry based on account expiration:
      // - If account has no expiration date, cache indefinitely (expiresAt = null)
      // - If account has expiration date, use that as the cache expiry
      final cacheExpiresAt = accountExpirationDate;
      
      // Create cache entry
      final cachedPassword = CachedPassword(
        id: 0, // Will be auto-generated by SQLite
        username: targetUsername,
        accountId: accountId,
        accountName: accountName,
        encryptedPassword: encryptedPassword,
        cachedAt: DateTime.now(),
        expiresAt: cacheExpiresAt,
        accountExpirationDate: accountExpirationDate,
        accountCreatedDate: accountCreatedDate,
      );

      appLog('[DB_CACHE] Inserting into database: username=$targetUsername, accountId=$accountId, accountExpirationDate=$accountExpirationDate');
      // Store in database
      await databaseService!.insertCachedPassword(cachedPassword);
      appLog('[DB_CACHE] ✅ Successfully cached password for account $accountId with username=$targetUsername');
    } catch (e) {
      appLog('[DB_CACHE] ❌ CRITICAL ERROR caching password for account $accountId: $e');
      appLog('[DB_CACHE] Stack trace: $e');
      rethrow; // Re-throw so caller knows the cache failed
    }
  }

  /// Get cached password if available and not expired
  Future<String?> getCachedPassword({
    required String accountId,
    String? usernameParam,
    bool isOfflineMode = false,
  }) async {
    if (databaseService == null || dataEncryptionService == null) {
      appLog('[DB_RETRIEVE] ❌ Services not available: db=${databaseService!=null}, encryption=${dataEncryptionService!=null}');
      return null;
    }

    try {
      final targetUsername = usernameParam ?? username;
      appLog('[DB_RETRIEVE] Looking for cached password: accountId=$accountId, username=$targetUsername, param=$usernameParam, serviceUsername=$username, isOfflineMode=$isOfflineMode');
      
      if (targetUsername == null) {
        appLog('[DB_RETRIEVE] ❌ ERROR: No username available (param=$usernameParam, service=$username)');
        return null;
      }

      appLog('[DB_RETRIEVE] Calling databaseService.getCachedPassword($targetUsername, $accountId)');
      final cached = await databaseService!.getCachedPassword(
        targetUsername,
        accountId,
      );

      appLog('[DB_RETRIEVE] Database returned: cached=${cached != null ? "FOUND" : "NULL"}');
      
      if (cached == null) {
        appLog('[DB_RETRIEVE] ❌ No cached password found in database for accountId=$accountId, username=$targetUsername');
        return null;
      }
      
      appLog('[DB_RETRIEVE] Found cached password entry: cachedAt=${cached.cachedAt}, expiresAt=${cached.expiresAt}, accountExpirationDate=${cached.accountExpirationDate}, hasEncrypted=${cached.encryptedPassword.isNotEmpty}');

      // Check if the ACCOUNT itself is expired (based on account's ExpirationDate)
      // In offline mode, still show the password but with a warning
      // In online mode, also still show the password (don't block it completely)
      final isAccountExpired = cached.isAccountExpired;
      
      if (isAccountExpired && !isOfflineMode) {
        appLog('[DB_RETRIEVE] ⏰ ACCOUNT EXPIRED for accountId=$accountId (account expires at ${cached.accountExpirationDate})');
        // Still decrypt password, but mark it as from an expired account
        // The UI will show a warning but still display the password
      }

      // Check if the CACHE itself (password storage) is expired
      // In offline mode, ignore cache expiry - use whatever cached data is available
      // In online mode, check if cache has expired
      if (cached.isExpired && !isOfflineMode) {
        appLog('[DB_RETRIEVE] ⏰ CACHE EXPIRED for accountId=$accountId (cache expires at ${cached.expiresAt})');
        return null;
      }
      
      if (cached.isExpired && isOfflineMode) {
        appLog('[DB_RETRIEVE] ⏰ CACHE EXPIRED but in offline mode - using anyway for accountId=$accountId');
      }

      // Decrypt the password
      appLog('[DB_RETRIEVE] Decrypting password for username=$targetUsername, encrypted length=${cached.encryptedPassword.length}');
      final decrypted = await dataEncryptionService!.decryptData(
        cached.encryptedPassword,
        targetUsername,
      );

      // Re-encrypt entries written with the old username-derived key
      if (dataEncryptionService!.isLegacyFormat(cached.encryptedPassword)) {
        await _reencryptCachedPassword(cached, decrypted, targetUsername);
      }
      
      if (isAccountExpired) {
        // Return password with expiration marker prefix for UI to handle
        final result = 'ACCOUNT_EXPIRED:${cached.accountExpirationDate}:$decrypted';
        appLog('[DB_RETRIEVE] ✅ Retrieved decrypted password for accountId=$accountId (account expired, password length=${decrypted.length})');
        return result;
      }
      
      appLog('[DB_RETRIEVE] ✅ Successfully retrieved and decrypted password for accountId=$accountId (decrypted length=${decrypted.length})');
      return decrypted;
    } catch (e) {
      appLog('[DB_RETRIEVE] ❌ Error retrieving cached password: $e');
      appLog('[DB_RETRIEVE] Stack trace: ${StackTrace.current}');
      return null;
    }
  }

  /// Replace a legacy-encrypted cache entry with one encrypted under the
  /// user's secure-storage key. Failures are non-fatal (entry stays readable).
  Future<void> _reencryptCachedPassword(
    CachedPassword cached,
    String plaintext,
    String targetUsername,
  ) async {
    try {
      final reencrypted = await dataEncryptionService!.encryptData(plaintext, targetUsername);
      await databaseService!.insertCachedPassword(
        cached.copyWith(encryptedPassword: reencrypted),
      );
      appLog('[DB_MIGRATE] Re-encrypted cached password for account ${cached.accountId}');
    } catch (e) {
      appLog('[DB_MIGRATE] Could not re-encrypt account ${cached.accountId}: $e');
    }
  }

  /// Re-encrypt every cached password still stored in the legacy format
  /// (key derived from the username). Call once after login.
  Future<int> migrateLegacyCachedPasswords({String? usernameParam}) async {
    final targetUsername = usernameParam ?? username;
    if (databaseService == null || dataEncryptionService == null || targetUsername == null) {
      return 0;
    }

    var migrated = 0;
    try {
      final entries = await databaseService!.getCachedPasswordsForUser(targetUsername);
      for (final cached in entries) {
        if (!dataEncryptionService!.isLegacyFormat(cached.encryptedPassword)) continue;
        try {
          final plaintext = await dataEncryptionService!.decryptData(
            cached.encryptedPassword,
            targetUsername,
          );
          await _reencryptCachedPassword(cached, plaintext, targetUsername);
          migrated++;
        } catch (e) {
          // Undecryptable leftovers are useless and only expose ciphertext
          appLog('[DB_MIGRATE] Dropping unreadable legacy entry ${cached.accountId}');
          await databaseService!.deleteCachedPassword(targetUsername, cached.accountId);
        }
      }
    } catch (e) {
      appLog('[DB_MIGRATE] Migration failed: $e');
    }
    if (migrated > 0) {
      appLog('[DB_MIGRATE] Re-encrypted $migrated cached password(s)');
    }
    return migrated;
  }

  /// Clear all cached passwords for the current user
  Future<void> clearCachedPasswords({String? usernameParam}) async {
    if (databaseService == null) return;

    try {
      final targetUsername = usernameParam ?? username;
      if (targetUsername == null) return;

      await databaseService!.deleteCachedPasswordsForUser(targetUsername);
      appLog('[DB] Cleared cached passwords for user $targetUsername');
    } catch (e) {
      appLog('[DB] Error clearing cached passwords: $e');
    }
  }

  /// Clear expired cached passwords
  Future<void> clearExpiredCachedPasswords() async {
    if (databaseService == null || username == null) return;

    try {
      await databaseService!.clearExpiredCachedPasswords(username!);
      appLog('[DB] Cleared expired cached passwords for user=$username');
    } catch (e) {
      appLog('[DB] Error clearing expired passwords: $e');
    }
  }

  /// Clear authentication
  void logout() {
    appLog('[AUTH] 🔑 LOGOUT STARTING: hasCertToken=${_currentToken != null}, hasPasswordToken=${_passwordAuthToken != null}');
    _currentToken = null;
    _passwordAuthToken = null;
    appLog('[AUTH] 🔑 LOGOUT COMPLETE');
  }

  /// Extract tree structure from user preferences
  Map<String, dynamic>? _extractTreeFromPreferences(Map<String, dynamic> userData) {
    try {
      final preferences = userData['Preferences'];
      if (preferences is! List) {
        appLog('[TREE] No Preferences found in user data');
        return null;
      }

      // Find the enterpriseVault.tree preference
      Map<String, dynamic>? treePreference;
      for (var pref in preferences) {
        if (pref is Map<String, dynamic> && pref['Name'] == 'enterpriseVault.tree') {
          treePreference = pref;
          break;
        }
      }

      if (treePreference == null) {
        appLog('[TREE] No enterpriseVault.tree preference found');
        return null;
      }

      final treeString = treePreference['Value'];
      if (treeString is! String) {
        appLog('[TREE] Tree preference Value is not a string');
        return null;
      }

      // Parse the tree JSON string
      final treeParsed = jsonDecode(treeString);
      appLog('[TREE] Successfully parsed tree structure');
      
      // Log RAW tree structure for debugging folder issues
      appLog('[TREE] ====== RAW TREE STRUCTURE FROM API ======');
      try {
        appLog('[TREE] Raw JSON: $treeParsed');
        if (treeParsed is List) {
          appLog('[TREE] Tree is List with ${(treeParsed).length} root nodes');
          for (int i = 0; i < (treeParsed).length; i++) {
            final node = (treeParsed)[i];
            if (node is Map<String, dynamic>) {
              appLog('[TREE] Root node [$i]: name=${node['folderName'] ?? node['Name'] ?? 'Unknown'}, keys=${node.keys.toList()}');
              _logTreeNode(node, '  ');
            }
          }
        } else if (treeParsed is Map<String, dynamic>) {
          appLog('[TREE] Tree is Map with keys=${treeParsed.keys.toList()}');
          if (treeParsed.containsKey('tree')) {
            final tree = treeParsed['tree'];
            if (tree is List) {
              appLog('[TREE] tree.value has ${(tree).length} items');
              for (int i = 0; i < (tree).length; i++) {
                final node = (tree)[i];
                if (node is Map<String, dynamic>) {
                  appLog('[TREE] Root node [$i]: name=${node['folderName'] ?? node['Name'] ?? 'Unknown'}, keys=${node.keys.toList()}');
                  _logTreeNode(node, '  ');
                }
              }
            }
          }
        }
      } catch (e) {
        appLog('[TREE] Could not log tree structure: $e');
      }
      appLog('[TREE] ====== END RAW TREE ======');
      
      return {'tree': treeParsed};
    } catch (e) {
      appLog('[TREE] Error extracting tree from preferences: $e');
      return null;
    }
  }

  /// Recursively log tree node structure for debugging
  void _logTreeNode(Map<String, dynamic> node, String indent) {
    final name = node['folderName'] ?? node['Name'] ?? 'Unknown';
    final hasFolderId = node.containsKey('folderId');
    final hasFolderName = node.containsKey('folderName');
    final hasId = node.containsKey('Id');
    final hasChildren = (node['children'] as List?)?.isNotEmpty ?? false;
    final childCount = (node['children'] as List?)?.length ?? 0;
    
    appLog('[TREE] $indent- "$name" (type=${hasFolderId ? 'folderId' : hasFolderName ? 'folderName' : 'other'}, Id=$hasId, children=$childCount)');
    
    if (hasChildren) {
      final children = node['children'] as List;
      for (int i = 0; i < children.length; i++) {
        final child = children[i];
        if (child is Map<String, dynamic>) {
          _logTreeNode(child, '$indent  ');
        }
      }
    }
  }
}

/// Data class to hold accounts response with endpoint information
class AccountsDataResponse {
  final List<dynamic> accounts;
  final String endpoint; // '/service/core/v4/Me/Accounts' or '/service/core/v4/Me/EnterpriseAccounts'
  final String folderName; // 'Private Password Vault' or 'Enterprise Vault'
  final Map<String, dynamic>? treeData; // Tree structure from preferences

  AccountsDataResponse({
    required this.accounts,
    required this.endpoint,
    required this.folderName,
    this.treeData,
  });
}
