part of '../account_passwords_screen.dart';

/// Logging in to Safeguard: certificate, browser and password login, and the setup check.
extension _VaultAuth on _AccountPasswordsScreenState {
  // Avatar management is now centralized in main.dart

  /// Perform authentication with certificate fallback to password
  /// Returns AuthToken on success, throws exception on failure
  Future<AuthToken> _performAuthenticationWithFallback() async {
    appLog('[AUTH_FALLBACK] Starting authentication with fallback logic...');
    
    // Step 1: Try certificate-based authentication first
    try {
      appLog('[AUTH_FALLBACK] Step 1: Attempting certificate-based authentication...');
      final token = await _safeguardService.authenticate();
      appLog('[AUTH_FALLBACK] ✅ Certificate-based auth successful');
      return token;
    } catch (certError) {
      appLog('[AUTH_FALLBACK] ⚠️ Certificate auth failed: $certError');

      final config = widget.configManager.config;

      // Step 2a: Browser login (authorization code with PKCE), if chosen in
      // Setup. The user logs in on the appliance's own login page.
      if (config != null && config.browserLogin) {
        if (!await _confirmBrowserLogin()) {
          throw LoginCancelledException();
        }
        appLog('[AUTH_FALLBACK] Step 2: Attempting browser login...');
        final token = await _safeguardService.authenticateWithBrowser(
          openBrowser: openLoginBrowser,
          closeBrowser: closeLoginBrowser,
          rstsProviderId: config.authenticationRstsProviderId,
          loginHint: config.authenticationUsername,
          returnedToApp: loginBrowserReturns(),
          untilInForeground: appInForeground,
        );
        appLog('[AUTH_FALLBACK] ✅ Browser login successful');
        return token;
      }

      // Step 2b: Password login. The password is never stored: ask the user
      // for it, use it for this one login, and keep only the token in memory.
      if (config?.authenticationUsername != null &&
          config?.authenticationProviderName != null &&
          config?.authenticationRstsProviderId != null) {
        final password = await _promptForSafeguardPassword(config!.authenticationUsername!);
        if (password == null) {
          throw LoginCancelledException();
        }
        try {
          appLog('[AUTH_FALLBACK] Step 2: Attempting password-based authentication...');
          final token = await _safeguardService.authenticateWithPassword(
            providerName: config.authenticationProviderName!,
            rstsProviderId: config.authenticationRstsProviderId!,
            username: config.authenticationUsername!,
            password: password,
          );
          appLog('[AUTH_FALLBACK] ✅ Password-based auth successful');
          return token;
        } catch (passError) {
          appLog('[AUTH_FALLBACK] ⚠️ Password auth failed: $passError');
          // The user just typed the password, so report that failure; the
          // certificate failure is already in the log.
          throw SafeguardLoginException(loginErrorMessage(passError));
        }
      } else {
        appLog('[AUTH_FALLBACK] No password login configured');
        throw Exception('Certificate auth failed and no password login is configured. Certificate error: $certError');
      }
    }
  }

  /// Tell the user the Safeguard login opens in a browser. Returns false if
  /// they cancel (the app then stays offline).
  Future<bool> _confirmBrowserLogin() async {
    if (!mounted) return false;
    final result = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Log in to Safeguard'),
        content: const Text(
          'The Safeguard login page opens in a browser. '
          'After logging in there, return to this app.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Continue'),
          ),
        ],
      ),
    );
    return result ?? false;
  }

  /// Ask the user for their Safeguard password. Returns null if cancelled.
  Future<String?> _promptForSafeguardPassword(String username) async {
    if (!mounted) return null;
    return showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (_) => SafeguardPasswordDialog(username: username),
    );
  }

  /// Attempt automatic authentication if setup is complete
  /// Falls back to offline mode if authentication fails or is not configured
  Future<void> _attemptAutoAuthentication() async {
    if (widget.currentUsername == null) return;
    
    appLog('[AUTO_AUTH] Attempting automatic authentication...');
    AuthToken? token;

    // Reuse a token that is still valid (kept in memory for this app session),
    // so password-login users aren't asked for their password again.
    if (_safeguardService.isAuthenticated) {
      appLog('[AUTO_AUTH] Existing token still valid, skipping login');
      _setState(() {
        _isOfflineMode = false;
      });
      final user = await _databaseService.getUser(widget.currentUsername!);
      if (user != null && user.isOffline) {
        await _databaseService.updateUser(user.copyWith(isOffline: false));
      }
      _loadAccountData();
      return;
    }

    try {
      token = await _performAuthenticationWithFallback();
    } catch (e) {
      appLog('[AUTO_AUTH] ⚠️ All authentication methods failed: $e');
      appLog('[AUTO_AUTH] Falling back to offline mode...');
    }
    
    // If authentication succeeded using either method
    if (token != null && mounted) {
      // Persist the API token in memory via the service
      _safeguardService.setSessionToken(token);
      appLog('[AUTO_AUTH] ✅ Session token persisted in SafeguardService');
      
      // Notify parent (main.dart) about the token so it can preserve it
      if (widget.onSessionToken != null) {
        widget.onSessionToken!(token);
        appLog('[AUTO_AUTH] ✅ Session token passed to parent via callback');
      }
      
      _setState(() {
        _isOfflineMode = false;
      });
      // Update user preference to online mode
      final user = await _databaseService.getUser(widget.currentUsername!);
      if (user != null) {
        final updatedUser = user.copyWith(isOffline: false);
        await _databaseService.updateUser(updatedUser);
      }
      _loadAccountData();
    } else if (mounted) {
      // No token obtained, fall back to offline mode
      _loadAccountDataOffline();
    }
  }

  /// Check that a server address and at least one login method are configured:
  /// a client certificate + key for this user, or a password-login provider and username.
  /// (Matches _performAuthenticationWithFallback: certificate first, then password.)
  Future<bool> _checkPrerequisites() async {
    try {
      final config = widget.configManager.config;
      
      // Check if server address is configured
      if (config?.serverAddress == null || config!.serverAddress.isEmpty) {
        return false;
      }
      
      // Certificate login (stored per user)
      final cert = await _certificateService.getCertificate(username: widget.currentUsername);
      final key = await _certificateService.getPrivateKey(username: widget.currentUsername);
      final hasCertificate = cert != null && cert.isNotEmpty && key != null && key.isNotEmpty;

      // Password login
      // (the password itself is asked for at login, never stored)
      final hasPasswordLogin = config.authenticationUsername != null &&
          config.authenticationProviderName != null &&
          config.authenticationRstsProviderId != null;

      // Browser login needs nothing stored but the server address
      final hasBrowserLogin = config.browserLogin;

      appLog('[PREREQ] certificate=$hasCertificate, passwordLogin=$hasPasswordLogin, browserLogin=$hasBrowserLogin');
      return hasCertificate || hasPasswordLogin || hasBrowserLogin;
    } catch (e) {
      appLog('Error checking prerequisites: $e');
      return false;
    }
  }

  /// Show SetupScreen as an overlay dialog. If the user saves, the services
  /// are rebuilt from the new configuration before this returns, so the
  /// following login uses the new server address and certificate pin.
  Future<void> _showSetupScreenOverlay() async {
    if (!mounted) return;

    final saved = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (BuildContext dialogContext) => Dialog(
        child: SetupScreen(
          configManager: widget.configManager,
          onConfigSaved: () {
            Navigator.of(dialogContext).pop(true);
          },
          currentUsername: widget.currentUsername,
        ),
      ),
    );

    if (!mounted) return;
    if (saved == true && widget.onConfigSaved != null) {
      final newService = await widget.onConfigSaved!();
      if (newService != null) {
        appLog('[CONFIG] Using SafeguardService rebuilt from the saved configuration');
        _safeguardService = newService;
      }
    }
  }

  /// Authenticate to Safeguard API using a client certificate, or password login as fallback
  Future<bool> _authenticateToSafeguardAPI() async {
    try {
      appLog('[AUTH] Attempting authentication...');
      // Try certificate auth first, then fall back to password auth if available
      final token = await _performAuthenticationWithFallback();
      // Persist token so it can be used for subsequent API calls
      _safeguardService.setSessionToken(token);
      // Notify parent about token
      if (widget.onSessionToken != null) {
        widget.onSessionToken!(token);
      }
      appLog('[AUTH] ✓ Authentication successful');
      return true;
    } catch (e) {
      appLog('[AUTH] ✗ Authentication failed: $e');
      
      // Provide specific guidance based on error
      final errorMsg = e.toString();
      String displayError = 'Authentication failed: $e';
      
      if (errorMsg.contains('certificate') || errorMsg.contains('Certificate')) {
        displayError = '''
Certificate login failed and no working password login is configured.

What you can do:
1. Open Setup
2. Upload your client certificate and private key, or choose a password login provider and username
3. Save and try again
        '''.trim();
      }
      
      _setState(() {
        _errorMessage = displayError;
      });
      return false;
    }
  }

}
