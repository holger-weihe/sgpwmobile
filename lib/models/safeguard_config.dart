class SafeguardConfig {
  final String serverAddress;
  final String certificateKey;
  final String privateKeyKey;
  final String? authenticationProviderName;
  final String? authenticationRstsProviderId;
  final String? authenticationUsername;

  /// SHA-256 fingerprint of the appliance's TLS certificate that the user
  /// explicitly chose to trust (for certificates not trusted by the OS,
  /// e.g. the appliance's self-signed default). Null = OS trust store only.
  final String? pinnedCertSha256;

  /// Log in to Safeguard in a browser (authorization code with PKCE)
  /// instead of asking for the password in the app.
  final bool browserLogin;

  SafeguardConfig({
    required this.serverAddress,
    required this.certificateKey,
    required this.privateKeyKey,
    this.authenticationProviderName,
    this.authenticationRstsProviderId,
    this.authenticationUsername,
    this.pinnedCertSha256,
    this.browserLogin = false,
  });

  factory SafeguardConfig.fromJson(Map<String, dynamic> json) {
    return SafeguardConfig(
      serverAddress: json['serverAddress'] as String,
      certificateKey: json['certificateKey'] as String,
      privateKeyKey: json['privateKeyKey'] as String,
      authenticationProviderName: json['authenticationProviderName'] as String?,
      authenticationRstsProviderId: json['authenticationRstsProviderId'] as String?,
      authenticationUsername: json['authenticationUsername'] as String?,
      pinnedCertSha256: json['pinnedCertSha256'] as String?,
      browserLogin: json['browserLogin'] as bool? ?? false,
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'serverAddress': serverAddress,
      'certificateKey': certificateKey,
      'privateKeyKey': privateKeyKey,
      'authenticationProviderName': authenticationProviderName,
      'authenticationRstsProviderId': authenticationRstsProviderId,
      'authenticationUsername': authenticationUsername,
      'pinnedCertSha256': pinnedCertSha256,
      'browserLogin': browserLogin,
    };
  }

  /// Copy with changes. Pass [clearPin] to drop the pinned certificate
  /// (required whenever the server address changes).
  SafeguardConfig copyWith({
    String? serverAddress,
    String? certificateKey,
    String? privateKeyKey,
    String? authenticationProviderName,
    String? authenticationRstsProviderId,
    String? authenticationUsername,
    String? pinnedCertSha256,
    bool? browserLogin,
    bool clearPin = false,
  }) {
    return SafeguardConfig(
      serverAddress: serverAddress ?? this.serverAddress,
      certificateKey: certificateKey ?? this.certificateKey,
      privateKeyKey: privateKeyKey ?? this.privateKeyKey,
      authenticationProviderName:
          authenticationProviderName ?? this.authenticationProviderName,
      authenticationRstsProviderId:
          authenticationRstsProviderId ?? this.authenticationRstsProviderId,
      authenticationUsername: authenticationUsername ?? this.authenticationUsername,
      pinnedCertSha256: clearPin ? null : (pinnedCertSha256 ?? this.pinnedCertSha256),
      browserLogin: browserLogin ?? this.browserLogin,
    );
  }
}
