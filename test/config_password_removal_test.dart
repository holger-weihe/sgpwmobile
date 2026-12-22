import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/models/safeguard_config.dart';
import 'package:sgpwmobile/services/configuration_manager.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const storage = FlutterSecureStorage();
  const key = 'safeguard_config_alice';

  Map<String, dynamic> legacyConfig() => {
        'serverAddress': 'spp.example.com',
        'certificateKey': 'safeguard_certificate',
        'privateKeyKey': 'safeguard_private_key',
        'authenticationProviderName': 'Local',
        'authenticationRstsProviderId': 'local',
        'authenticationUsername': 'alice',
        'authenticationPassword': 'S3cret:pass',
      };

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
  });

  test('toJson never contains a password', () {
    final config = SafeguardConfig.fromJson(legacyConfig());
    expect(config.toJson().containsKey('authenticationPassword'), isFalse);
  });

  test('loading a config with a stored password removes it from storage', () async {
    await storage.write(key: key, value: jsonEncode(legacyConfig()));

    final manager = ConfigurationManager(storage: storage);
    await manager.loadConfig(username: 'alice');

    final stored = jsonDecode((await storage.read(key: key))!) as Map<String, dynamic>;
    expect(stored.containsKey('authenticationPassword'), isFalse);
    expect(await storage.read(key: key), isNot(contains('S3cret')));

    // The rest of the login configuration is kept.
    expect(manager.config!.authenticationUsername, 'alice');
    expect(manager.config!.authenticationProviderName, 'Local');
    expect(stored['serverAddress'], 'spp.example.com');
  });

  test('loading a config without a password leaves storage unchanged', () async {
    final json = legacyConfig()..remove('authenticationPassword');
    final original = jsonEncode(json);
    await storage.write(key: key, value: original);

    final manager = ConfigurationManager(storage: storage);
    await manager.loadConfig(username: 'alice');

    expect(await storage.read(key: key), original);
  });
}
