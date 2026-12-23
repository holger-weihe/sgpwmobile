import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/models/cached_password.dart';
import 'package:sgpwmobile/services/certificate_service.dart';
import 'package:sgpwmobile/services/data_encryption_service.dart';
import 'package:sgpwmobile/services/database_service.dart';
import 'package:sgpwmobile/services/safeguard_service.dart';

/// In-memory stand-in for the SQLite-backed cache.
class FakeDatabaseService extends DatabaseService {
  final Map<String, CachedPassword> rows = {};

  @override
  Future<CachedPassword?> getCachedPassword(String username, String accountId) async =>
      rows['$username/$accountId'];

  @override
  Future<void> insertCachedPassword(CachedPassword cachedPassword) async {
    rows['${cachedPassword.username}/${cachedPassword.accountId}'] = cachedPassword;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FakeDatabaseService db;
  late SafeguardService service;

  setUp(() async {
    FlutterSecureStorage.setMockInitialValues({});
    DataEncryptionService.lockAll();
    // Cached passwords can only be written and read while the user's data
    // key is unlocked (after login).
    await DataEncryptionService(pbkdf2Iterations: 1000)
        .unlockWithPassword('alice', 'app-password');
    db = FakeDatabaseService();
    service = SafeguardService(
      serverAddress: 'spp.example.com',
      certificateService: CertificateService(),
      databaseService: db,
      dataEncryptionService: DataEncryptionService(),
      username: 'alice',
    );
  });

  Future<String?> cacheAndRead(String password, DateTime? accountExpiration) async {
    await service.cachePassword(
      accountId: '42',
      accountName: 'root',
      passwordValue: password,
      accountExpirationDate: accountExpiration,
    );
    return service.getCachedPassword(accountId: '42', isOfflineMode: true);
  }

  test('expired account returns the exact password (no expiry marker)', () async {
    // DateTime.toString() contains colons, which broke the old
    // "ACCOUNT_EXPIRED:<date>:<password>" parsing in the UI.
    final expired = DateTime.utc(2025, 6, 30, 12, 34, 56);
    expect(await cacheAndRead('pa:ss:word', expired), 'pa:ss:word');
  });

  test('non-expired account returns the exact password', () async {
    final future = DateTime.now().add(const Duration(days: 30));
    expect(await cacheAndRead('S3cret!', future), 'S3cret!');
  });

  test('account without expiration date returns the exact password', () async {
    expect(await cacheAndRead('S3cret!', null), 'S3cret!');
  });
}
