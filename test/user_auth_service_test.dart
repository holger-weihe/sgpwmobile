import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/models/user.dart';
import 'package:sgpwmobile/services/data_encryption_service.dart';
import 'package:sgpwmobile/services/database_service.dart';
import 'package:sgpwmobile/services/user_auth_service.dart';

/// In-memory stand-in for the users table.
class FakeUserDatabase extends DatabaseService {
  final Map<String, User> users = {};

  @override
  Future<void> insertUser(User user) async => users[user.username] = user;

  @override
  Future<User?> getUser(String username) async => users[username];

  @override
  Future<void> updateUser(User user) async => users[user.username] = user;

  @override
  Future<void> updateLastLogin(String username) async {}
}

/// A hash exactly as earlier versions wrote it.
String legacyHash(String password, String salt) {
  var hash = password;
  for (var i = 0; i < 10000; i++) {
    hash = sha256.convert(utf8.encode(hash + salt)).toString();
  }
  return '$salt:$hash';
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const password = 'Corr3ct-horse!';
  late FakeUserDatabase db;

  /// Low PBKDF2 cost keeps the tests fast; the app uses the defaults.
  UserAuthService newService({int hashIterations = 1000}) => UserAuthService(
        databaseService: db,
        encryptionService: DataEncryptionService(pbkdf2Iterations: 1000),
        hashIterations: hashIterations,
      );

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    DataEncryptionService.lockAll();
    db = FakeUserDatabase();
  });

  test('new hashes use PBKDF2-SHA256 with a random salt', () async {
    final service = newService();
    await service.register(username: 'alice', password: password);
    await service.register(username: 'bob', password: password);

    final alice = db.users['alice']!.passwordHash;
    final bob = db.users['bob']!.passwordHash;
    expect(alice, startsWith(r'pbkdf2-sha256$1000$'));
    expect(alice.split(r'$'), hasLength(4));
    expect(alice, isNot(bob)); // same password, different salt
    expect(alice, isNot(contains(password)));
  });

  test('login accepts the right password and rejects a wrong one', () async {
    final service = newService();
    await service.register(username: 'alice', password: password);

    expect((await service.login(username: 'alice', password: 'Wr0ng-password!')).success, isFalse);
    expect((await service.login(username: 'alice', password: password)).success, isTrue);
  });

  test('a legacy hash still logs in and is replaced at that login', () async {
    db.users['alice'] = User(
      username: 'alice',
      passwordHash: legacyHash(password, '0123456789abcdef'),
      createdAt: DateTime(2025),
    );
    final service = newService();

    expect((await service.login(username: 'alice', password: 'Wr0ng-password!')).success, isFalse);
    expect(db.users['alice']!.passwordHash, startsWith('0123456789abcdef:'));

    expect((await service.login(username: 'alice', password: password)).success, isTrue);
    expect(db.users['alice']!.passwordHash, startsWith(r'pbkdf2-sha256$'));

    // And the new hash works
    DataEncryptionService.lockAll();
    expect((await service.login(username: 'alice', password: password)).success, isTrue);
  });

  test('a hash with fewer iterations than current is upgraded at login', () async {
    await newService(hashIterations: 500).register(username: 'alice', password: password);
    expect(db.users['alice']!.passwordHash, startsWith(r'pbkdf2-sha256$500$'));

    expect((await newService().login(username: 'alice', password: password)).success, isTrue);
    expect(db.users['alice']!.passwordHash, startsWith(r'pbkdf2-sha256$1000$'));
  });

  test('changing the password writes a new hash', () async {
    final service = newService();
    await service.register(username: 'alice', password: password);
    await service.login(username: 'alice', password: password);

    const newPassword = 'N3w-password!!';
    final result = await service.changePassword(
      username: 'alice',
      oldPassword: password,
      newPassword: newPassword,
    );
    expect(result.success, isTrue);
    expect((await service.login(username: 'alice', password: password)).success, isFalse);
    expect((await service.login(username: 'alice', password: newPassword)).success, isTrue);
  });

  test('a malformed stored hash never matches', () async {
    db.users['alice'] = User(
      username: 'alice',
      passwordHash: r'pbkdf2-sha256$not-a-number$x$y',
      createdAt: DateTime(2025),
    );
    expect((await newService().login(username: 'alice', password: password)).success, isFalse);
  });
}
