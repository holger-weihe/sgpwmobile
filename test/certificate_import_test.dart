import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sgpwmobile/services/certificate_service.dart';

const _cert = '-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----';
const _key = '-----BEGIN PRIVATE KEY-----\nMIIEkey\n-----END PRIVATE KEY-----';
const _rsaKey = '-----BEGIN RSA PRIVATE KEY-----\nMIIErsa\n-----END RSA PRIVATE KEY-----';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('com.example.sgpwmobile/tls');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  group('PEM extraction', () {
    test('a combined PEM file yields both certificate and key', () {
      const combined = 'Bag Attributes\n$_key\nsubject=CN=test\n$_cert\n';
      expect(CertificateService.extractPemCertificate(combined), _cert);
      expect(CertificateService.extractPemPrivateKey(combined), _key);
    });

    test('a PKCS#1 RSA key is found', () {
      expect(CertificateService.extractPemPrivateKey(_rsaKey), _rsaKey);
    });

    test('a certificate-only file has no key', () {
      expect(CertificateService.extractPemCertificate(_cert), _cert);
      expect(CertificateService.extractPemPrivateKey(_cert), isNull);
    });

    test('non-PEM content yields nothing', () {
      expect(CertificateService.extractPemCertificate('not a certificate'), isNull);
    });
  });

  test('PFX file names are recognised', () {
    expect(CertificateService.isPkcs12FileName('client.pfx'), isTrue);
    expect(CertificateService.isPkcs12FileName('Client.P12'), isTrue);
    expect(CertificateService.isPkcs12FileName('client.pem'), isFalse);
    expect(CertificateService.isPkcs12FileName('pfx'), isFalse);
  });

  group('importPkcs12', () {
    test('passes the file and password and returns the PEM pair', () async {
      MethodCall? received;
      messenger.setMockMethodCallHandler(channel, (call) async {
        received = call;
        return {'certificate': _cert, 'privateKey': _key};
      });

      final result = await CertificateService.importPkcs12(
        Uint8List.fromList([1, 2, 3]),
        'secret',
      );

      expect(received!.method, 'importPkcs12');
      expect(received!.arguments['data'], [1, 2, 3]);
      expect(received!.arguments['password'], 'secret');
      expect(result.certificate, _cert);
      expect(result.privateKey, _key);
    });

    Future<CertificateImportException> failWith(String code) async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        throw PlatformException(code: code, message: 'native detail');
      });
      try {
        await CertificateService.importPkcs12(Uint8List(0), 'x');
      } on CertificateImportException catch (e) {
        return e;
      }
      fail('expected CertificateImportException');
    }

    test('a wrong password is reported as such', () async {
      final e = await failWith('BAD_PASSWORD');
      expect(e.wrongPassword, isTrue);
      expect(e.message, contains('password'));
    });

    test('a file without a private key is explained', () async {
      final e = await failWith('NO_KEY');
      expect(e.wrongPassword, isFalse);
      expect(e.message, contains('no private key'));
    });

    test('an unreadable file is reported as invalid', () async {
      final e = await failWith('INVALID_FILE');
      expect(e.message, contains('not a valid PFX'));
    });

    test('platforms without the native import get a clear message', () async {
      // No mock handler: the call fails with MissingPluginException
      try {
        await CertificateService.importPkcs12(Uint8List(0), 'x');
        fail('expected CertificateImportException');
      } on CertificateImportException catch (e) {
        expect(e.message, contains('only be imported on Android'));
      }
    });
  });
}
