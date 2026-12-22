import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:pointycastle/export.dart' as pc;

/// PBKDF2-HMAC-SHA256. Slow on purpose, so it runs off the UI thread.
Future<Uint8List> pbkdf2Sha256(
  String password,
  Uint8List salt,
  int iterations, {
  int length = 32,
}) =>
    compute(_pbkdf2, _KdfInput(password, salt, iterations, length));

class _KdfInput {
  final String password;
  final Uint8List salt;
  final int iterations;
  final int length;
  const _KdfInput(this.password, this.salt, this.iterations, this.length);
}

Uint8List _pbkdf2(_KdfInput input) {
  final derivator = pc.PBKDF2KeyDerivator(pc.HMac(pc.SHA256Digest(), 64))
    ..init(pc.Pbkdf2Parameters(input.salt, input.iterations, input.length));
  return derivator.process(Uint8List.fromList(utf8.encode(input.password)));
}

/// Compares two byte lists in time that doesn't depend on where they differ.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}
