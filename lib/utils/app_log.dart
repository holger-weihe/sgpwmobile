import 'package:flutter/foundation.dart';

/// Debug-only logging.
///
/// `print` / `debugPrint` still reach logcat / the system console in release
/// builds, so everything goes through here and is dropped outside debug mode.
///
/// Never pass secrets (passwords, tokens, Authorization headers, cookies,
/// private keys, raw API response bodies) to this function, even in debug.
void appLog(Object? message) {
  if (kDebugMode) {
    debugPrint('$message');
  }
}
