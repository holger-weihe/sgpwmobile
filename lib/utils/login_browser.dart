import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:url_launcher/url_launcher.dart';

/// Opens the Safeguard login page for browser login in an in-app browser
/// tab: a Custom Tab on Android, SFSafariViewController on iOS. Both use the
/// system browser engine, so the app never sees what the user types there.
/// On iOS the app stays in the foreground while the page is shown, which
/// keeps its loopback listener running.
Future<bool> openLoginBrowser(Uri url) =>
    launchUrl(url, mode: LaunchMode.inAppBrowserView);

/// Closes the login page again where the platform allows it (iOS). On
/// Android a Custom Tab can't be closed by the app; the page tells the user
/// to return to the app.
Future<void> closeLoginBrowser() async {
  if (await supportsCloseForLaunchMode(LaunchMode.inAppBrowserView)) {
    await closeInAppWebView();
  }
}

/// Fires each time the user comes back to the app from the login page, for
/// [SafeguardService.authenticateWithBrowser]'s `returnedToApp`.
///
/// Android only: there the Custom Tab hides the app, and the app is shown
/// again only when the user closes the tab. On iOS the login page is shown
/// inside the app, so the app also comes back to the front when the user
/// returns from another app (for example an authenticator) with the page
/// still open; this stream never fires there.
Stream<void> loginBrowserReturns() {
  if (!Platform.isAndroid) return const Stream<void>.empty();

  AppLifecycleListener? listener;
  late final StreamController<void> controller;
  controller = StreamController<void>(
    onListen: () {
      var away = false;
      listener = AppLifecycleListener(onStateChange: (state) {
        if (state == AppLifecycleState.hidden ||
            state == AppLifecycleState.paused) {
          away = true;
        } else if (state == AppLifecycleState.resumed && away) {
          away = false;
          controller.add(null);
        }
      });
    },
    onCancel: () => listener?.dispose(),
  );
  return controller.stream;
}
