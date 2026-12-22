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
