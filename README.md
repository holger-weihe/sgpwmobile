# Mobile Password Client for Safeguard 

A Flutter application for secure account and password management with One Identity Safeguard for Privileged Passwords integration.

## Disclaimer

This app is provided as-is with no support. This is a private project and has no relation to One Identity and is not an official One Identity product, except that the app requires access to an instance of the Safeguard Privileged Passwords appliance. 

## Overview

This repository contains a cross-platform Flutter app that helps users manage accounts, passwords, and API requests using secure local storage, encryption, and biometric authentication.

Key features:
- Secure account authentication and session handling
- Password vault and account management screens
- Local encrypted storage using `flutter_secure_storage` and `sqflite`
- Biometric login support via `local_auth`
- Client certificate login and server certificate pinning
- Browser login to Safeguard (OAuth 2.0 authorization code with PKCE)
- Support for Android, iOS, macOS, Windows, and Linux

## Logging in to Safeguard

In Safeguard Setup, enter the appliance address and choose one or more login methods. The app tries certificate login first. If that fails, it uses browser login when it is turned on, and otherwise asks for the password:

- **Certificate Login**: a client certificate and private key, used over mutual TLS.
- **Password Login**: an authentication provider and username. The app asks for the password at each login and never stores it.
- **Browser Login**: turn on "Use browser login" to log in on the appliance's own login page in a browser tab, using the OAuth 2.0 authorization code flow with PKCE. This works with every login method the appliance offers, including external identity providers and multi-factor authentication, and the app never sees the password. When it is on, it replaces the password prompt. Use "Log in with browser" to try it.

For browser login, the app briefly listens on a random port on the device's loopback address (`localhost`), where the appliance sends the login result. If the appliance uses a self-signed certificate, the browser shows its own certificate warning: trusting the certificate in the app does not apply to the browser. On Android, close the browser tab after the "Login complete" page; on iOS it closes by itself.

## Getting Started

### Prerequisites
- Flutter SDK 3.47.0 or newer (Dart 3.13 or newer)
- Git
- Android Studio / Xcode / Visual Studio for platform-specific tooling

### Install dependencies

```bash
flutter pub get
```

### Run the app

```bash
flutter run
```

To target a specific platform:

```bash
flutter run -d chrome
flutter run -d android
flutter run -d ios
flutter run -d windows
flutter run -d macos
flutter run -d linux
```

## Build

Android APK:

```bash
flutter build apk --release
```

iOS archive:

```bash
flutter build ios --release
```

macOS build:

```bash
flutter build macos --release
```

Windows build:

```bash
flutter build windows --release
```

Linux build:

```bash
flutter build linux --release
```

## Project Structure

- `lib/` - main application code
  - `main.dart` - app entry point
  - `models/` - data model definitions
  - `screens/` - UI screens and navigation
  - `services/` - backend, storage, and security services
- `assets/` - app assets and images
- `android/`, `ios/`, `windows/`, `macos/`, `linux/` - platform-specific projects

## Dependencies

Main dependencies used by the app:
- `flutter_secure_storage`
- `sqflite`
- `local_auth`
- `dio`
- `http`
- `encrypt`
- `pointycastle`
- `file_picker`
- `url_launcher`
- `intl`

- requires access to an instance of the "One Identity Safeguard Privileged Password" appliance

## Notes

- The package is currently configured with `publish_to: 'none'` in `pubspec.yaml`.
- Customize `assets/images/` and configuration files before publishing.

## Screenshots

| Screenshot | Screenshot |
| --- | --- |
| <div align="center"><img src="assets/APITest.png" width="180" alt="APITest.png" /><br/>APITest.png</div> | <div align="center"><img src="assets/AccountDetails.png" width="180" alt="AccountDetails.png" /><br/>AccountDetails.png</div> |
| <div align="center"><img src="assets/AccountManagement.png" width="180" alt="AccountManagement.png" /><br/>AccountManagement.png</div> | <div align="center"><img src="assets/CertificateSetup.png" width="180" alt="CertificateSetup.png" /><br/>CertificateSetup.png</div> |
| <div align="center"><img src="assets/CreateAccount.png" width="180" alt="CreateAccount.png" /><br/>CreateAccount.png</div> | <div align="center"><img src="assets/LoginScreen.png" width="180" alt="LoginScreen.png" /><br/>LoginScreen.png</div> |
| <div align="center"><img src="assets/OfflineListView.png" width="180" alt="OfflineListView.png" /><br/>OfflineListView.png</div> | <div align="center"><img src="assets/OnlineTreeView.png" width="180" alt="OnlineTreeView.png" /><br/>OnlineTreeView.png</div> |
| <div align="center"><img src="assets/PasswordSetup.png" width="180" alt="PasswordSetup.png" /><br/>PasswordSetup.png</div> | <div align="center"><img src="assets/SafeguardSetup.png" width="180" alt="SafeguardSetup.png" /><br/>SafeguardSetup.png</div> |
