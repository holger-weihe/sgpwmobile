import Flutter
import LocalAuthentication
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "BiometricKeyChannel") {
      BiometricKeyChannel.register(with: registrar.messenger())
    }
  }
}

/// Keeps the user's data key in a Keychain item that only Face ID / Touch ID
/// can read (`.biometryCurrentSet`, this device only, requires a passcode).
///
/// Same channel and error codes as MainActivity.kt / BiometricKeyException
/// in data_encryption_service.dart. Methods not handled here (such as
/// "authenticate") reply "not implemented", so Dart falls back to local_auth.
final class BiometricKeyChannel {
  private static let channelName = "com.example.sgpwmobile/biometric"
  private static let service = "com.example.sgpwmobile.biometric-data-key"

  private static let cancelled = "CANCELLED"
  private static let lockout = "LOCKOUT"
  private static let notAvailable = "NOT_AVAILABLE"
  private static let keyInvalidated = "KEY_INVALIDATED"
  private static let notSetUp = "NOT_SET_UP"
  private static let failed = "FAILED"

  static func register(with messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(name: channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { call, result in
      let args = call.arguments as? [String: Any] ?? [:]
      let username = args["username"] as? String ?? ""
      let reason = args["reason"] as? String ?? "Log in"
      switch call.method {
      case "wrapKey":
        wrapKey(username: username, dataB64: args["data"] as? String ?? "", reason: reason, result: result)
      case "unwrapKey":
        unwrapKey(
          username: username,
          domainStateB64: args["domainState"] as? String,
          reason: reason,
          result: result)
      case "deleteKey":
        deleteItem(username: username)
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  /// Fails with a FlutterError if Face ID / Touch ID can't be used now.
  private static func biometryError(_ context: LAContext) -> FlutterError? {
    var error: NSError?
    if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
      return nil
    }
    if let laError = error as? LAError, laError.code == .biometryLockout {
      return FlutterError(code: lockout, message: nil, details: nil)
    }
    return FlutterError(code: notAvailable, message: nil, details: nil)
  }

  private static func errorCode(for laError: Error) -> String {
    guard let laError = laError as? LAError else { return failed }
    switch laError.code {
    case .userCancel, .appCancel, .systemCancel, .userFallback:
      return cancelled
    case .biometryLockout:
      return lockout
    case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
      return notAvailable
    default:
      return failed
    }
  }

  private static func baseQuery(username: String) -> [String: Any] {
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: username,
    ]
  }

  private static func deleteItem(username: String) {
    SecItemDelete(baseQuery(username: username) as CFDictionary)
  }

  /// Check Face ID / Touch ID, then store the data key in a new Keychain item
  /// that only the currently enrolled faces / fingers can read. Replies
  /// {"domainState": ...}, the enrolled-biometry fingerprint used to detect
  /// later changes.
  private static func wrapKey(
    username: String, dataB64: String, reason: String, result: @escaping FlutterResult
  ) {
    let context = LAContext()
    if let error = biometryError(context) {
      result(error)
      return
    }
    guard let data = Data(base64Encoded: dataB64) else {
      result(FlutterError(code: failed, message: "Bad data", details: nil))
      return
    }

    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
      success, error in
      DispatchQueue.main.async {
        guard success else {
          result(FlutterError(code: error.map(errorCode(for:)) ?? failed, message: nil, details: nil))
          return
        }
        guard
          let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            nil)
        else {
          result(FlutterError(code: failed, message: "Access control", details: nil))
          return
        }

        deleteItem(username: username)  // always start from a fresh item
        var item = baseQuery(username: username)
        item[kSecValueData as String] = data
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else {
          result(FlutterError(code: failed, message: "SecItemAdd \(status)", details: nil))
          return
        }

        var reply: [String: String] = [:]
        if let state = context.evaluatedPolicyDomainState {
          reply["domainState"] = state.base64EncodedString()
        }
        result(reply)
      }
    }
  }

  /// Read the data key. iOS shows the Face ID / Touch ID prompt for the
  /// Keychain item. Replies the base64 data.
  private static func unwrapKey(
    username: String, domainStateB64: String?, reason: String, result: @escaping FlutterResult
  ) {
    let context = LAContext()
    if let error = biometryError(context) {
      result(error)
      return
    }

    // Faces / fingers were added or removed since the item was made: iOS no
    // longer lets it be read, so remove it and say so.
    if let stored = domainStateB64.flatMap({ Data(base64Encoded: $0) }),
      let current = context.evaluatedPolicyDomainState,
      stored != current
    {
      deleteItem(username: username)
      result(FlutterError(code: keyInvalidated, message: nil, details: nil))
      return
    }

    context.localizedReason = reason
    var query = baseQuery(username: username)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = context

    // SecItemCopyMatching blocks while the prompt is shown: not on the main thread
    DispatchQueue.global(qos: .userInitiated).async {
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      DispatchQueue.main.async {
        switch status {
        case errSecSuccess:
          if let data = item as? Data {
            result(data.base64EncodedString())
          } else {
            result(FlutterError(code: failed, message: "No data", details: nil))
          }
        case errSecUserCanceled:
          result(FlutterError(code: cancelled, message: nil, details: nil))
        case errSecItemNotFound:
          result(FlutterError(code: notSetUp, message: nil, details: nil))
        case errSecAuthFailed:
          result(FlutterError(code: failed, message: nil, details: nil))
        default:
          result(FlutterError(code: failed, message: "SecItemCopyMatching \(status)", details: nil))
        }
      }
    }
  }
}
