package com.example.sgpwmobile

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterFragmentActivity() {
    private val CHANNEL = "com.example.sgpwmobile/biometric"

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS_PREFIX = "sgpw_bio_dek_"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        // Error codes shared with BiometricKeyException in data_encryption_service.dart
        private const val CANCELLED = "CANCELLED"
        private const val LOCKOUT = "LOCKOUT"
        private const val NOT_AVAILABLE = "NOT_AVAILABLE"
        private const val KEY_INVALIDATED = "KEY_INVALIDATED"
        private const val NOT_SET_UP = "NOT_SET_UP"
        private const val FAILED = "FAILED"
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        // Initialize TLS channel handler for native mutual TLS support
        val tlsHandler = TlsChannelHandler(this)
        tlsHandler.setupChannel(flutterEngine)

        // Setup biometric method channel
        setupBiometricChannel(flutterEngine)
    }

    private fun setupBiometricChannel(flutterEngine: FlutterEngine) {
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "authenticate" -> {
                        val reason = call.argument<String>("reason") ?: "Authenticate"
                        authenticateWithBiometric(reason, result)
                    }
                    "wrapKey" -> wrapKey(
                        call.argument<String>("username") ?: "",
                        call.argument<String>("data") ?: "",
                        call.argument<String>("reason") ?: "Turn on fingerprint login",
                        result
                    )
                    "unwrapKey" -> unwrapKey(
                        call.argument<String>("username") ?: "",
                        call.argument<String>("iv") ?: "",
                        call.argument<String>("ct") ?: "",
                        call.argument<String>("reason") ?: "Log in",
                        result
                    )
                    "deleteKey" -> {
                        try {
                            keyStore().deleteEntry(keyAlias(call.argument<String>("username") ?: ""))
                            result.success(null)
                        } catch (e: Exception) {
                            result.error(FAILED, e.javaClass.simpleName, null)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    /**
     * Show the biometric prompt. Exactly one of [onSuccess] / [onError] is
     * called, at most once: a MethodChannel.Result may be completed only once,
     * a second reply throws IllegalStateException ("Reply already submitted").
     */
    private fun showPrompt(
        reason: String,
        cryptoObject: BiometricPrompt.CryptoObject?,
        onSuccess: (BiometricPrompt.AuthenticationResult) -> Unit,
        onError: (Int) -> Unit
    ) {
        val replied = AtomicBoolean(false)

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            // Final outcome: cancelled, lockout after too many attempts, no hardware, etc.
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                if (replied.compareAndSet(false, true)) onError(errorCode)
            }

            // Final outcome: recognized
            override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(authResult)
                if (replied.compareAndSet(false, true)) onSuccess(authResult)
            }

            // NOT final: a single unrecognized finger/face. The prompt stays open
            // so the user can retry; the system reports the end result through
            // onAuthenticationSucceeded or onAuthenticationError (e.g. lockout).
            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
            }
        }

        val biometricPrompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)

        // A CryptoObject requires a strong (class 3) biometric
        val authenticators = if (cryptoObject != null) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.BIOMETRIC_WEAK
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Biometric Authentication")
            .setSubtitle(reason)
            .setAllowedAuthenticators(authenticators)
            .setNegativeButtonText("Cancel")
            .build()

        if (cryptoObject != null) {
            biometricPrompt.authenticate(promptInfo, cryptoObject)
        } else {
            biometricPrompt.authenticate(promptInfo)
        }
    }

    private fun authenticateWithBiometric(reason: String, result: MethodChannel.Result) {
        showPrompt(reason, null, { result.success(true) }, { result.success(false) })
    }

    // -------------------------------------------------------------------------
    // Fingerprint-bound data key
    // -------------------------------------------------------------------------

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun keyAlias(username: String) = KEY_ALIAS_PREFIX + username

    /**
     * New AES key in the Android Keystore that can only be used right after a
     * strong fingerprint check (for each use), and that Android makes unusable
     * when the device's fingerprints change.
     */
    private fun createBiometricKey(alias: String): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun errorCodeFor(biometricError: Int): String = when (biometricError) {
        BiometricPrompt.ERROR_USER_CANCELED,
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_CANCELED -> CANCELLED
        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> LOCKOUT
        BiometricPrompt.ERROR_NO_BIOMETRICS,
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE -> NOT_AVAILABLE
        else -> FAILED
    }

    private fun canUseStrongBiometric(): Boolean =
        BiometricManager.from(this)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /** Encrypt [dataB64] with a new fingerprint-bound key. Replies {iv, ct}. */
    private fun wrapKey(username: String, dataB64: String, reason: String, result: MethodChannel.Result) {
        if (!canUseStrongBiometric()) {
            result.error(NOT_AVAILABLE, "No strong biometric enrolled", null)
            return
        }
        val cipher: Cipher
        try {
            val alias = keyAlias(username)
            keyStore().deleteEntry(alias) // always start from a fresh key
            val key = createBiometricKey(alias)
            cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
        } catch (e: Exception) {
            result.error(FAILED, e.javaClass.simpleName, null)
            return
        }

        showPrompt(
            reason,
            BiometricPrompt.CryptoObject(cipher),
            { authResult ->
                try {
                    val authedCipher = authResult.cryptoObject?.cipher
                        ?: throw IllegalStateException("No cipher")
                    val ct = authedCipher.doFinal(Base64.decode(dataB64, Base64.NO_WRAP))
                    result.success(
                        mapOf(
                            "iv" to Base64.encodeToString(authedCipher.iv, Base64.NO_WRAP),
                            "ct" to Base64.encodeToString(ct, Base64.NO_WRAP)
                        )
                    )
                } catch (e: Exception) {
                    result.error(FAILED, e.javaClass.simpleName, null)
                }
            },
            { code -> result.error(errorCodeFor(code), null, null) }
        )
    }

    /** Decrypt a value made by [wrapKey]. Replies the base64 data. */
    private fun unwrapKey(username: String, ivB64: String, ctB64: String, reason: String, result: MethodChannel.Result) {
        if (!canUseStrongBiometric()) {
            result.error(NOT_AVAILABLE, "No strong biometric enrolled", null)
            return
        }
        val cipher: Cipher
        try {
            val key = keyStore().getKey(keyAlias(username), null) as? SecretKey
            if (key == null) {
                result.error(NOT_SET_UP, "No fingerprint key", null)
                return
            }
            cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP)))
        } catch (e: KeyPermanentlyInvalidatedException) {
            // Fingerprints were added or removed since the key was made
            try {
                keyStore().deleteEntry(keyAlias(username))
            } catch (_: Exception) {
            }
            result.error(KEY_INVALIDATED, null, null)
            return
        } catch (e: Exception) {
            result.error(FAILED, e.javaClass.simpleName, null)
            return
        }

        showPrompt(
            reason,
            BiometricPrompt.CryptoObject(cipher),
            { authResult ->
                try {
                    val authedCipher = authResult.cryptoObject?.cipher
                        ?: throw IllegalStateException("No cipher")
                    val data = authedCipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
                    result.success(Base64.encodeToString(data, Base64.NO_WRAP))
                } catch (e: Exception) {
                    result.error(FAILED, e.javaClass.simpleName, null)
                }
            },
            { code -> result.error(errorCodeFor(code), null, null) }
        )
    }
}
