package com.example.sgpwmobile

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : FlutterFragmentActivity() {
    private val CHANNEL = "com.example.sgpwmobile/biometric"
    private lateinit var executor: Executor
    private lateinit var biometricPrompt: BiometricPrompt
    private lateinit var promptInfo: BiometricPrompt.PromptInfo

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
                if (call.method == "authenticate") {
                    val reason = call.argument<String>("reason") ?: "Authenticate"
                    authenticateWithBiometric(reason, result)
                } else {
                    result.notImplemented()
                }
            }
    }

    private fun authenticateWithBiometric(reason: String, result: MethodChannel.Result) {
        executor = ContextCompat.getMainExecutor(this)

        // A MethodChannel.Result may be completed only once; a second reply
        // throws IllegalStateException ("Reply already submitted").
        val replied = AtomicBoolean(false)
        fun reply(success: Boolean) {
            if (replied.compareAndSet(false, true)) {
                result.success(success)
            }
        }

        // Create biometric prompt callback
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            // Final outcome: cancelled, lockout after too many attempts, no hardware, etc.
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                reply(false)
            }

            // Final outcome: recognized
            override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(authResult)
                reply(true)
            }

            // NOT final: a single unrecognized finger/face. The prompt stays open
            // so the user can retry; the system reports the end result through
            // onAuthenticationSucceeded or onAuthenticationError (e.g. lockout).
            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
            }
        }

        biometricPrompt = BiometricPrompt(this, executor, callback)
        
        promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Biometric Authentication")
            .setSubtitle(reason)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.BIOMETRIC_WEAK)
            .setNegativeButtonText("Cancel")
            .build()

        biometricPrompt.authenticate(promptInfo)
    }
}
