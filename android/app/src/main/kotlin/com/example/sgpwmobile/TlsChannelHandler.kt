package com.example.sgpwmobile

import android.content.Context
import android.os.Handler
import android.os.Looper
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.bouncycastle.openssl.PEMParser
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter
import org.bouncycastle.openssl.PEMKeyPair
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.util.io.pem.PemObject
import org.bouncycastle.util.io.pem.PemWriter
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.io.StringReader
import java.io.StringWriter
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Security
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Native HTTPS with a client certificate (mutual TLS) for Safeguard
 * certificate authentication.
 *
 * Server verification: the platform trust store (with standard hostname
 * verification) is always tried first. A server certificate that fails it is
 * accepted only if its SHA-256 fingerprint equals the one the user explicitly
 * pinned for this appliance ("pinnedSha256" argument).
 *
 * Never log request headers or bodies here: they carry bearer tokens,
 * credentials and passwords.
 */
class TlsChannelHandler(private val context: Context) {
    companion object {
        private const val CHANNEL_NAME = "com.example.sgpwmobile/tls"
        private const val TAG = "TlsChannel"
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    fun setupChannel(flutterEngine: FlutterEngine) {
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            when (call.method) {
                "makeHttpsRequest" -> {
                    // Run network operation on a background thread
                    Thread {
                        try {
                            val url = call.argument<String>("url") ?: throw IllegalArgumentException("URL required")
                            val method = call.argument<String>("method") ?: "POST"
                            val body = call.argument<String>("body")
                            val headers = call.argument<Map<String, String>>("headers") ?: emptyMap()
                            val certPath = call.argument<String>("certPath") ?: throw IllegalArgumentException("Cert path required")
                            val keyPath = call.argument<String>("keyPath") ?: throw IllegalArgumentException("Key path required")
                            val timeout = call.argument<Int>("timeout") ?: 30000
                            val pinnedSha256 = call.argument<String>("pinnedSha256")

                            val response = makeHttpsRequestWithClientCert(
                                url, method, body, headers, certPath, keyPath, timeout, pinnedSha256
                            )
                            // MethodChannel results must be delivered on the main thread
                            mainHandler.post { result.success(response) }
                        } catch (e: Exception) {
                            android.util.Log.e(TAG, "Error in makeHttpsRequest: ${e.message}")
                            mainHandler.post { result.error("TLS_ERROR", e.message, null) }
                        }
                    }.start()
                }
                "importPkcs12" -> {
                    // Key derivation for the file's password can take a moment
                    Thread {
                        try {
                            val data = call.argument<ByteArray>("data")
                                ?: throw Pkcs12Exception("INVALID_FILE", "No file data")
                            val password = (call.argument<String>("password") ?: "").toCharArray()
                            val pems = importPkcs12(data, password)
                            mainHandler.post { result.success(pems) }
                        } catch (e: Pkcs12Exception) {
                            android.util.Log.e(TAG, "PKCS#12 import failed: ${e.code}")
                            mainHandler.post { result.error(e.code, e.message, null) }
                        } catch (e: Exception) {
                            android.util.Log.e(TAG, "PKCS#12 import failed: ${e.javaClass.simpleName}")
                            mainHandler.post { result.error("INVALID_FILE", e.message, null) }
                        }
                    }.start()
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun makeHttpsRequestWithClientCert(
        urlString: String,
        method: String,
        body: String?,
        headers: Map<String, String>,
        certPath: String,
        keyPath: String,
        timeout: Int,
        pinnedSha256: String?
    ): Map<String, Any> {
        val url = java.net.URL(urlString)
        val connection = url.openConnection() as HttpsURLConnection

        try {
            // Create SSL context with client certificate and verifying trust manager
            val sslContext = createSSLContextWithClientCert(certPath, keyPath, pinnedSha256)
            // TLS 1.2 only, see Tls12SocketFactory
            connection.sslSocketFactory = Tls12SocketFactory(sslContext.socketFactory)

            // Standard hostname verification. A certificate the user explicitly
            // pinned is accepted for this server even if its name does not match
            // (appliance self-signed certificates often lack the right SAN).
            val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
            connection.hostnameVerifier = HostnameVerifier { hostname, session ->
                if (defaultVerifier.verify(hostname, session)) {
                    true
                } else {
                    val peer = session.peerCertificates.firstOrNull() as? X509Certificate
                    peer != null && matchesPin(peer, pinnedSha256)
                }
            }

            // Set timeouts
            connection.connectTimeout = timeout
            connection.readTimeout = timeout

            // Set method
            connection.requestMethod = method

            // Set headers (not logged: they contain the Authorization token)
            for ((key, value) in headers) {
                connection.setRequestProperty(key, value)
            }

            // Send body if present (not logged: may contain credentials)
            if (body != null && (method == "POST" || method == "PUT")) {
                connection.doOutput = true
                val outputStream = connection.outputStream
                outputStream.write(body.toByteArray(Charsets.UTF_8))
                outputStream.close()
            }

            // Get response
            val responseCode = connection.responseCode
            android.util.Log.d(TAG, "$method ${url.path} -> $responseCode")

            val responseBody = readStream(if (responseCode in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            })

            return mapOf(
                "statusCode" to responseCode,
                "body" to responseBody,
                "headers" to connection.headerFields
                    .filterKeys { it != null }
                    .mapValues { entry -> entry.value.joinToString(";") }
            )
        } finally {
            connection.disconnect()
        }
    }

    private fun createSSLContextWithClientCert(
        certPath: String,
        keyPath: String,
        pinnedSha256: String?
    ): SSLContext {
        // Add BouncyCastle as a security provider
        if (Security.getProvider("BC") == null) {
            Security.addProvider(BouncyCastleProvider())
        }

        // Load the client certificate and private key files
        val certFile = File(certPath)
        val keyFile = File(keyPath)

        if (!certFile.exists()) throw IllegalArgumentException("Certificate file not found")
        if (!keyFile.exists()) throw IllegalArgumentException("Key file not found")

        try {
            // Parse certificate and private key from PEM files
            val certificate = parseCertificateFromPem(certFile.readText())
            val privateKey = parsePrivateKeyFromPem(keyFile.readText())

            // Create an in-memory PKCS12 keystore with the certificate and private key
            val keyStore = KeyStore.getInstance("PKCS12")
            keyStore.load(null, null)

            val certificateChain = arrayOf(certificate)
            val keyPassword = "".toCharArray()
            keyStore.setKeyEntry("client", privateKey, keyPassword, certificateChain)

            // Initialize KeyManagerFactory
            val kmf = KeyManagerFactory.getInstance("X509")
            kmf.init(keyStore, keyPassword)

            // Protocol version is limited to TLS 1.2 by Tls12SocketFactory
            val sslContext = SSLContext.getInstance("TLS")

            // Verify the server against the platform trust store, falling back
            // to the certificate the user explicitly pinned for this appliance.
            val trustManagers = arrayOf<TrustManager>(PinningTrustManager(pinnedSha256))

            sslContext.init(kmf.keyManagers, trustManagers, java.security.SecureRandom())
            return sslContext
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Error creating SSL context: ${e.message}")
            throw Exception("Failed to create SSL context: ${e.message}", e)
        }
    }

    /** SHA-256 over the certificate's DER encoding, compared ignoring case and separators. */
    private fun matchesPin(cert: X509Certificate, pinnedSha256: String?): Boolean {
        if (pinnedSha256.isNullOrBlank()) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val actual = digest.joinToString("") { "%02x".format(it) }
        val expected = pinnedSha256.filter { it.isLetterOrDigit() }.lowercase()
        return MessageDigest.isEqual(actual.toByteArray(), expected.toByteArray())
    }

    /** System trust store first; the user-pinned certificate as the only fallback. */
    private inner class PinningTrustManager(private val pinnedSha256: String?) : X509TrustManager {
        private val systemTrustManager: X509TrustManager = run {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = systemTrustManager.acceptedIssuers

        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
            systemTrustManager.checkClientTrusted(chain, authType)
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            try {
                systemTrustManager.checkServerTrusted(chain, authType)
            } catch (e: CertificateException) {
                if (chain.isNotEmpty() && matchesPin(chain[0], pinnedSha256)) {
                    return
                }
                throw CertificateException(
                    "Server certificate is not trusted by the system and is not pinned for this appliance",
                    e
                )
            }
        }
    }

    /**
     * Restricts client-certificate connections to TLS 1.2.
     *
     * Under TLS 1.3 the Safeguard rSTS asks for the client certificate only
     * after the handshake (post-handshake authentication), which Android's
     * TLS stack does not support: the certificate is never sent and the
     * appliance answers "Invalid credentials". Under TLS 1.2 it asks during
     * the handshake, so the certificate is presented.
     */
    private class Tls12SocketFactory(
        private val delegate: javax.net.ssl.SSLSocketFactory
    ) : javax.net.ssl.SSLSocketFactory() {
        private fun tls12(socket: java.net.Socket): java.net.Socket {
            (socket as? javax.net.ssl.SSLSocket)?.enabledProtocols = arrayOf("TLSv1.2")
            return socket
        }

        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
        override fun createSocket(s: java.net.Socket, host: String, port: Int, autoClose: Boolean) =
            tls12(delegate.createSocket(s, host, port, autoClose))
        override fun createSocket(host: String, port: Int) =
            tls12(delegate.createSocket(host, port))
        override fun createSocket(host: String, port: Int, localHost: java.net.InetAddress, localPort: Int) =
            tls12(delegate.createSocket(host, port, localHost, localPort))
        override fun createSocket(host: java.net.InetAddress, port: Int) =
            tls12(delegate.createSocket(host, port))
        override fun createSocket(address: java.net.InetAddress, port: Int, localAddress: java.net.InetAddress, localPort: Int) =
            tls12(delegate.createSocket(address, port, localAddress, localPort))
        override fun createSocket(): java.net.Socket = tls12(delegate.createSocket())
    }

    /** A PKCS#12 import failure; [code] is passed to Dart as the error code. */
    private class Pkcs12Exception(val code: String, message: String) : Exception(message)

    /**
     * Reads a PFX/PKCS#12 file and returns its client certificate and private
     * key as PEM ("certificate": CERTIFICATE, "privateKey": PKCS#8 PRIVATE KEY),
     * the format the rest of the app stores and uses.
     *
     * Uses the bundled Bouncy Castle provider directly, so files protected
     * with AES (OpenSSL 3, current Windows) or the older 3DES/RC2 schemes all
     * work on every Android version.
     */
    private fun importPkcs12(data: ByteArray, password: CharArray): Map<String, String> {
        val keyStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider())
        try {
            keyStore.load(ByteArrayInputStream(data), password)
        } catch (e: IOException) {
            val text = (e.message ?: "") + " " + (e.cause?.message ?: "")
            val wrongPassword = text.contains("password", ignoreCase = true) ||
                text.contains("mac", ignoreCase = true) ||
                e.cause is java.security.UnrecoverableKeyException
            throw Pkcs12Exception(
                if (wrongPassword) "BAD_PASSWORD" else "INVALID_FILE",
                e.message ?: "Could not read the file"
            )
        }

        val alias = keyStore.aliases().toList().firstOrNull { keyStore.isKeyEntry(it) }
            ?: throw Pkcs12Exception("NO_KEY", "The file contains no private key")
        val key = try {
            keyStore.getKey(alias, password)
        } catch (e: java.security.UnrecoverableKeyException) {
            throw Pkcs12Exception("BAD_PASSWORD", e.message ?: "Could not unlock the private key")
        }
        val privateKey = key as? PrivateKey
            ?: throw Pkcs12Exception("NO_KEY", "The file contains no private key")
        val certificate = keyStore.getCertificate(alias) as? X509Certificate
            ?: throw Pkcs12Exception("NO_CERTIFICATE", "The file contains no certificate for its private key")

        return mapOf(
            "certificate" to toPem("CERTIFICATE", certificate.encoded),
            // PrivateKey.encoded is PKCS#8, which parsePrivateKeyFromPem reads
            "privateKey" to toPem("PRIVATE KEY", privateKey.encoded)
        )
    }

    private fun toPem(type: String, der: ByteArray): String {
        val out = StringWriter()
        PemWriter(out).use { it.writeObject(PemObject(type, der)) }
        return out.toString()
    }

    private fun parseCertificateFromPem(pemContent: String): X509Certificate {
        try {
            val pemParser = PEMParser(StringReader(pemContent))
            val obj = pemParser.readObject()

            val certificateHolder = obj as? X509CertificateHolder
                ?: throw IllegalArgumentException("PEM object is not X509Certificate: ${obj?.javaClass?.name}")
            pemParser.close()

            // Don't specify "BC" provider - use the default provider for X.509
            return JcaX509CertificateConverter().getCertificate(certificateHolder)
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Error parsing certificate: ${e.message}")
            throw Exception("Failed to parse certificate: ${e.message}", e)
        }
    }

    private fun parsePrivateKeyFromPem(pemContent: String): PrivateKey {
        try {
            val pemParser = PEMParser(StringReader(pemContent))
            val obj = pemParser.readObject()

            // PKCS#8 ("BEGIN PRIVATE KEY") or PKCS#1 ("BEGIN RSA PRIVATE KEY")
            val privateKeyInfo = when (obj) {
                is PrivateKeyInfo -> obj
                is PEMKeyPair -> obj.privateKeyInfo
                else -> throw IllegalArgumentException("PEM object is not a private key: ${obj?.javaClass?.name}")
            }
            pemParser.close()

            // Don't specify "BC" provider - use the default provider for RSA
            return JcaPEMKeyConverter().getPrivateKey(privateKeyInfo)
        } catch (e: Exception) {
            android.util.Log.e(TAG, "Error parsing private key: ${e.message}")
            throw Exception("Failed to parse private key: ${e.message}", e)
        }
    }

    private fun readStream(stream: java.io.InputStream?): String {
        if (stream == null) return ""
        val reader = BufferedReader(InputStreamReader(stream, Charsets.UTF_8))
        val sb = StringBuilder()
        var line: String?
        while (reader.readLine().also { line = it } != null) {
            sb.append(line).append("\n")
        }
        reader.close()
        return sb.toString()
    }
}
