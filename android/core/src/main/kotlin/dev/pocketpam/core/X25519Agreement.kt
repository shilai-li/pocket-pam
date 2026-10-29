package dev.pocketpam.core

import com.eatthepath.noise.component.NoiseKeyAgreement
import java.security.InvalidKeyException
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.XECKey
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

/** An X25519 result that was all zero: a small-order key (docs/protocol_v2.md §5.2). */
class AllZeroSecretException : InvalidKeyException("all-zero X25519 result (§5.2)")

/**
 * X25519 for java-noise on Android, as measured for A2/A3 by the device probe
 * (docs/protocol_v2.md §14). java-noise's
 * own component fails on Android: it requires `XECKey`, which the platform's
 * software X25519 keys do not implement, and it reuses one KeyAgreement whose
 * provider the first key fixes, so Keystore and software keys cannot mix.
 * This keeps java-noise's key generation and encoding, checks keys by their
 * exact X25519 encoding or named curve, uses a fresh KeyAgreement per
 * agreement (from the Android Keystore for a Keystore private key), and
 * rejects an all-zero result.
 */
class X25519Agreement(private val base: NoiseKeyAgreement = NoiseKeyAgreement.getInstance("25519")) :
    NoiseKeyAgreement by base {

    override fun generateSecret(privateKey: PrivateKey, publicKey: PublicKey): ByteArray {
        val ka = if (isKeystoreKey(privateKey)) {
            KeyAgreement.getInstance("XDH", "AndroidKeyStore")
        } else {
            KeyAgreement.getInstance("X25519")
        }
        ka.init(privateKey)
        try {
            ka.doPhase(publicKey, true)
        } catch (e: InvalidKeyException) {
            // The key's encoding was checked already, so this is the provider
            // refusing a small-order point itself (the JDK does): the same
            // condition as an all-zero result.
            throw IllegalArgumentException(AllZeroSecretException().apply { initCause(e) })
        }
        val secret = ka.generateSecret()
        if (secret.all { it == 0.toByte() }) {
            throw IllegalArgumentException(AllZeroSecretException())
        }
        return secret
    }

    override fun checkPublicKey(publicKey: PublicKey) {
        val encoded = publicKey.encoded ?: throw InvalidKeyException("public key has no encoding")
        if (encoded.size != X509_PREFIX.size + 32 || !encoded.copyOfRange(0, X509_PREFIX.size).contentEquals(X509_PREFIX)) {
            throw InvalidKeyException("not an X25519 SubjectPublicKeyInfo")
        }
    }

    override fun checkKeyPair(keyPair: KeyPair) {
        checkPublicKey(keyPair.public)
        val priv = keyPair.private
        if (priv is XECKey) {
            val params = priv.params
            if (params !is NamedParameterSpec || params.name != "X25519") {
                throw InvalidKeyException("not an X25519 private key")
            }
        } else {
            val encoded = priv.encoded ?: throw InvalidKeyException("private key has neither curve nor encoding")
            if (encoded.size != PKCS8_PREFIX.size + 32 || !encoded.copyOfRange(0, PKCS8_PREFIX.size).contentEquals(PKCS8_PREFIX)) {
                throw InvalidKeyException("not an X25519 PKCS#8 private key")
            }
        }
    }

    companion object {
        // SubjectPublicKeyInfo and PKCS#8 prefixes for id-X25519 (RFC 8410).
        val X509_PREFIX = hexBytes("302a300506032b656e032100")
        val PKCS8_PREFIX = hexBytes("302e020100300506032b656e04220420")
        private val BASE_POINT = ByteArray(32).also { it[0] = 9 }

        fun isKeystoreKey(key: Key) = key.javaClass.name.contains("AndroidKeyStore")

        fun publicKey(raw: ByteArray): PublicKey =
            KeyFactory.getInstance("XDH").generatePublic(X509EncodedKeySpec(X509_PREFIX + raw))

        fun privateKey(raw: ByteArray): PrivateKey =
            KeyFactory.getInstance("XDH").generatePrivate(PKCS8EncodedKeySpec(PKCS8_PREFIX + raw))

        /** The 32 raw bytes of an X25519 public key. */
        fun rawPublic(key: PublicKey): ByteArray {
            val encoded = key.encoded
            require(encoded != null && encoded.size == X509_PREFIX.size + 32) { "not an X25519 public key" }
            return encoded.copyOfRange(X509_PREFIX.size, encoded.size)
        }

        /** A software key pair from a raw private key (tests and the fixed
         *  ephemerals of the vectors only; the app's static key lives in the Keystore). */
        fun keyPairFromRaw(raw: ByteArray): KeyPair {
            val priv = privateKey(raw)
            val ka = KeyAgreement.getInstance("X25519")
            ka.init(priv)
            ka.doPhase(publicKey(BASE_POINT), true)
            return KeyPair(publicKey(ka.generateSecret()), priv)
        }

        private fun hexBytes(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }
}
