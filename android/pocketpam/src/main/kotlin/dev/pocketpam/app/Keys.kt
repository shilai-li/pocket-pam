package dev.pocketpam.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import dev.pocketpam.core.SignResult
import dev.pocketpam.core.X25519Static
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * The app's Android Keystore keys. Private keys never leave the Keystore.
 *
 * - Approval key (per enrollment): P-256 ECDSA, StrongBox if available else
 *   TEE, usable only within 300 s of a strong-biometric authentication and
 *   while the device is unlocked, and invalidated by a new fingerprint
 *   (ADR 0006, docs/protocol_v2.md §6.3, §6.5).
 * - Noise static key (per enrollment): X25519 for key agreement, in the TEE
 *   (StrongBox refuses X25519, A2), with no user authentication so the
 *   session can run in the background.
 * - Storage key: AES-256-GCM that encrypts the enrollment record (its PSK)
 *   at rest.
 */
object Keys {
    private const val PROVIDER = "AndroidKeyStore"
    const val APPROVAL_VALIDITY_SECONDS = 300
    private const val STORAGE_ALIAS = "pocketpam_storage_v1"

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    /** A fresh random alias, so a new pairing never reuses a key. */
    fun newAlias(kind: String): String {
        val r = ByteArray(8).also { SecureRandom().nextBytes(it) }
        return "pocketpam_${kind}_" + r.joinToString("") { String.format(Locale.ROOT, "%02x", it) }
    }

    /** Generates the approval key; returns true if StrongBox holds it. */
    fun newApprovalKey(alias: String): Boolean = try {
        generateApproval(alias, strongBox = true)
        true
    } catch (_: StrongBoxUnavailableException) {
        generateApproval(alias, strongBox = false)
        false
    }

    private fun generateApproval(alias: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(APPROVAL_VALIDITY_SECONDS, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    /** The approval key's SubjectPublicKeyInfo (91 bytes, §6.3). */
    fun approvalPublicSpki(alias: String): ByteArray? = keyStore().getCertificate(alias)?.publicKey?.encoded

    /** Signs with SHA-256 ECDSA; DER out, or why the Keystore refused. */
    fun signApproval(alias: String, input: ByteArray): SignResult {
        return try {
            val key = keyStore().getKey(alias, null) as? PrivateKey ?: return SignResult.Failed
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(input)
                sign()
            }
            SignResult.Signed(der.toList())
        } catch (_: UserNotAuthenticatedException) {
            SignResult.NeedsAuthentication
        } catch (_: KeyPermanentlyInvalidatedException) {
            SignResult.Invalidated
        } catch (_: Exception) {
            SignResult.Failed
        }
    }

    fun newNoiseKey(alias: String) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("x25519")) // NamedParameterSpec is refused (A2, measured)
            .build()
        KeyPairGenerator.getInstance("XDH", PROVIDER).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    /** The Noise static key as java-noise needs it (the private half stays in the Keystore). */
    fun noiseStatic(alias: String): X25519Static? {
        val ks = keyStore()
        val priv = ks.getKey(alias, null) as PrivateKey? ?: return null
        val pub = ks.getCertificate(alias)?.publicKey ?: return null
        return X25519Static(KeyPair(pub, priv))
    }

    /**
     * Checks what the Keystore actually made for [alias], not what was asked
     * for: secure hardware (TEE or StrongBox), and for the approval key a
     * strong biometric, enforced by that hardware, with the 300 s validity,
     * invalidated by a new fingerprint. Throws if not; the caller deletes the key.
     */
    fun requireSecure(alias: String, approval: Boolean) {
        val key = keyStore().getKey(alias, null) as? PrivateKey ?: throw IllegalStateException("$alias missing")
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        val level = info.securityLevel
        check(
            level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                level == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                level == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
        ) { "key not in secure hardware (level $level)" }
        if (approval) {
            check(
                info.isUserAuthenticationRequired &&
                    info.isUserAuthenticationRequirementEnforcedBySecureHardware &&
                    info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
                    info.userAuthenticationValidityDurationSeconds == APPROVAL_VALIDITY_SECONDS &&
                    info.isInvalidatedByBiometricEnrollment,
            ) { "approval key properties not as requested" }
        }
    }

    /** Deletes every pairing key this app made (by alias prefix), for a
     *  stored record that cannot be read and so cannot name its keys. */
    fun deleteAllPairingKeys(): Boolean = try {
        val ks = keyStore()
        ks.aliases().toList().filter { it.startsWith("pocketpam_noise_") || it.startsWith("pocketpam_approval_") }
            .forEach { ks.deleteEntry(it) }
        true
    } catch (_: Exception) {
        false
    }

    fun delete(alias: String): Boolean = try {
        keyStore().deleteEntry(alias)
        true
    } catch (_: Exception) {
        false
    }

    fun storageKey(): SecretKey {
        val ks = keyStore()
        (ks.getKey(STORAGE_ALIAS, null) as SecretKey?)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(STORAGE_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }
}
