package dev.pocketpam.core

import com.eatthepath.noise.NoiseHandshake
import com.eatthepath.noise.PocketPamHandshakes
import com.eatthepath.noise.NoiseTransport as JavaNoiseTransport
import java.security.KeyPair
import javax.crypto.AEADBadTagException

/**
 * The phone's side of the daemon channel (docs/protocol_v2.md §5.1-§5.2,
 * ADR 0008): `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, prologue
 * `"PocketPAM-wire-v2"`, phone = initiator, stream framing `len:u16`
 * (big-endian). Built on java-noise with [X25519Agreement], the construction
 * measured on the test phone for A3. Checked by NoiseV2VectorsTest against
 * tests/vectors/noise_v2.json. Protocol failures are [NoiseV2Exception].
 */
object NoiseV2 {
    const val MESSAGE1_MAX = 256
    const val MESSAGE2_MAX = 128
    const val MESSAGE2_MIN = 48
    const val TRANSPORT_MAX_MODE1 = 2048 + 16
    const val TRANSPORT_MAX_MODE2 = 16384 + 16
    val PROLOGUE = "PocketPAM-wire-v2".toByteArray()

    /** `len:u16` (big-endian) followed by [message]. */
    fun frame(message: ByteArray): ByteArray {
        require(message.size in 1..0xFFFF) { "message length" }
        return byteArrayOf((message.size shr 8).toByte(), message.size.toByte()) + message
    }

    /** Throws [NoiseV2Exception] ("too_long") if [len] is over the cap for [kind] (§5.1). */
    fun checkFrameLen(kind: FrameKind, len: Int) {
        val cap = when (kind) {
            FrameKind.Message1 -> MESSAGE1_MAX
            FrameKind.Message2 -> MESSAGE2_MAX
            is FrameKind.Transport -> if (kind.mode == 1) TRANSPORT_MAX_MODE1 else TRANSPORT_MAX_MODE2
        }
        if (len > cap) throw NoiseV2Exception("too_long")
    }

    /** Tests only: a static key held as raw bytes. The app's key lives in the
     *  Android Keystore (ADR 0008 decision 3, A2). */
    fun rawStaticForTests(privateKey: ByteArray): X25519Static = X25519Static(X25519Agreement.keyPairFromRaw(privateKey))

    /** A failure inside java-noise, as a protocol error class. */
    internal fun classify(e: Throwable): NoiseV2Exception {
        var c: Throwable? = e
        while (c != null) {
            if (c is AllZeroSecretException) return NoiseV2Exception("dh")
            if (c is AEADBadTagException) return NoiseV2Exception("decrypt")
            c = c.cause
        }
        return NoiseV2Exception("decrypt")
    }
}

sealed class FrameKind {
    object Message1 : FrameKind()
    object Message2 : FrameKind()
    data class Transport(val mode: Int) : FrameKind()
}

/** The phone's static X25519 key pair, wherever its private half is kept
 *  (the Android Keystore in the app, raw bytes in tests). */
class X25519Static(val keyPair: KeyPair) {
    val publicKey: ByteArray = X25519Agreement.rawPublic(keyPair.public)
}

/** One handshake as the initiator. [ephemeralForTests] fixes the ephemeral key (tests only). */
class NoiseInitiator(
    phoneStatic: X25519Static,
    hostStaticPublic: ByteArray,
    psk: ByteArray,
    ephemeralForTests: ByteArray? = null,
) {
    private val handshake: NoiseHandshake = PocketPamHandshakes.ikpsk2Initiator(
        X25519Agreement(),
        NoiseV2.PROLOGUE,
        phoneStatic.keyPair,
        ephemeralForTests?.let { X25519Agreement.keyPairFromRaw(it) },
        X25519Agreement.publicKey(hostStaticPublic),
        psk,
    )

    fun writeMessage1(payload: ByteArray): ByteArray = try {
        handshake.writeMessage(payload)
    } catch (e: RuntimeException) {
        // A small-order host key makes `es` all zero (revision 19).
        throw NoiseV2.classify(e)
    }

    /** Returns the `HELLO_ACK` payload and the transport state. */
    fun readMessage2(message: ByteArray): Pair<ByteArray, NoiseTransport> {
        if (message.size > NoiseV2.MESSAGE2_MAX) throw NoiseV2Exception("too_long")
        if (message.size < NoiseV2.MESSAGE2_MIN) throw NoiseV2Exception("too_short")
        val payload = try {
            handshake.readMessage(message)
        } catch (e: Exception) {
            throw NoiseV2.classify(e)
        }
        // The handshake hash after message 2 (§5.2); java-noise gives it once
        // the handshake is split into the transport.
        val transport = handshake.toTransport()
        return payload to NoiseTransport(transport, handshake.hash)
    }
}

/** An established session: the pair of Noise CipherStates. A failed
 *  decryption leaves the nonce unchanged (Noise §5.1); the connection layer
 *  closes the session on any failure (§5.3). */
class NoiseTransport internal constructor(private val t: JavaNoiseTransport, binding: ByteArray) {
    /** The handshake hash after message 2 (§5.2 `channel_binding`). */
    val channelBinding: ByteArray = binding.copyOf()

    fun encrypt(plaintext: ByteArray): ByteArray = t.writeMessage(plaintext)

    /** Throws [NoiseV2Exception] ("decrypt") on any failure; the session must then close (§5.3). */
    fun decrypt(ciphertext: ByteArray): ByteArray = try {
        t.readMessage(ciphertext)
    } catch (e: Exception) {
        throw NoiseV2Exception("decrypt")
    }
}

/** [code] is one of "too_long", "too_short", "decrypt", "dh". */
class NoiseV2Exception(val code: String) : Exception(code)
