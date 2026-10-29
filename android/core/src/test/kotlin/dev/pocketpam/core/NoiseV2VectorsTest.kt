package dev.pocketpam.core

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

/**
 * Noise channel vectors for the phone (docs/protocol_v2.md §5, §15 T9), on the
 * JVM. T9 also requires the same checks on an Android runtime (instrumented)
 * and against the daemon over the LAN.
 */
class NoiseV2VectorsTest {
    private val v = JSONObject(File("../../tests/vectors/noise_v2.json").readText())

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun JSONObject.bytes(key: String): ByteArray = hex(getString(key))

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    private val keys get() = v.getJSONObject("keys")

    private fun initiator(hostPub: ByteArray, psk: ByteArray) = NoiseInitiator(
        NoiseV2.rawStaticForTests(keys.bytes("phone_static_private")),
        hostPub,
        psk,
        ephemeralForTests = keys.bytes("initiator_ephemeral_private"),
    )

    /** Must fail with a real protocol error (not the stub), optionally [code]. */
    private fun fails(what: String, code: String? = null, block: () -> Unit) {
        try {
            block()
        } catch (e: NoiseV2Exception) {
            if (code != null) assertEquals(what, code, e.code)
            return
        }
        fail("$what: accepted")
    }

    /** The session handshake up to transport; returns the phone's transport. */
    private fun phoneSession(h: JSONObject): NoiseTransport {
        val ini = initiator(keys.bytes("host_static_public"), h.bytes("psk"))
        assertArrayEquals(h.bytes("message1"), ini.writeMessage1(h.bytes("message1_payload")))
        val (payload, t) = ini.readMessage2(h.bytes("message2"))
        assertArrayEquals(h.bytes("message2_payload"), payload)
        return t
    }

    @Test
    fun t9HandshakesAndTransport() {
        assertArrayEquals(keys.bytes("phone_static_public"), NoiseV2.rawStaticForTests(keys.bytes("phone_static_private")).publicKey)
        for (h in v.getJSONArray("handshakes").objects()) {
            val t = phoneSession(h)
            assertArrayEquals(h.getString("name"), h.bytes("channel_binding"), t.channelBinding)
            for (m in h.getJSONArray("transport").objects()) {
                if (m.getString("direction") == "phone_to_host") {
                    assertArrayEquals(m.bytes("ciphertext"), t.encrypt(m.bytes("plaintext")))
                } else {
                    assertArrayEquals(m.bytes("plaintext"), t.decrypt(m.bytes("ciphertext")))
                }
            }
        }
    }

    @Test
    fun t9FramingAndCaps() {
        for (h in v.getJSONArray("handshakes").objects()) {
            assertArrayEquals(h.bytes("message1_frame"), NoiseV2.frame(h.bytes("message1")))
            assertArrayEquals(h.bytes("message2_frame"), NoiseV2.frame(h.bytes("message2")))
        }
        val caps = listOf(
            FrameKind.Message1 to 256,
            FrameKind.Message2 to 128,
            FrameKind.Transport(1) to 2048 + 16,
            FrameKind.Transport(2) to 16384 + 16,
        )
        for ((kind, cap) in caps) {
            NoiseV2.checkFrameLen(kind, cap)
            fails("$kind over its cap", "too_long") { NoiseV2.checkFrameLen(kind, cap + 1) }
        }
    }

    /** The phone's view of the handshake negatives: wrong PSK either side,
     *  wrong host key (message 1 bytes), tampered or oversize message 2. */
    @Test
    fun t9HandshakeNegatives() {
        val session = v.getJSONArray("handshakes").getJSONObject(0)
        val p1 = session.bytes("message1_payload")
        for (c in v.getJSONArray("handshake_negatives").objects()) {
            val name = c.getString("name")
            when (c.getString("fails_at")) {
                "initiator_read_message2" -> {
                    val psk = if (c.has("initiator_psk")) c.bytes("initiator_psk") else session.bytes("psk")
                    val ini = initiator(keys.bytes("host_static_public"), psk)
                    assertArrayEquals(name, c.bytes("message1"), ini.writeMessage1(p1))
                    // Exact class, including "dh" for a small-order ephemeral in an
                    // otherwise authentic message 2 (§5.2, revision 19).
                    fails(name, c.getString("error")) { ini.readMessage2(c.bytes("message2")) }
                }
                "responder_read_message1", "responder_check_phone_key" -> {
                    if (name == "wrong_host_key") {
                        val ini = initiator(keys.bytes("other_host_static_public"), session.bytes("psk"))
                        assertArrayEquals(name, c.bytes("message1"), ini.writeMessage1(p1))
                    }
                }
                else -> fail("$name: unknown step")
            }
        }
    }

    /** The phone refuses a small-order host static key (revision 19). */
    @Test
    fun t9InitiatorNegatives() {
        val psk = v.getJSONArray("handshakes").getJSONObject(0).bytes("psk")
        for (c in v.getJSONArray("initiator_negatives").objects()) {
            fails(c.getString("name"), c.getString("error")) {
                initiator(c.bytes("host_static_public"), psk).writeMessage1(c.bytes("message1_payload"))
            }
        }
    }

    /** Production handshakes draw a fresh ephemeral each time. */
    @Test
    fun t9FreshEphemerals() {
        val session = v.getJSONArray("handshakes").getJSONObject(0)
        val fresh = {
            NoiseInitiator(NoiseV2.rawStaticForTests(keys.bytes("phone_static_private")), keys.bytes("host_static_public"), session.bytes("psk"))
                .writeMessage1(session.bytes("message1_payload"))
        }
        val a = fresh()
        val b = fresh()
        val fixed = session.bytes("message1")
        assertEquals(false, a.copyOfRange(0, 32).contentEquals(b.copyOfRange(0, 32)))
        assertEquals(false, a.copyOfRange(0, 32).contentEquals(fixed.copyOfRange(0, 32)))
    }

    /** Tampered, replayed, reordered, and reflected messages at the phone. */
    @Test
    fun t9TransportNegativesAtPhone() {
        val session = v.getJSONArray("handshakes").getJSONObject(0)
        val msgs = session.getJSONArray("transport").objects()
        val hostMsgs = msgs.filter { it.getString("direction") == "host_to_phone" }
        val fromHost = hostMsgs[0]
        val fromPhone = msgs.first { it.getString("direction") == "phone_to_host" }
        val tampered = fromHost.bytes("ciphertext").also { it[3] = (it[3].toInt() xor 1).toByte() }
        fails("tampered", "decrypt") { phoneSession(session).decrypt(tampered) }
        phoneSession(session).let { t ->
            assertArrayEquals(fromHost.bytes("plaintext"), t.decrypt(fromHost.bytes("ciphertext")))
            fails("replayed", "decrypt") { t.decrypt(fromHost.bytes("ciphertext")) }
        }
        fails("reflected", "decrypt") { phoneSession(session).decrypt(fromPhone.bytes("ciphertext")) }
        fails("reordered", "decrypt") { phoneSession(session).decrypt(hostMsgs[1].bytes("ciphertext")) }
        // [NoiseTransport] is the pair of Noise CipherStates: a failed decryption does
        // not advance the nonce (Noise §5.1). Closing the session on any failure
        // (§5.3) is the connection layer's job, not this type's.
        phoneSession(session).let { t ->
            fails("tampered first", "decrypt") { t.decrypt(tampered) }
            assertArrayEquals(fromHost.bytes("plaintext"), t.decrypt(fromHost.bytes("ciphertext")))
        }
    }
}
