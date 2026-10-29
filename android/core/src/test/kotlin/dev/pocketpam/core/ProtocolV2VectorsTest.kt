package dev.pocketpam.core

import java.io.File
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol v2 vectors for the phone (docs/protocol_v2.md §15).
 */
class ProtocolV2VectorsTest {
    private val vectors = File("../../tests/vectors")

    private fun load(name: String) = JSONObject(File(vectors, name).readText())

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    /** Unsigned integers from 2^53 up are decimal strings in the vectors; anything
     *  negative, fractional, or out of range is a malformed vector. */
    private fun uint(v: Any): ULong = when (v) {
        is String -> v.toULong() // throws on "-1", "30.0", or a value over 2^64 - 1
        is Int -> v.also { require(it >= 0) { "negative: $v" } }.toULong()
        is Long -> v.also { require(it >= 0) { "negative: $v" } }.toULong()
        is java.math.BigInteger -> v.also { require(it.signum() >= 0 && it.bitLength() <= 64) { "out of range: $v" } }
            .toString().toULong()
        else -> error("not an unsigned integer: $v (${v.javaClass.simpleName})")
    }

    private class Tally(val label: String) {
        var checks = 0
        val failures = mutableListOf<String>()

        fun check(name: String, block: () -> Boolean) {
            checks++
            val ok = try {
                block()
            } catch (e: ProtocolV2Exception) {
                failures += "$name: ${e.code}"
                return
            } catch (e: Throwable) {
                failures += "$name: ${e.javaClass.simpleName} ${e.message}"
                return
            }
            if (!ok) failures += "$name: wrong result"
        }

        /** The call must fail with exactly [code]. */
        fun rejects(name: String, code: String, block: () -> Unit) {
            checks++
            try {
                block()
                failures += "$name: accepted"
            } catch (e: ProtocolV2Exception) {
                if (e.code != code) failures += "$name: ${e.code}, want $code"
            } catch (e: Throwable) {
                failures += "$name: ${e.javaClass.simpleName} ${e.message}"
            }
        }

        fun finish() = assertTrue(
            "RED: ${failures.size} of $checks $label checks failed; first: ${failures.take(3)}",
            failures.isEmpty(),
        )
    }

    private fun field(name: String, v: Any): WireField = when (name) {
        "id", "request_id", "nonce", "sig", "pad", "enrollment_id", "psk", "approval_pub", "pop_sig" ->
            WireField.Bytes(hex(v as String))
        "attestation" -> WireField.BytesList((v as JSONArray).let { a -> (0 until a.length()).map { hex(a.getString(it)) } })
        "host_label", "account", "service", "device_label", "detail" -> WireField.Text(v as String)
        else -> WireField.Uint(uint(v))
    }

    @Test
    fun approvalVectors() {
        val v = load("approval_v2.json")
        val t = Tally("approval_v2")
        v.getJSONArray("host_id").objects().forEach { c ->
            t.check("host_id/${c.getString("name")}") {
                ProtocolV2.hostId(hex(c.getString("host_static_pub"))).toHex() == c.getString("expected")
            }
        }
        v.getJSONArray("approval_input").objects().forEach { c ->
            val i = c.getJSONObject("input")
            t.check("approval_input/${c.getString("name")}") {
                ProtocolV2.approvalInput(
                    hex(i.getString("host_id")), hex(i.getString("enrollment_id")), hex(i.getString("channel_binding")),
                    hex(i.getString("request_id")), hex(i.getString("nonce")), i.getString("account"),
                    i.getString("service"), uint(i.get("deadline_s")), uint(i.get("issued_at")),
                ).toHex() == c.getString("expected")
            }
        }
        v.getJSONArray("pop_input").objects().forEach { c ->
            val i = c.getJSONObject("input")
            t.check("pop_input/${c.getString("name")}") {
                ProtocolV2.popInput(
                    hex(i.getString("host_id")), hex(i.getString("invitation_id")),
                    hex(i.getString("channel_binding")), hex(i.getString("approval_pub")),
                ).toHex() == c.getString("expected")
            }
        }
        v.getJSONArray("sas").objects().forEach { c ->
            t.check("sas/${c.getString("name")}") {
                ProtocolV2.sasCode(hex(c.getString("channel_binding"))) == c.getString("expected")
            }
        }
        v.getJSONArray("decision").objects().forEach { c ->
            val i = c.getJSONObject("input")
            t.check("decision/${c.getString("name")}") {
                ProtocolV2.encodeDecision(
                    hex(i.getString("request_id")), i.getInt("decision"),
                    if (i.isNull("sig")) null else hex(i.getString("sig")),
                    if (i.isNull("reason")) null else i.getInt("reason"),
                ).toHex() == c.getString("expected")
            }
        }
        val derCases = v.getJSONArray("phone_der_to_raw").objects() +
            v.getJSONObject("keyed").getJSONArray("der_samples").objects()
        derCases.forEach { c ->
            val name = "der/${c.getString("name")}"
            if (c.isNull("expected")) {
                t.rejects(name, c.getString("error")) { ProtocolV2.derToRawLowS(hex(c.getString("der"))) }
            } else {
                t.check(name) { ProtocolV2.derToRawLowS(hex(c.getString("der"))).toHex() == c.getString("expected") }
            }
        }
        v.getJSONArray("approval_pub").objects().forEach { c ->
            val name = "approval_pub/${c.getString("name")}"
            if (c.isNull("error")) {
                t.check(name) { ProtocolV2.validateApprovalPub(hex(c.getString("approval_pub"))); true }
            } else {
                t.rejects(name, c.getString("error")) { ProtocolV2.validateApprovalPub(hex(c.getString("approval_pub"))) }
            }
        }
        v.getJSONArray("qr").objects().forEach { c ->
            val name = "qr/${c.getString("name")}"
            if (c.isNull("error")) {
                val i = c.getJSONObject("input")
                val want = QrInvitation(
                    hex(i.getString("host_static_pub")), hex(i.getString("invitation_id")),
                    hex(i.getString("invitation_secret")), i.getString("host_label"), i.getString("account"),
                    uint(i.get("expires_at")),
                )
                t.check(name) { ProtocolV2.qrDecode(c.getString("expected")) == want }
            } else {
                t.rejects(name, c.getString("error")) { ProtocolV2.qrDecode(c.getString("qr")) }
            }
        }
        t.rejects("qr/over_1024", "too_large") {
            ProtocolV2.qrDecode("PPAM2:" + "A".repeat(ProtocolV2.QR_MAX_LEN))
        }
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            v.getJSONArray("sas").objects().forEach { c ->
                t.check("sas_ar_locale/${c.getString("name")}") {
                    ProtocolV2.sasCode(hex(c.getString("channel_binding"))) == c.getString("expected")
                }
            }
        } finally {
            Locale.setDefault(prevLocale)
        }
        t.finish()
    }

    @Test
    fun wireVectors() {
        val v = load("wire_v2.json")
        val t = Tally("wire_v2")
        v.getJSONArray("cbor_rejections").objects().forEach { c ->
            t.rejects("cbor/${c.getString("name")}", c.getString("error")) {
                ProtocolV2.cborCheckStrict(hex(c.getString("bytes")))
            }
        }
        v.getJSONArray("text_accepts").objects().forEach { c ->
            t.check("text/${c.getString("name")}") { ProtocolV2.cborCheckStrict(hex(c.getString("bytes"))); true }
        }
        v.getJSONArray("messages_valid").objects().forEach { c ->
            val fields = c.getJSONObject("fields")
            val names = fields.keys().asSequence().toList()
            val want = WireMessage(c.getString("message"), names.associateWith { field(it, fields.get(it)) })
            val bytes = hex(c.getString("bytes"))
            t.check("decode/${c.getString("name")}") { ProtocolV2.decodeMessage(bytes) == want }
            t.check("encode/${c.getString("name")}") { ProtocolV2.encodeMessage(want).contentEquals(bytes) }
        }
        v.getJSONArray("messages_invalid").objects().forEach { c ->
            t.rejects("invalid/${c.getString("name")}", c.getString("error")) {
                ProtocolV2.decodeMessage(hex(c.getString("bytes")))
            }
        }
        v.getJSONArray("display_escape").objects().forEach { c ->
            t.check("escape/${c.getString("name")}") {
                ProtocolV2.escapeDisplay(String(hex(c.getString("text_utf8")), Charsets.UTF_8)) == c.getString("escaped")
            }
        }
        t.finish()
    }
}
