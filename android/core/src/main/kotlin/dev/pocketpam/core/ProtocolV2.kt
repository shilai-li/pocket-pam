package dev.pocketpam.core

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Protocol v2 encoding for the phone (docs/protocol_v2.md §6-§7), checked by
 * ProtocolV2VectorsTest against tests/vectors/approval_v2.json and
 * tests/vectors/wire_v2.json. A port of the daemon's `auth_core::wire_v2`,
 * with the phone's DER rule from tools/reference/protocol_v2_reference.py.
 * Invalid input is reported as [ProtocolV2Exception] carrying the vectors'
 * error class.
 */
object ProtocolV2 {
    /** The docs/protocol_v2.md revision this app follows; shown in Settings. Raise it with the spec. */
    const val SPEC_REVISION = 44
    const val DECISION_LEN = 144
    const val PLAINTEXT_CAP = 2048
    const val ENROLL_OFFER_CAP = 16384
    const val QR_MAX_LEN = 1024
    private const val WIRE_VERSION = 2UL
    private val APPROVAL_PREFIX = "PocketPAM-approval-v2".toByteArray() + 0
    private val POP_PREFIX = "PocketPAM-enroll-pop-v2".toByteArray() + 0
    private val SAS_INFO = "PocketPAM-enroll-sas-v2".toByteArray()
    private const val QR_PREFIX = "PPAM2:"
    private val SPKI_PREFIX = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
    private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    private val P256_N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun invalid(code: String): Nothing = throw ProtocolV2Exception(code)

    // ---------------------------------------------------------------- CBOR (§6.1)

    /** §6.1 text: no C0, DEL, C1, bidi controls, or U+FFFD. */
    private fun textOk(text: String): Boolean = text.codePoints().allMatch { cp ->
        !(cp < 0x20 || cp == 0x7F || cp in 0x80..0x9F || cp in 0x202A..0x202E || cp in 0x2066..0x2069 || cp == 0xFFFD)
    }

    private class Decoder(val data: ByteArray, val maxDepth: Int) {
        var pos = 0

        fun readArg(info: Int): ULong {
            if (info < 24) return info.toULong()
            val n = when (info) {
                24 -> 1
                25 -> 2
                26 -> 4
                27 -> 8
                31 -> invalid("indefinite_length")
                else -> invalid("reserved_additional_info")
            }
            if (pos + n > data.size) invalid("truncated")
            var value = 0UL
            for (i in 0 until n) value = (value shl 8) or (data[pos + i].toInt() and 0xFF).toULong()
            pos += n
            val minimum = when (n) {
                1 -> 24UL
                2 -> 0x100UL
                4 -> 0x1_0000UL
                else -> 0x1_0000_0000UL
            }
            if (value < minimum) invalid("non_shortest")
            return value
        }

        fun take(len: ULong): ByteArray {
            if (len > (data.size - pos).toULong()) invalid("truncated")
            val out = data.copyOfRange(pos, pos + len.toInt())
            pos += len.toInt()
            return out
        }

        fun item(depth: Int): Cbor {
            if (pos >= data.size) invalid("truncated")
            val ib = data[pos].toInt() and 0xFF
            pos++
            val major = ib shr 5
            val info = ib and 0x1F
            if (major == 7) invalid("float_or_simple")
            if (major == 6) invalid("tag")
            val arg = readArg(info)
            return when (major) {
                0 -> Cbor.Uint(arg)
                1 -> Cbor.Neg(arg)
                2 -> Cbor.Bytes(take(arg))
                3 -> {
                    val raw = take(arg)
                    val text = try {
                        Charsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(raw)).toString()
                    } catch (e: CharacterCodingException) {
                        invalid("invalid_utf8")
                    }
                    if (!textOk(text)) invalid("bad_text")
                    Cbor.Text(text)
                }
                else -> {
                    if (depth + 1 > maxDepth) invalid("too_deep")
                    if (major == 4) {
                        val items = ArrayList<Cbor>()
                        var i = 0UL
                        while (i < arg) {
                            items += item(depth + 1)
                            i++
                        }
                        Cbor.Array(items)
                    } else {
                        val entries = ArrayList<Pair<ULong, Cbor>>()
                        val seen = HashSet<ULong>()
                        var i = 0UL
                        while (i < arg) {
                            if (pos >= data.size) invalid("truncated")
                            if ((data[pos].toInt() and 0xFF) shr 5 != 0) invalid("bad_key_type")
                            val key = (item(depth + 1) as? Cbor.Uint)?.value ?: invalid("bad_key_type")
                            if (!seen.add(key)) invalid("duplicate_key")
                            if (entries.isNotEmpty() && key < entries.last().first) invalid("unsorted_keys")
                            entries += key to item(depth + 1)
                            i++
                        }
                        Cbor.Map(entries)
                    }
                }
            }
        }
    }

    private fun decodeStrict(data: ByteArray, maxDepth: Int): Cbor {
        val d = Decoder(data, maxDepth)
        val item = d.item(0)
        if (d.pos != data.size) invalid("trailing_bytes")
        return item
    }

    private fun head(out: java.io.ByteArrayOutputStream, major: Int, value: ULong) {
        val m = major shl 5
        when {
            value < 24UL -> out.write(m or value.toInt())
            value < 0x100UL -> { out.write(m or 24); out.write(value.toInt()) }
            value < 0x1_0000UL -> { out.write(m or 25); for (s in intArrayOf(8, 0)) out.write((value shr s).toInt() and 0xFF) }
            value < 0x1_0000_0000UL -> { out.write(m or 26); for (s in intArrayOf(24, 16, 8, 0)) out.write((value shr s).toInt() and 0xFF) }
            else -> { out.write(m or 27); for (s in 56 downTo 0 step 8) out.write((value shr s).toInt() and 0xFF) }
        }
    }

    private fun encode(item: Cbor, out: java.io.ByteArrayOutputStream) {
        when (item) {
            is Cbor.Uint -> head(out, 0, item.value)
            is Cbor.Neg -> head(out, 1, item.value)
            is Cbor.Bytes -> { head(out, 2, item.value.size.toULong()); out.write(item.value) }
            is Cbor.Text -> item.value.toByteArray(Charsets.UTF_8).let { head(out, 3, it.size.toULong()); out.write(it) }
            is Cbor.Array -> { head(out, 4, item.items.size.toULong()); item.items.forEach { encode(it, out) } }
            is Cbor.Map -> {
                val sorted = item.entries.sortedBy { it.first }
                head(out, 5, sorted.size.toULong())
                for ((k, v) in sorted) {
                    head(out, 0, k)
                    encode(v, out)
                }
            }
        }
    }

    private fun encoded(item: Cbor) = java.io.ByteArrayOutputStream().also { encode(item, it) }.toByteArray()

    /** Strict canonical CBOR check alone (§6.1). */
    fun cborCheckStrict(bytes: ByteArray) {
        decodeStrict(bytes, 2)
    }

    // ---------------------------------------------------------------- messages (§6.2)

    private sealed class Kind {
        data class Uint(val lo: ULong, val hi: ULong) : Kind()
        data class Bstr(val lo: Int, val hi: Int) : Kind()
        data class Tstr(val lo: Int, val hi: Int) : Kind()
        data class ArrayBstr(val maxItems: Int, val maxLen: Int) : Kind()
    }

    private class FieldSpec(val key: ULong, val name: String, val kind: Kind, val required: Boolean)
    private class MessageSpec(val name: String, val code: ULong, val fields: List<FieldSpec>)

    private val U64 = Kind.Uint(0UL, ULong.MAX_VALUE)
    private fun f(key: Int, name: String, kind: Kind, required: Boolean = true) = FieldSpec(key.toULong(), name, kind, required)

    private val MESSAGES = listOf(
        MessageSpec("HELLO", 0x20UL, listOf(f(1, "wire_version", Kind.Uint(2UL, 2UL)), f(2, "mode", Kind.Uint(1UL, 2UL)), f(3, "id", Kind.Bstr(16, 16)), f(4, "sent_at", U64))),
        MessageSpec("HELLO_ACK", 0x21UL, listOf(f(1, "wire_version", Kind.Uint(2UL, 2UL)), f(2, "host_label", Kind.Tstr(0, 64)))),
        MessageSpec("REQUEST", 0x01UL, listOf(
            f(1, "request_id", Kind.Bstr(16, 16)), f(2, "nonce", Kind.Bstr(32, 32)), f(3, "account", Kind.Tstr(1, 256)),
            f(4, "service", Kind.Tstr(1, 64)), f(5, "deadline_s", Kind.Uint(1UL, 120UL)), f(6, "issued_at", U64),
        )),
        MessageSpec("RECEIVED", 0x02UL, listOf(f(1, "request_id", Kind.Bstr(16, 16)))),
        MessageSpec("DECISION", 0x03UL, listOf(
            f(1, "request_id", Kind.Bstr(16, 16)), f(2, "decision", Kind.Uint(1UL, 6UL)), f(3, "sig", Kind.Bstr(64, 64), false),
            f(4, "reason", Kind.Uint(1UL, 3UL), false), f(5, "pad", Kind.Bstr(0, 144)),
        )),
        MessageSpec("CLOSE", 0x04UL, listOf(f(1, "request_id", Kind.Bstr(16, 16)), f(2, "outcome", Kind.Uint(1UL, 7UL)))),
        MessageSpec("PING", 0x05UL, listOf(f(1, "seq", U64))),
        MessageSpec("PONG", 0x06UL, listOf(f(1, "seq", U64))),
        MessageSpec("ERROR", 0x07UL, listOf(f(1, "code", Kind.Uint(1UL, 4UL)), f(2, "detail", Kind.Tstr(0, 128), false))),
        MessageSpec("ENROLL_OFFER", 0x10UL, listOf(
            f(1, "approval_pub", Kind.Bstr(91, 91)), f(2, "device_label", Kind.Tstr(0, 64)), f(3, "pop_sig", Kind.Bstr(64, 64)),
            f(4, "attestation", Kind.ArrayBstr(3, 4096), false),
        )),
        MessageSpec("ENROLL_CONFIRMED", 0x11UL, emptyList()),
        MessageSpec("ENROLL_ACCEPT", 0x12UL, listOf(
            f(1, "enrollment_id", Kind.Bstr(16, 16)), f(2, "psk", Kind.Bstr(32, 32)), f(3, "account", Kind.Tstr(1, 256)),
            f(4, "host_label", Kind.Tstr(0, 64)),
        )),
        MessageSpec("ENROLL_DONE", 0x13UL, listOf(f(1, "enrollment_id", Kind.Bstr(16, 16)))),
        MessageSpec("ENROLL_REJECT", 0x14UL, listOf(f(1, "reason", Kind.Uint(1UL, 5UL)))),
        MessageSpec("ENROLL_ACTIVE", 0x15UL, listOf(f(1, "enrollment_id", Kind.Bstr(16, 16)))),
    )

    private fun checkValue(kind: Kind, value: Cbor): WireField = when {
        kind is Kind.Uint && value is Cbor.Uint && value.value >= kind.lo && value.value <= kind.hi -> WireField.Uint(value.value)
        kind is Kind.Bstr && value is Cbor.Bytes && value.value.size in kind.lo..kind.hi -> WireField.Bytes(value.value)
        kind is Kind.Tstr && value is Cbor.Text && value.value.toByteArray(Charsets.UTF_8).size in kind.lo..kind.hi -> WireField.Text(value.value)
        kind is Kind.ArrayBstr && value is Cbor.Array && value.items.size <= kind.maxItems -> WireField.BytesList(
            value.items.map { (it as? Cbor.Bytes)?.value?.takeIf { b -> b.size <= kind.maxLen } ?: invalid("bad_value") },
        )
        else -> invalid("bad_value")
    }

    private fun validateMessage(obj: Cbor, rawLen: Int): WireMessage {
        val entries = (obj as? Cbor.Map)?.takeIf { m -> m.entries.any { it.first == 0UL } }?.entries ?: invalid("not_a_map")
        val typeCode = (entries.first { it.first == 0UL }.second as? Cbor.Uint)?.value
        val spec = MESSAGES.firstOrNull { it.code == typeCode } ?: invalid("unknown_type")
        for ((key, _) in entries) {
            if (key != 0UL && spec.fields.none { it.key == key }) invalid("unknown_key")
        }
        val fields = LinkedHashMap<String, WireField>()
        for (fs in spec.fields) {
            val v = entries.firstOrNull { it.first == fs.key }?.second
            when {
                v == null && fs.required -> invalid("missing_key")
                v != null -> fields[fs.name] = checkValue(fs.kind, v)
            }
        }
        if (spec.name == "DECISION") {
            val kind = (fields["decision"] as? WireField.Uint)?.value ?: invalid("bad_value")
            if (fields.containsKey("sig") != (kind == 1UL)) invalid("bad_value")
            if (fields.containsKey("reason") != (kind == 4UL)) invalid("bad_value")
            val pad = fields["pad"] as? WireField.Bytes
            if (pad != null && pad.value.any { it != 0.toByte() }) invalid("bad_value")
            if (rawLen != DECISION_LEN) invalid("decision_length")
        }
        return WireMessage(spec.name, fields)
    }

    /** Plaintext cap, strict CBOR, then the §6.2 schema. */
    fun decodeMessage(bytes: ByteArray): WireMessage {
        if (bytes.size > ENROLL_OFFER_CAP) invalid("too_large")
        val msg = validateMessage(decodeStrict(bytes, 2), bytes.size)
        if (msg.name != "ENROLL_OFFER" && bytes.size > PLAINTEXT_CAP) invalid("too_large")
        return msg
    }

    private fun toCbor(v: WireField): Cbor = when (v) {
        is WireField.Uint -> Cbor.Uint(v.value)
        is WireField.Bytes -> Cbor.Bytes(v.value)
        is WireField.Text -> Cbor.Text(v.value)
        is WireField.BytesList -> Cbor.Array(v.value.map { Cbor.Bytes(it) })
    }

    fun encodeMessage(message: WireMessage): ByteArray {
        val spec = MESSAGES.firstOrNull { it.name == message.name } ?: invalid("unknown_type")
        val entries = arrayListOf<Pair<ULong, Cbor>>(0UL to Cbor.Uint(spec.code))
        for ((name, value) in message.fields) {
            val fs = spec.fields.firstOrNull { it.name == name } ?: invalid("unknown_key")
            entries += fs.key to toCbor(value)
        }
        return encoded(Cbor.Map(entries))
    }

    /** DECISION padded to exactly 144 bytes (§6.2). */
    fun encodeDecision(requestId: ByteArray, decision: Int, sig: ByteArray?, reason: Int?): ByteArray {
        val fields = LinkedHashMap<String, WireField>()
        fields["request_id"] = WireField.Bytes(requestId)
        fields["decision"] = WireField.Uint(decision.toULong())
        if (sig != null) fields["sig"] = WireField.Bytes(sig)
        if (reason != null) fields["reason"] = WireField.Uint(reason.toULong())
        for (padLen in 0 until DECISION_LEN) {
            fields["pad"] = WireField.Bytes(ByteArray(padLen))
            val out = encodeMessage(WireMessage("DECISION", fields))
            if (out.size == DECISION_LEN) return out
            if (out.size > DECISION_LEN) break
        }
        invalid("decision_length")
    }

    /** §6.1 (revision 21): printable ASCII stays, a backslash is doubled, every other
     *  code point becomes `\u{X}` (upper-case hex, no leading zeros). */
    fun escapeDisplay(text: String): String {
        val out = StringBuilder()
        text.codePoints().forEach { cp ->
            when {
                cp == '\\'.code -> out.append("\\\\")
                cp in 0x20..0x7E -> out.appendCodePoint(cp)
                else -> out.append("\\u{").append(Integer.toHexString(cp).uppercase()).append('}')
            }
        }
        return out.toString()
    }

    // ---------------------------------------------------------------- signing inputs, SAS, keys (§6.3, §7.3)

    /** SHA-256 of the 32-byte X25519 host static public key. */
    fun hostId(hostStaticPub: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(hostStaticPub)

    /** §6.3: the exact bytes the approval key signs. */
    fun approvalInput(
        hostId: ByteArray,
        enrollmentId: ByteArray,
        channelBinding: ByteArray,
        requestId: ByteArray,
        nonce: ByteArray,
        account: String,
        service: String,
        deadlineS: ULong,
        issuedAt: ULong,
    ): ByteArray = APPROVAL_PREFIX + encoded(
        Cbor.Map(
            listOf(
                1UL to Cbor.Uint(WIRE_VERSION), 2UL to Cbor.Bytes(hostId), 3UL to Cbor.Bytes(enrollmentId),
                4UL to Cbor.Bytes(channelBinding), 5UL to Cbor.Bytes(requestId), 6UL to Cbor.Bytes(nonce),
                7UL to Cbor.Text(account), 8UL to Cbor.Text(service), 9UL to Cbor.Uint(deadlineS), 10UL to Cbor.Uint(issuedAt),
            ),
        ),
    )

    fun popInput(hostId: ByteArray, invitationId: ByteArray, channelBinding: ByteArray, approvalPub: ByteArray): ByteArray =
        POP_PREFIX + encoded(
            Cbor.Map(
                listOf(
                    1UL to Cbor.Uint(WIRE_VERSION), 2UL to Cbor.Bytes(hostId), 3UL to Cbor.Bytes(invitationId),
                    4UL to Cbor.Bytes(channelBinding), 5UL to Cbor.Bytes(approvalPub),
                ),
            ),
        )

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    /** §7.3 step 5: the first 4 bytes of HKDF-SHA256(channel_binding, empty salt, info),
     *  big-endian, modulo 10^6, zero-padded. */
    fun sasCode(channelBinding: ByteArray): String {
        val prk = hmac(ByteArray(32), channelBinding)
        val t1 = hmac(prk, SAS_INFO + 1)
        val n = ((t1[0].toLong() and 0xFF) shl 24) or ((t1[1].toLong() and 0xFF) shl 16) or
            ((t1[2].toLong() and 0xFF) shl 8) or (t1[3].toLong() and 0xFF)
        return String.format(Locale.ROOT, "%06d", n % 1_000_000)
    }

    private fun derComponent(body: ByteArray): BigInteger {
        if (body.size > 33) invalid("REJECT_OVERLONG_COMPONENT")
        if (body[0].toInt() and 0x80 != 0) invalid("REJECT_INVALID_DER")
        if (body.size > 1 && body[0] == 0.toByte() && body[1].toInt() and 0x80 == 0) invalid("REJECT_INVALID_DER")
        val magnitude = if (body.size > 1 && body[0] == 0.toByte()) body.copyOfRange(1, body.size) else body
        if (magnitude.size > 32) invalid("REJECT_OVERLONG_COMPONENT")
        return BigInteger(1, magnitude)
    }

    private fun to32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
            else -> ByteArray(32 - b.size) + b
        }
    }

    /** Keystore DER signature to raw r || s, normalizing high-S to n - s (never
     *  rejecting it); the check order of the reference (§6.3). */
    fun derToRawLowS(der: ByteArray): ByteArray {
        if (der.size < 2 || der[0] != 0x30.toByte() || der[1].toInt() and 0x80 != 0 || 2 + der[1] != der.size) {
            invalid("REJECT_INVALID_DER")
        }
        var pos = 2
        val values = ArrayList<BigInteger>()
        repeat(2) {
            if (pos + 2 > der.size || der[pos] != 0x02.toByte()) invalid("REJECT_INVALID_DER")
            val n = der[pos + 1].toInt() and 0xFF
            pos += 2
            if (n == 0 || pos + n > der.size) invalid("REJECT_INVALID_DER")
            values += derComponent(der.copyOfRange(pos, pos + n))
            pos += n
        }
        if (pos != der.size) invalid("REJECT_INVALID_DER")
        val r = values[0]
        var s = values[1]
        if (r.signum() <= 0 || r >= P256_N || s.signum() <= 0 || s >= P256_N) invalid("REJECT_OUT_OF_RANGE")
        if (s > P256_N.shiftRight(1)) s = P256_N - s
        return to32(r) + to32(s)
    }

    /** §6.3 approval public key rules: exact prefix, uncompressed point,
     *  coordinates below p, on the curve. */
    fun validateApprovalPub(spki: ByteArray) {
        if (spki.size != 91) invalid("bad_length")
        if (!spki.copyOfRange(0, 26).contentEquals(SPKI_PREFIX)) invalid("bad_prefix")
        if (spki[26] != 0x04.toByte()) invalid("bad_point_format")
        val x = BigInteger(1, spki.copyOfRange(27, 59))
        val y = BigInteger(1, spki.copyOfRange(59, 91))
        if (x >= P256_P || y >= P256_P) invalid("coordinate_out_of_range")
        val rhs = x.pow(3).subtract(x.multiply(BigInteger.valueOf(3))).add(P256_B).mod(P256_P)
        if (y.pow(2).mod(P256_P) != rhs) invalid("not_on_curve")
    }

    // ---------------------------------------------------------------- QR (§7.3)

    private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private fun b64urlEncode(data: ByteArray): String {
        val out = StringBuilder()
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 0xFF else 0
            val n = (b0 shl 16) or (b1 shl 8) or b2
            val chars = minOf(3, data.size - i) + 1
            for (k in 0 until chars) out.append(B64[(n shr (18 - 6 * k)) and 63])
            i += 3
        }
        return out.toString()
    }

    private fun b64urlDecode(text: String): ByteArray? {
        if (text.isEmpty() || text.length % 4 == 1) return null
        val out = java.io.ByteArrayOutputStream()
        var acc = 0
        var bits = 0
        for (c in text) {
            val v = B64.indexOf(c)
            if (v < 0) return null
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((acc shr bits) and 0xFF)
                acc = acc and ((1 shl bits) - 1)
            }
        }
        val bytes = out.toByteArray()
        return if (b64urlEncode(bytes) == text) bytes else null
    }

    /** §7.3 enrollment QR payload, strictly parsed. */
    fun qrDecode(text: String): QrInvitation {
        if (text.length > QR_MAX_LEN) invalid("too_large")
        if (!text.startsWith(QR_PREFIX)) invalid("bad_prefix")
        val raw = b64urlDecode(text.substring(QR_PREFIX.length)) ?: invalid("bad_base64")
        val obj = try {
            decodeStrict(raw, 1)
        } catch (e: ProtocolV2Exception) {
            invalid("bad_cbor:${e.code}")
        }
        val entries = (obj as? Cbor.Map)?.entries ?: invalid("bad_fields")
        if (entries.map { it.first } != (1UL..7UL).toList()) invalid("bad_fields")
        fun get(k: Int) = entries[k - 1].second
        fun bytes(k: Int, len: Int) = (get(k) as? Cbor.Bytes)?.value?.takeIf { it.size == len } ?: invalid("bad_fields")
        fun text(k: Int, lo: Int, hi: Int) =
            (get(k) as? Cbor.Text)?.value?.takeIf { it.toByteArray(Charsets.UTF_8).size in lo..hi } ?: invalid("bad_fields")
        if ((get(1) as? Cbor.Uint)?.value != WIRE_VERSION) invalid("bad_fields")
        return QrInvitation(
            hostStaticPub = bytes(2, 32),
            invitationId = bytes(3, 16),
            invitationSecret = bytes(4, 32),
            hostLabel = text(5, 0, 64),
            account = text(6, 1, 256),
            expiresAt = (get(7) as? Cbor.Uint)?.value ?: invalid("bad_fields"),
        )
    }
}

/** A decoded CBOR item of the kinds v2 admits. */
sealed class Cbor {
    data class Uint(val value: ULong) : Cbor()

    /** A negative integer, stored as its argument (the value is -1 - arg). */
    data class Neg(val value: ULong) : Cbor()
    class Bytes(val value: ByteArray) : Cbor()
    data class Text(val value: String) : Cbor()
    data class Array(val items: List<Cbor>) : Cbor()

    /** Keys in encoding order. */
    data class Map(val entries: List<Pair<ULong, Cbor>>) : Cbor()
}

class ProtocolV2Exception(val code: String) : Exception(code)

/** A decoded §6.2 message: its name and named fields. */
data class WireMessage(val name: String, val fields: Map<String, WireField>)

sealed interface WireField {
    /** Unsigned 64-bit: fields such as issued_at and seq may use the full range. */
    data class Uint(val value: ULong) : WireField
    data class Text(val value: String) : WireField

    class Bytes(val value: ByteArray) : WireField {
        override fun equals(other: Any?) = other is Bytes && value.contentEquals(other.value)
        override fun hashCode() = value.contentHashCode()
        override fun toString() = "Bytes(${value.size})"
    }

    class BytesList(val value: List<ByteArray>) : WireField {
        override fun equals(other: Any?) = other is BytesList && value.size == other.value.size &&
            value.indices.all { value[it].contentEquals(other.value[it]) }
        override fun hashCode() = value.fold(0) { acc, b -> 31 * acc + b.contentHashCode() }
        override fun toString() = "BytesList(${value.size})"
    }
}

class QrInvitation(
    val hostStaticPub: ByteArray,
    val invitationId: ByteArray,
    val invitationSecret: ByteArray,
    val hostLabel: String,
    val account: String,
    val expiresAt: ULong,
) {
    override fun equals(other: Any?) = other is QrInvitation &&
        hostStaticPub.contentEquals(other.hostStaticPub) && invitationId.contentEquals(other.invitationId) &&
        invitationSecret.contentEquals(other.invitationSecret) && hostLabel == other.hostLabel &&
        account == other.account && expiresAt == other.expiresAt

    override fun hashCode() = hostStaticPub.contentHashCode() * 31 + account.hashCode()
}
