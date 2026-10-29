package dev.pocketpam.core

/**
 * The Tailscale tailnet carrier, phone side (docs/protocol_v2.md §9.4, ADR
 * 0017), checked by TailnetTest (§15 T17) against tests/vectors/tailnet_v2.json.
 *
 * The phone listens on TCP [PORT] bound to its own tailnet address, only while
 * enrolled and while the user has switched it on, and advertises nothing.
 * Nothing here grants anything: a tailnet address only lets the computer's
 * helper carry Noise ciphertext; the handshake decides (§13).
 */
object Tailnet {
    /** The phone's tailnet listener port (§2). */
    const val PORT = 47861

    /** A tailnet address: IPv4 inside 100.64.0.0/10 and not 100.100.100.100 (Tailscale's own service address). */
    fun isTailnet(address: ByteArray): Boolean {
        if (address.size != 4) return false
        val b = address.map { it.toInt() and 0xFF }
        val inRange = b[0] == 100 && (b[1] and 0xC0) == 64
        val service = b.all { it == 100 }
        return inRange && !service
    }

    /** Whether a connection accepted on the tailnet socket may go on: its peer is a tailnet address and not this phone (§9.4). */
    fun accepts(peer: ByteArray, own: ByteArray): Boolean = isTailnet(peer) && !peer.contentEquals(own)
}

/**
 * Whether a connection over [carrier] ends when the phone's tailnet network
 * changes: it is lost, or its address or Android network changes (§5.4, §9.4).
 * Only tailnet connections do; a VPN coming up or going down is not a Wi-Fi change.
 */
fun closesOnTailnetChange(carrier: Carrier): Boolean = carrier == Carrier.TAILNET
