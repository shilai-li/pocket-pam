package dev.pocketpam.core

import java.io.FilterOutputStream
import java.io.OutputStream

/**
 * Passes writes to [out] in pieces of at most [chunk] bytes, in order
 * (docs/protocol_v2.md §9.3): the Bluetooth socket reports the largest packet
 * it carries, and one Noise frame can be many times that (the pairing offer is
 * up to 16 KiB). The receiver's §5.1 framing does not depend on how writes are
 * split or joined.
 */
class ChunkedOutputStream(out: OutputStream, private val chunk: Int) : FilterOutputStream(out) {
    init {
        require(chunk >= 1) { "the packet size must be at least 1" }
    }

    override fun write(b: Int) = out.write(b)

    override fun write(b: ByteArray, off: Int, len: Int) {
        var at = off
        val end = off + len
        while (at < end) {
            val n = minOf(chunk, end - at)
            out.write(b, at, n)
            at += n
        }
    }
}
