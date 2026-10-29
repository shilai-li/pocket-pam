package dev.pocketpam.core

import java.io.ByteArrayOutputStream
import java.io.OutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * docs/protocol_v2.md §9.3, §15 T16: the phone writes at most the socket's
 * reported packet size per write; the bytes arrive unchanged and in order.
 */
class ChunkedOutputStreamTest {
    /** Records every write call, as a socket would see them. */
    private class Recorder : OutputStream() {
        val writes = mutableListOf<ByteArray>()
        var flushes = 0
        override fun write(b: Int) { writes += byteArrayOf(b.toByte()) }
        override fun write(b: ByteArray, off: Int, len: Int) { writes += b.copyOfRange(off, off + len) }
        override fun flush() { flushes++ }
    }

    @Test
    fun aLargeWriteIsSplitIntoPacketSizedPiecesInOrder() {
        val data = ByteArray(16_400) { (it * 31).toByte() }
        val sink = Recorder()
        ChunkedOutputStream(sink, 247).apply { write(data); flush() }
        assertTrue("every write within the packet size", sink.writes.all { it.size in 1..247 })
        assertEquals("16400 = 66 full pieces and a remainder of 98", 67, sink.writes.size)
        val joined = ByteArrayOutputStream().also { o -> sink.writes.forEach { o.write(it) } }.toByteArray()
        assertArrayEquals(data, joined)
        assertEquals(1, sink.flushes)
    }

    @Test
    fun aSmallWriteIsPassedThroughAsOne() {
        val sink = Recorder()
        ChunkedOutputStream(sink, 247).write(ByteArray(100) { 7 }, 10, 50)
        assertEquals(listOf(50), sink.writes.map { it.size })
    }

    @Test
    fun anExactMultipleAndAnEmptyWrite() {
        val sink = Recorder()
        val out = ChunkedOutputStream(sink, 100)
        out.write(ByteArray(300))
        out.write(ByteArray(0))
        assertEquals(listOf(100, 100, 100), sink.writes.map { it.size })
    }

    @Test
    fun aPacketSizeBelowOneIsRefused() {
        val e = runCatching { ChunkedOutputStream(Recorder(), 0) }.exceptionOrNull()
        assertTrue(e is IllegalArgumentException)
    }
}
