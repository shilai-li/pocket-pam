package dev.pocketpam.app

import android.bluetooth.BluetoothSocket
import dev.pocketpam.core.Carrier
import dev.pocketpam.core.ChunkedOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket

/**
 * One connection from the computer's helper, on any carrier: the runtime
 * reads and writes §5.1 frames on its streams and does not care which it is
 * (docs/protocol_v2.md §9.2, §9.3, §9.4).
 */
interface Channel {
    val carrier: Carrier
    val input: InputStream
    val output: OutputStream

    /** The peer's IP address (Wi-Fi and tailnet only; a Bluetooth address is never kept or shown). */
    val peerAddress: String?

    fun close()
}

/** A TCP connection on the local Wi-Fi (§9.2) or the tailnet (§9.4). */
class TcpChannel(private val socket: Socket, override val carrier: Carrier = Carrier.WIFI) : Channel {
    override val input: InputStream get() = socket.getInputStream()
    override val output: OutputStream get() = socket.getOutputStream()
    override val peerAddress: String? get() = socket.inetAddress?.hostAddress
    override fun close() = socket.close()
}

/** An LE L2CAP channel; writes are cut to the packet size the socket reports (§9.3). */
class BluetoothChannel(private val socket: BluetoothSocket) : Channel {
    override val carrier = Carrier.BLUETOOTH
    override val input: InputStream get() = socket.inputStream
    override val output: OutputStream by lazy {
        ChunkedOutputStream(socket.outputStream, socket.maxTransmitPacketSize.takeIf { it > 0 } ?: FALLBACK_PACKET)
    }
    override val peerAddress: String? = null
    override fun close() = socket.close()

    private companion object {
        /** LE minimum MTU (§9.3); used only if the socket reports no positive size. */
        const val FALLBACK_PACKET = 23
    }
}
