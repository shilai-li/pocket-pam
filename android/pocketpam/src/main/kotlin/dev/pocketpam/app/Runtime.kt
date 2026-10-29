package dev.pocketpam.app

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import androidx.core.content.ContextCompat
import dev.pocketpam.core.ApprovalSession
import dev.pocketpam.core.ApprovalSigner
import dev.pocketpam.core.Carrier
import dev.pocketpam.core.closesOnNetworkChange
import dev.pocketpam.core.closesOnTailnetChange
import dev.pocketpam.core.Tailnet
import dev.pocketpam.core.ConnAction
import dev.pocketpam.core.EnrollmentDisplay
import dev.pocketpam.core.EnrollmentLifecycle
import dev.pocketpam.core.EnrollmentStore
import dev.pocketpam.core.InboundRateLimiter
import dev.pocketpam.core.NoiseInitiator
import dev.pocketpam.core.NoiseTransport
import dev.pocketpam.core.NoiseV2
import dev.pocketpam.core.NoiseV2Exception
import dev.pocketpam.core.PhoneAction
import dev.pocketpam.core.PhoneConnections
import dev.pocketpam.core.PhoneEnrollment
import dev.pocketpam.core.PhoneEnrollmentState
import dev.pocketpam.core.PhoneListener
import dev.pocketpam.core.PhoneRequestController
import dev.pocketpam.core.PromptView
import dev.pocketpam.core.ProtocolV2
import dev.pocketpam.core.ProtocolV2Exception
import dev.pocketpam.core.QrInvitation
import dev.pocketpam.core.SignResult
import dev.pocketpam.core.WireField
import dev.pocketpam.core.WireMessage
import dev.pocketpam.core.WireRequest
import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** Where a pairing is (§7.3). */
enum class PairingPhase {
    /** QR code scanned and keys made; waiting for the fingerprint. */
    SCANNED,

    /** Listening for the computer's transport helper. */
    WAITING,

    /** Handshake done: compare the code with the one typed on the computer. */
    CONFIRM,

    /** Codes confirmed; waiting for the computer to store the pairing. */
    SAVING,
    DONE,
    FAILED,
}

data class PairingView(
    val phase: PairingPhase,
    val hostLabel: String,
    val account: String,
    val code: String?,
    val note: String?,
    /** The carrier the user chose for this pairing. */
    val via: Carrier = Carrier.WIFI,
    /** The computer's address on the pairing connection (Wi-Fi only; null over Bluetooth). */
    val computerAddress: String? = null,
)

/** Bluetooth as the screens need it: the user's switch, and what the platform allows (§9.3). */
data class BluetoothView(
    val enabled: Boolean = false,
    val supported: Boolean = true,
    val permitted: Boolean = false,
    val adapterOn: Boolean = false,
    val listening: Boolean = false,
    val connected: Boolean = false,
)

/** The tailnet as the screens need it (§9.4): the user's switch, this phone's tailnet address (null without Tailscale), and the state. */
data class TailnetView(
    val enabled: Boolean = Runtime.TAILNET_DEFAULT,
    val address: String? = null,
    val listening: Boolean = false,
    val connected: Boolean = false,
)

data class AppState(
    val display: EnrollmentDisplay = EnrollmentDisplay.NOT_PAIRED,
    val hostLabel: String? = null,
    val account: String? = null,
    val listening: Boolean = false,
    val network: String? = null,
    val networkApproved: Boolean = false,
    val sessionReady: Boolean = false,
    /** The connected computer's IP address (the ready session's socket peer); shown only, null when not connected. */
    val computerAddress: String? = null,
    /** Which carrier the ready session is on, null when there is none. */
    val computerVia: Carrier? = null,
    /** This phone's own IPv4 address on the current Wi-Fi network, shown only; null off Wi-Fi. */
    val phoneAddress: String? = null,
    /** Wi-Fi as a carrier: the user's switch, and the networks approved for listening (ids). */
    val wifiEnabled: Boolean = Runtime.WIFI_DEFAULT,
    val approvedNetworks: List<String> = emptyList(),
    val bluetooth: BluetoothView = BluetoothView(),
    val tailnet: TailnetView = TailnetView(),
    val appSessionSeconds: Long = 0,
    val pairing: PairingView? = null,
    val prompt: PromptView? = null,
    val needsRepairing: Boolean = false,
    /** A stored pairing exists but cannot be read: remove it to pair again. */
    val recordUnreadable: Boolean = false,
    val events: List<String> = emptyList(),
)

/** What the runtime asks the app shell to do. */
interface Shell {
    fun notifyRequest(account: String, service: String, hostLabel: String)
    fun clearRequestNotification()
    fun listeningChanged(listening: Boolean)
}

/** Stands in while the stored record cannot be read: nothing is loaded or stored. */
private object UnusableStore : EnrollmentStore {
    override fun load(): PhoneEnrollment? = null
    override fun save(enrollment: PhoneEnrollment) = false
    override fun delete() = false
    override fun deleteKey(alias: String) = false
}

/**
 * The phone's engine. Every state machine from `:core` runs on one thread
 * (the engine); socket readers only frame bytes and post them here, and each
 * connection's writes go through its own single-thread executor, so the
 * engine never blocks on the network. Nothing here logs keys, PSKs, request
 * contents, or message bytes.
 */
class Runtime(private val context: Context, private val shell: Shell) {
    private val thread = HandlerThread("pocketpam-engine").apply { start() }
    private val engine = Handler(thread.looper)
    private val clock = { SystemClock.elapsedRealtime() }
    private val random = SecureRandom()
    private val timeFormat = DateTimeFormatter.ofPattern("HH:mm:ss")

    val approvalSession = ApprovalSession(clock)
    private val store = EnrollmentFileStore(context.noBackupFilesDir)
    private val networks = ApprovedNetworks(context.noBackupFilesDir)
    private lateinit var lifecycle: EnrollmentLifecycle
    private lateinit var listener: PhoneListener
    private val conns = PhoneConnections()
    private val inboundRateLimiter = InboundRateLimiter()
    private var controller: PhoneRequestController? = null

    private inner class Link(val id: Long, val channel: Channel) {
        val writer: ExecutorService = Executors.newSingleThreadExecutor()
        var initiator: NoiseInitiator? = null
        var transport: NoiseTransport? = null
        var mode = 0

        /** The largest frame the reader accepts now (§5.1). */
        @Volatile var cap = NoiseV2.MESSAGE2_MAX
        var closed = false

        /** Frames read but not yet handled by the engine, and frames queued
         *  for writing: both bounded. */
        val queued = AtomicInteger()
        val unsent = AtomicInteger()

        /** When the write in progress started (elapsed ms), 0 if none: a
         *  write stalled longer than [WRITE_STALL_MS] closes the link. */
        @Volatile var writingSince = 0L

        /** When a valid decrypted message (or handshake completion) was last
         *  handled on this link (elapsed ms, engine thread only; §5.3). */
        var lastValidRx = clock()

        fun sendRaw(message: ByteArray) {
            if (closed) return
            if (unsent.incrementAndGet() > MAX_UNSENT) {
                unsent.decrementAndGet()
                post { closeLink(id, "the computer stopped reading") }
                return
            }
            val frame = NoiseV2.frame(message)
            writer.execute {
                writingSince = clock()
                try {
                    channel.output.apply { write(frame); flush() }
                } catch (_: IOException) {
                    post { closeLink(id, "write failed") }
                } finally {
                    writingSince = 0L
                    unsent.decrementAndGet()
                }
            }
        }

        fun send(message: WireMessage) {
            val t = transport ?: return
            sendRaw(t.encrypt(ProtocolV2.encodeMessage(message)))
        }

        fun sendPlain(plain: ByteArray) {
            val t = transport ?: return
            sendRaw(t.encrypt(plain))
        }
    }

    private class Pairing(
        val qr: QrInvitation,
        val noiseAlias: String,
        val approvalAlias: String,
        var phase: PairingPhase,
        var conn: Long? = null,
        var code: String? = null,
        var note: String? = null,
        var enrollmentId: List<Byte>? = null,
        /** When WAITING began, for the 130 s limit (§7.3). */
        var waitingSince: Long = 0,
        /** The carrier the user chose for this pairing (§9.3). */
        val via: Carrier = Carrier.WIFI,
        /** Where the pairing connection came from; kept after it closes, for the "Paired" screen. */
        var peer: String? = null,
    )

    private val links = HashMap<Long, Link>()
    private var nextConn = 1L
    private var server: ServerSocket? = null
    private val prefs = context.getSharedPreferences("transports", Context.MODE_PRIVATE)
    private var bluetoothEnabled = prefs.getBoolean("bluetooth", BLUETOOTH_DEFAULT)
    private var wifiEnabled = prefs.getBoolean("wifi", WIFI_DEFAULT)
    private var tailnetEnabled = prefs.getBoolean("tailnet", TAILNET_DEFAULT)
    /** The tailnet listener (§9.4), the network it is bound on, and that network as Android reports it now. */
    private var tailServer: ServerSocket? = null
    private var tailBoundTo: TailnetNet? = null
    private var tnet: TailnetNet? = null
    private var bluetoothRetryAt = 0L
    private val bluetooth: BluetoothTransport = BluetoothTransport(
        context,
        onAccepted = { srv, s ->
            // The same bounded hand-off as the Wi-Fi accept loop.
            if (acceptQueued.incrementAndGet() > MAX_QUEUED_ACCEPTS) {
                acceptQueued.decrementAndGet()
                runCatching { s.close() }
            } else {
                post { onAcceptedBluetooth(srv, s) }
            }
        },
        onAdvertiseFailed = { code ->
            post {
                log("Bluetooth advertising failed ($code)")
                bluetooth.stop()
                bluetoothRetryAt = clock() + BLUETOOTH_ADVERTISE_BACKOFF_MS
                syncListening()
                publish()
            }
        },
        onEvent = { msg -> post { log(msg) } },
    )
    private val bluetoothReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = bluetoothChanged()
    }
    private var boundTo: WifiNet? = null
    private val acceptQueued = AtomicInteger()
    private var nsdListener: NsdManager.RegistrationListener? = null
    private var advertised: String? = null
    private var pairing: Pairing? = null
    private var net: WifiNet? = null
    private var recordUnreadable = false
    private val events = ArrayDeque<String>()

    private val _state = MutableStateFlow(AppState())
    val state: StateFlow<AppState> = _state

    fun post(block: () -> Unit) {
        engine.post(block)
    }

    fun start() = post {
        lifecycle = try {
            EnrollmentLifecycle(store, clock())
        } catch (_: UnreadableRecord) {
            recordUnreadable = true
            EnrollmentLifecycle(UnusableStore, clock())
        }
        listener = PhoneListener({ n -> ByteArray(n).also(random::nextBytes) }, lifecycle.state)
        listener.onBluetoothReady(bluetoothUsable())
        lifecycle.enrollment?.takeIf { it.state != PhoneEnrollmentState.NONE }?.let { controller = newController(it) }
        log(if (recordUnreadable) "The stored pairing cannot be read" else "Started: ${lifecycle.state.name.lowercase()}")
        ContextCompat.registerReceiver(
            context,
            bluetoothReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        tick()
    }

    private fun tick() {
        val now = clock()
        listener.onTick(now)
        // The listener stops waiting for the computer after 130 s; the pairing
        // ends with it, and so do handshakes still in progress.
        pairing?.takeIf { it.phase == PairingPhase.WAITING && now >= it.waitingSince + PhoneListener.SCAN_WAIT_MS }?.let {
            links.values.filter { l -> l.mode == 2 }.map { l -> l.id }.forEach { id -> closeLink(id, "pairing expired") }
            failPairing("the computer did not connect in time; start again on the computer")
        }
        conns.tick(now).forEach(::apply)
        links.values.filter { it.writingSince != 0L && now - it.writingSince > WRITE_STALL_MS }.map { it.id }
            .forEach { closeLink(it, "the computer stopped reading") }
        // §5.3: close any ready session across Wi-Fi, Tailnet, or Bluetooth after 45 s without a valid message.
        links.values.filter { it.transport != null && now - it.lastValidRx > IDLE_MS }.map { it.id }
            .forEach { closeLink(it, "idle for 45 s") }
        syncListening()
        publish()
        engine.postDelayed(::tick, 1_000)
    }

    private fun newController(e: PhoneEnrollment) = PhoneRequestController(
        e,
        approvalSession,
        ApprovalSigner { input -> Keys.signApproval(e.approvalKeyAlias, input) },
    )

    private fun log(message: String) {
        events.addFirst("${LocalTime.now().format(timeFormat)}  $message")
        while (events.size > 40) events.removeLast()
    }

    private fun publish() {
        val now = clock()
        val e = lifecycle.enrollment
        val p = pairing
        val ready = links.values.firstOrNull { it.mode == 1 && it.transport != null && conns.ready == it.id }
        _state.value = AppState(
            display = lifecycle.display(now),
            hostLabel = e?.hostLabel ?: p?.qr?.hostLabel,
            account = e?.account ?: p?.qr?.account,
            listening = advertised != null || bluetooth.listening || tailServer != null,
            network = net?.id,
            networkApproved = net != null && net!!.id in networks.list(),
            sessionReady = ready != null,
            computerAddress = ready?.channel?.peerAddress,
            computerVia = ready?.channel?.carrier,
            phoneAddress = net?.address?.hostAddress,
            wifiEnabled = wifiEnabled,
            approvedNetworks = networks.list().sorted(),
            bluetooth = BluetoothView(
                enabled = bluetoothEnabled,
                supported = BluetoothTransport.supported(context),
                permitted = BluetoothTransport.permitted(context),
                adapterOn = BluetoothTransport.adapterOn(context),
                listening = bluetooth.listening,
                connected = ready?.channel?.carrier == Carrier.BLUETOOTH,
            ),
            tailnet = TailnetView(
                enabled = tailnetEnabled,
                address = tnet?.address?.hostAddress,
                listening = tailServer != null,
                connected = ready?.channel?.carrier == Carrier.TAILNET,
            ),
            appSessionSeconds = (approvalSession.remainingMillis() + 999) / 1000,
            pairing = p?.let { PairingView(it.phase, it.qr.hostLabel, it.qr.account, it.code, it.note, it.via, it.peer) },
            prompt = controller?.prompt(now),
            needsRepairing = controller?.needsRepairing() ?: false,
            recordUnreadable = recordUnreadable,
            events = events.toList(),
        )
    }

    // ------------------------------------------------------------ network and listening

    fun onNetwork(n: WifiNet?) = post {
        val old = net
        if (n?.id != old?.id) log(if (n == null) "Not on Wi-Fi" else "Wi-Fi network: ${n.id}")
        net = n
        // Wi-Fi connections made on the old network end with it: another
        // address, subnet, or gateway, or Android's network itself replaced.
        // Bluetooth connections run over no IP network and stay.
        if (old != null && n != old) {
            links.values.filter { closesOnNetworkChange(it.channel.carrier) }.map { it.id }
                .forEach { closeLink(it, "the Wi-Fi network changed") }
        }
        refreshWifiGate()
        syncListening()
        publish()
    }

    /** The phone's tailnet network changed (§9.4): tailnet connections made on
     *  the old one end with it (another address or Android network, or none);
     *  Wi-Fi and Bluetooth connections are not touched. */
    fun onTailnet(n: TailnetNet?) = post {
        val old = tnet
        if (n?.id != old?.id) log(if (n == null) "Tailscale not connected" else "Tailscale: ${n.id}")
        tnet = n
        if (old != null && n != old) {
            links.values.filter { closesOnTailnetChange(it.channel.carrier) }.map { it.id }
                .forEach { closeLink(it, "the tailnet network changed") }
        }
        refreshTailnetGate()
        syncListening()
        publish()
    }

    /** Starts or stops the listener and its DNS-SD advertisement as
     *  [PhoneListener] says (§9.2). It listens on this phone's address on the
     *  approved Wi-Fi only, not on every interface. */
    private fun syncListening() {
        syncWifi()
        syncBluetooth()
        syncTailnet()
        // One notice per change, after every carrier is settled: a carrier
        // that rebinds (stop, then start) must not stop the foreground service
        // in between, because Android may refuse to start it again from the
        // background (review TN-06).
        val now = anyListening()
        if (now != announcedListening) {
            announcedListening = now
            shell.listeningChanged(now)
        }
    }

    /** What [Shell.listeningChanged] was last told. */
    private var announcedListening = false

    /** Whether anything listens, for the foreground service. */
    private fun anyListening() = server != null || bluetooth.listening || tailServer != null

    /** The tailnet listener (§9.4): port 47861 on this phone's tailnet address
     *  only, no advertisement, while [PhoneListener] says so. */
    private fun syncTailnet() {
        val n = tnet
        val want = listener.tailnetListening && n != null
        if (want && tailServer != null && tailBoundTo == n) return
        if (!want && tailServer == null) return
        stopTailnetServer()
        if (!listener.tailnetListening || n == null) return
        try {
            val s = ServerSocket()
            s.reuseAddress = true
            s.bind(InetSocketAddress(n.address, Tailnet.PORT), ACCEPT_BACKLOG)
            tailServer = s
            tailBoundTo = n
            Thread({ acceptLoop(s) { sock -> onAcceptedTailnet(s, sock) } }, "pocketpam-accept-tailnet").start()
            log("Listening on the tailnet")
        } catch (e: IOException) {
            log("Cannot listen on the tailnet: ${e.javaClass.simpleName}")
            stopTailnetServer()
        }
    }

    private fun stopTailnetServer() {
        val s = tailServer
        runCatching { s?.close() }
        tailServer = null
        tailBoundTo = null
        if (s != null) log("Stopped listening on the tailnet")
    }

    /** Bluetooth listens as [PhoneListener] says (§9.3), when it is also usable now. */
    private fun syncBluetooth() {
        listener.onBluetoothReady(bluetoothUsable())
        val want = listener.bluetoothListening
        if (want && !bluetooth.listening) {
            if (clock() >= bluetoothRetryAt && bluetooth.start()) log("Listening over Bluetooth")
        } else if (!want && bluetooth.listening) {
            bluetooth.stop()
            log("Stopped listening over Bluetooth")
        }
    }

    private fun syncWifi() {
        val ad = listener.advertisement
        val n = net
        if (ad?.instanceName == advertised && (ad == null || n == boundTo)) return
        stopServer()
        if (ad == null || n == null) return
        try {
            val s = ServerSocket(0, ACCEPT_BACKLOG, n.address)
            server = s
            boundTo = n
            advertised = ad.instanceName
            Thread({ acceptLoop(s) { sock -> onAccepted(s, sock) } }, "pocketpam-accept").start()
            val info = NsdServiceInfo().apply {
                serviceName = ad.instanceName
                serviceType = ad.serviceType
                port = s.localPort
            }
            val nsd = context.getSystemService(NsdManager::class.java)
            val l = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) = post { log("Advertising on the local network") }
                override fun onRegistrationFailed(info: NsdServiceInfo, code: Int) = post { log("Advertising failed ($code)") }
                override fun onServiceUnregistered(info: NsdServiceInfo) {}
                override fun onUnregistrationFailed(info: NsdServiceInfo, code: Int) {}
            }
            nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, l)
            nsdListener = l
            log("Listening")
        } catch (e: IOException) {
            log("Cannot listen: ${e.javaClass.simpleName}")
            stopServer()
        }
    }

    private fun stopServer() {
        nsdListener?.let { runCatching { context.getSystemService(NsdManager::class.java).unregisterService(it) } }
        nsdListener = null
        runCatching { server?.close() }
        val had = server != null
        server = null
        if (had) log("Stopped listening")
        boundTo = null
        advertised = null
    }

    private fun acceptLoop(s: ServerSocket, accepted: (Socket) -> Unit) {
        while (true) {
            val socket = try {
                s.accept()
            } catch (_: IOException) {
                return
            }
            // A bounded hand-off to the engine: a flood of connections is
            // closed here rather than queued.
            if (acceptQueued.incrementAndGet() > MAX_QUEUED_ACCEPTS) {
                acceptQueued.decrementAndGet()
                runCatching { socket.close() }
                continue
            }
            post { accepted(socket) }
        }
    }

    // ------------------------------------------------------------ connections (§5.2, §5.4)

    private fun unixNow() = System.currentTimeMillis() / 1000

    private fun hello(mode: Int, id: ByteArray) = ProtocolV2.encodeMessage(
        WireMessage(
            "HELLO",
            mapOf(
                "wire_version" to WireField.Uint(2u),
                "mode" to WireField.Uint(mode.toULong()),
                "id" to WireField.Bytes(id),
                "sent_at" to WireField.Uint(unixNow().toULong()),
            ),
        ),
    )

    private fun onAccepted(from: ServerSocket, socket: Socket) {
        acceptQueued.decrementAndGet()
        // Accepted by a listener that has since stopped, from off this Wi-Fi
        // subnet, or from this phone's own address: closed before anything is sent.
        if (from !== server || net?.onLink(socket.inetAddress) != true) {
            runCatching { socket.close() }
            return
        }
        try {
            socket.soTimeout = IDLE_MS
            socket.tcpNoDelay = true
        } catch (_: IOException) {
            runCatching { socket.close() }
            return
        }
        acceptChannel(TcpChannel(socket))
    }

    /** A TCP connection on the tailnet socket (§9.4): taken only from that
     *  listener while it is current, and only from another tailnet address. */
    private fun onAcceptedTailnet(from: ServerSocket, socket: Socket) {
        acceptQueued.decrementAndGet()
        val own = tailBoundTo?.address?.address
        val peer = socket.inetAddress?.address
        if (from !== tailServer || own == null || peer == null || !Tailnet.accepts(peer, own)) {
            runCatching { socket.close() }
            return
        }
        try {
            socket.soTimeout = IDLE_MS
            socket.tcpNoDelay = true
        } catch (_: IOException) {
            runCatching { socket.close() }
            return
        }
        acceptChannel(TcpChannel(socket, Carrier.TAILNET))
    }

    /** An LE L2CAP connection from the helper (§9.3): taken only from the current Bluetooth server. */
    private fun onAcceptedBluetooth(from: BluetoothServerSocket, socket: BluetoothSocket) {
        acceptQueued.decrementAndGet()
        if (!bluetooth.isCurrentServer(from)) {
            runCatching { socket.close() }
            return
        }
        acceptChannel(BluetoothChannel(socket))
    }

    /** What a connection goes through on either carrier (§5.2, §5.4). */
    private fun acceptChannel(channel: Channel) {
        val now = clock()
        if (!inboundRateLimiter.allow(now)) {
            runCatching { channel.close() }
            return
        }
        val id = nextConn++
        val actions = conns.onInbound(id, now)
        if (actions.contains(ConnAction.Close(id))) {
            runCatching { channel.close() }
            actions.filter { it != ConnAction.Close(id) }.forEach(::apply)
            return
        }
        actions.forEach(::apply)
        val link = Link(id, channel)
        try {
            val p = pairing
            val e = lifecycle.enrollment
            when {
                p != null && p.phase == PairingPhase.WAITING && lifecycle.canPair() -> {
                    val static = Keys.noiseStatic(p.noiseAlias) ?: throw IOException("no Noise key")
                    link.initiator = NoiseInitiator(static, p.qr.hostStaticPub, p.qr.invitationSecret)
                    link.mode = 2
                    links[id] = link
                    link.sendRaw(link.initiator!!.writeMessage1(hello(2, p.qr.invitationId)))
                }
                e != null && e.state != PhoneEnrollmentState.NONE -> {
                    val static = Keys.noiseStatic(e.noiseKeyAlias) ?: throw IOException("no Noise key")
                    link.initiator = NoiseInitiator(static, e.hostStaticPublic.toByteArray(), e.psk.toByteArray())
                    link.mode = 1
                    links[id] = link
                    link.sendRaw(link.initiator!!.writeMessage1(hello(1, e.enrollmentId.toByteArray())))
                }
                else -> throw IOException("nothing to connect for")
            }
        } catch (ex: Exception) {
            links.remove(id)
            link.closed = true
            runCatching { channel.close() }
            link.writer.shutdown()
            conns.onHandshakeFailed(id, clock()).forEach(::apply)
            return
        }
        Thread({ readLoop(link) }, "pocketpam-read-$id").start()
        publish()
    }

    /** §5.1 framing: `len:u16` then one Noise message, within the current cap. */
    private fun readLoop(link: Link) {
        val reason = try {
            val input = DataInputStream(link.channel.input.buffered())
            var why = "frame over the cap"
            while (true) {
                val len = input.readUnsignedShort()
                if (len == 0 || len > link.cap) break
                val body = ByteArray(len)
                input.readFully(body)
                if (link.queued.incrementAndGet() > MAX_QUEUED_FRAMES) {
                    why = "too many unhandled messages"
                    break
                }
                post { onFrame(link.id, body) }
            }
            why
        } catch (_: java.net.SocketTimeoutException) {
            "idle for 45 s"
        } catch (_: IOException) {
            "closed"
        }
        post { closeLink(link.id, reason) }
    }

    private fun apply(action: ConnAction) {
        when (action) {
            is ConnAction.Close -> closeLink(action.conn, "closed by the phone's rules")
            is ConnAction.Ready -> action.replaced?.let { closeLink(it, "replaced by a newer session") }
        }
    }

    private fun closeLink(id: Long, why: String) {
        val link = links.remove(id) ?: return
        link.closed = true
        runCatching { link.channel.close() }
        link.writer.shutdown()
        conns.onClosed(id, clock())
        controller?.onSessionClosed(id)
        val p = pairing
        if (p != null && p.conn == id) {
            if (p.phase != PairingPhase.DONE) failPairing("the computer disconnected ($why)")
            listener.onEnrollmentSessionEnded()
        }
        if (link.mode == 1 && (link.transport != null || conns.ready == null)) {
            val bluetooth = link.channel.carrier == Carrier.BLUETOOTH
            log(
                when {
                    bluetooth && link.transport == null -> "Bluetooth connection ended before the handshake: $why"
                    bluetooth -> "Bluetooth session closed: $why"
                    else -> "Session closed: $why"
                },
            )
        }
        if (controller?.prompt(clock()) == null) shell.clearRequestNotification()
        publish()
    }

    private fun onFrame(id: Long, data: ByteArray) {
        val link = links[id] ?: return
        link.queued.decrementAndGet()
        if (link.transport == null) {
            onMessage2(link, data)
        } else {
            val msg = try {
                ProtocolV2.decodeMessage(link.transport!!.decrypt(data))
            } catch (_: NoiseV2Exception) {
                return closeLink(id, "undecryptable message")
            } catch (_: ProtocolV2Exception) {
                return closeLink(id, "malformed message")
            }
            link.lastValidRx = clock()
            if (link.mode == 1) onSessionMessage(link, msg) else onPairingMessage(link, msg)
        }
        publish()
    }

    private fun onMessage2(link: Link, data: ByteArray) {
        val (payload, t) = try {
            link.initiator!!.readMessage2(data)
        } catch (e: NoiseV2Exception) {
            if (link.mode == 1 && conns.ready == null) lifecycle.onSessionHandshakeFailed()
            conns.onHandshakeFailed(link.id, clock()).forEach(::apply)
            closeLink(link.id, "handshake failed (${e.code})")
            return
        }
        // §5.3, §6.1, §6.2: handshake payload must be a strictly valid HELLO_ACK.
        val ack = try {
            ProtocolV2.decodeMessage(payload)
        } catch (_: ProtocolV2Exception) {
            null
        }
        if (ack == null || ack.name != "HELLO_ACK") {
            if (link.mode == 1 && conns.ready == null) lifecycle.onSessionHandshakeFailed()
            conns.onHandshakeFailed(link.id, clock()).forEach(::apply)
            closeLink(link.id, "malformed HELLO_ACK")
            return
        }
        if (link.mode == 2 && pairing?.phase != PairingPhase.WAITING) {
            conns.onHandshakeFailed(link.id, clock()).forEach(::apply)
            closeLink(link.id, "pairing already in progress")
            return
        }
        val ready = conns.onHandshakeComplete(link.id, clock())
        if (ready.none { it is ConnAction.Ready }) {
            ready.forEach(::apply)
            closeLink(link.id, "handshake too late")
            return
        }
        link.transport = t
        link.initiator = null
        link.cap = if (link.mode == 1) NoiseV2.TRANSPORT_MAX_MODE1 else NoiseV2.TRANSPORT_MAX_MODE2
        link.lastValidRx = clock()
        // HELLO_ACK's host_label is validated above but never displayed after enrollment (§6.5 item 1).
        ready.forEach(::apply)
        if (link.mode == 1) {
            lifecycle.onSessionHandshakeSucceeded()
            if (controller == null) lifecycle.enrollment?.let { controller = newController(it) }
            // Readiness (§5.2): the first transport message is PING seq 0.
            link.send(WireMessage("PING", mapOf("seq" to WireField.Uint(0u))))
            log(
                when (link.channel.carrier) {
                    Carrier.BLUETOOTH -> "Connected over Bluetooth"
                    Carrier.TAILNET -> "Connected over Tailscale"
                    Carrier.WIFI -> "Connected to the computer"
                },
            )
        } else {
            startOffer(link, t)
        }
    }

    // ------------------------------------------------------------ requests (§6.5)

    private fun bytes(m: WireMessage, k: String) = (m.fields[k] as? WireField.Bytes)?.value ?: ByteArray(0)
    private fun uint(m: WireMessage, k: String) = (m.fields[k] as? WireField.Uint)?.value ?: 0u
    private fun text(m: WireMessage, k: String) = (m.fields[k] as? WireField.Text)?.value ?: ""

    private fun protocolError(link: Link) {
        link.send(WireMessage("ERROR", mapOf("code" to WireField.Uint(1u))))
        closeLink(link.id, "protocol error")
    }

    private fun onSessionMessage(link: Link, m: WireMessage) {
        when (m.name) {
            "PING" -> link.send(WireMessage("PONG", mapOf("seq" to WireField.Uint(uint(m, "seq")))))
            "PONG" -> {}
            "REQUEST" -> {
                val c = controller ?: return protocolError(link)
                val r = WireRequest(
                    requestId = bytes(m, "request_id").toList(),
                    nonce = bytes(m, "nonce").toList(),
                    account = text(m, "account"),
                    service = text(m, "service"),
                    deadlineS = uint(m, "deadline_s").toLong(),
                    issuedAt = uint(m, "issued_at").toLong(),
                )
                when (c.onRequest(link.id, link.transport!!.channelBinding.toList(), r, clock())) {
                    PhoneAction.ShowPrompt -> {
                        link.send(WireMessage("RECEIVED", mapOf("request_id" to WireField.Bytes(bytes(m, "request_id")))))
                        log("Request received")
                        val e = lifecycle.enrollment
                        shell.notifyRequest(r.account, r.service, e?.hostLabel ?: "")
                    }
                    else -> protocolError(link)
                }
            }
            "CLOSE" -> {
                controller?.onClose(link.id, bytes(m, "request_id").toList(), uint(m, "outcome").toInt())
                log("Request closed: ${outcomeText(uint(m, "outcome").toInt())}")
                if (controller?.prompt(clock()) == null) shell.clearRequestNotification()
            }
            "ERROR" -> closeLink(link.id, "the computer reported an error")
            else -> protocolError(link)
        }
    }

    private fun outcomeText(o: Int) = when (o) {
        1 -> "approved and used"
        2 -> "approved, not used"
        3 -> "denied"
        4 -> "password chosen"
        5 -> "expired"
        6 -> "cancelled by the computer"
        7 -> "rejected by the computer"
        else -> "outcome $o"
    }

    private fun act(action: PhoneAction): PhoneAction {
        if (action is PhoneAction.SendDecision) {
            val link = links[action.session]
            val plain = ProtocolV2.encodeDecision(
                action.requestId.toByteArray(),
                action.decision,
                action.sigRaw?.toByteArray(),
                action.reason,
            )
            if (link?.transport != null) link.sendPlain(plain) else log("Decision not sent: the session is gone")
            shell.clearRequestNotification()
            log(
                when (action.decision) {
                    1 -> "Approved"
                    2 -> "Denied"
                    5 -> "Denied, no pause"
                    3 -> "Password chosen"
                    6 -> "Password chosen, no pause"
                    else -> "Cannot approve"
                },
            )
        }
        publish()
        return action
    }

    /** UI taps on the prompt with [ticket]; each returns what happened (on
     *  the engine thread, via [done]). A tap for a request that is no longer
     *  the one pending does nothing (ADR 0006). */
    fun approve(ticket: Long, done: (PhoneAction) -> Unit) = post {
        done(act(controller?.approve(clock(), inApp = true, ticket = ticket) ?: PhoneAction.Ignored("not paired")))
    }

    /** [pauseAfterDeny] off sends the Deny as decision 5: no deny window on the computer (ADR 0013). */
    fun deny(ticket: Long, pauseAfterDeny: Boolean) =
        post { act(controller?.deny(clock(), ticket, pauseAfterDeny) ?: PhoneAction.Ignored("not paired")) }

    /** [pauseAfterPassword] off sends "Use password" as decision 6: no password window on the computer (ADR 0015). */
    fun usePassword(ticket: Long, pauseAfterPassword: Boolean) =
        post { act(controller?.usePassword(clock(), ticket, pauseAfterPassword) ?: PhoneAction.Ignored("not paired")) }

    fun unlocked() = post {
        approvalSession.onStrongBiometricSuccess()
        log("Unlocked for ${Keys.APPROVAL_VALIDITY_SECONDS / 60} minutes")
        publish()
    }

    fun lock() = post {
        approvalSession.lock()
        publish()
    }

    // ------------------------------------------------------------ pairing (§7.3, §7.5)

    /** A scanned QR code: parse it strictly and make this pairing's keys. */
    fun scanned(text: String, via: Carrier, done: (String?) -> Unit) = post {
        val error = try {
            val qr = ProtocolV2.qrDecode(text.trim())
            when {
                recordUnreadable -> "The stored pairing cannot be read. Remove it first."
                !lifecycle.canPair() -> "This phone is already paired. Remove that pairing first."
                pairing != null && pairing!!.phase != PairingPhase.FAILED && pairing!!.phase != PairingPhase.DONE ->
                    "A pairing is already in progress."
                else -> {
                    pairing?.let { dropPairingKeys(it) }
                    val noise = Keys.newAlias("noise")
                    val approval = Keys.newAlias("approval")
                    val strongBox = try {
                        Keys.newNoiseKey(noise)
                        Keys.newApprovalKey(approval).also {
                            Keys.requireSecure(noise, approval = false)
                            Keys.requireSecure(approval, approval = true)
                        }
                    } catch (e: Exception) {
                        Keys.delete(noise)
                        Keys.delete(approval)
                        throw e
                    }
                    pairing = Pairing(qr, noise, approval, PairingPhase.SCANNED, via = via)
                    log("Scanned an invitation; approval key in ${if (strongBox) "StrongBox" else "the TEE"}")
                    null
                }
            }
        } catch (e: ProtocolV2Exception) {
            "Not a PocketPAM pairing code (${e.code})."
        } catch (e: Exception) {
            "Cannot create keys: ${e.javaClass.simpleName} ${e.message?.take(120)}"
        }
        if (error != null) log("Pairing code refused: $error")
        publish()
        done(error)
    }

    /** The fingerprint for the pairing succeeded: the approval key can sign the
     *  proof of possession, and the phone listens on this network (§5.4: by
     *  default the network used for pairing is approved). */
    fun pairingAuthenticated() = post {
        val p = pairing ?: return@post
        if (p.phase != PairingPhase.SCANNED) return@post
        approvalSession.onStrongBiometricSuccess()
        if (p.via == Carrier.BLUETOOTH) {
            // Pairing over Bluetooth needs no Wi-Fi and records no network (§9.3).
            if (!bluetoothPairable()) {
                p.note = "Allow Nearby devices and turn Bluetooth on, then try again."
                p.phase = PairingPhase.FAILED
                dropPairingKeys(p)
                publish()
                return@post
            }
            setBluetoothPref(true)
            bluetoothRetryAt = 0L
            listener.onBluetoothReady(true)
            listener.onInvitationScanned(clock(), Carrier.BLUETOOTH)
        } else {
            val id = net?.id
            if (id == null) {
                p.note = "Connect to the same Wi-Fi as the computer, then try again."
                p.phase = PairingPhase.FAILED
                dropPairingKeys(p)
                publish()
                return@post
            }
            networks.add(id)
            setWifiPref(true)
            refreshWifiGate()
            listener.onInvitationScanned(clock())
        }
        p.phase = PairingPhase.WAITING
        p.waitingSince = clock()
        p.note = null
        log("Waiting for the computer")
        syncListening()
        publish()
    }

    private fun startOffer(link: Link, t: NoiseTransport) {
        val p = pairing ?: return closeLink(link.id, "no pairing")
        val spki = Keys.approvalPublicSpki(p.approvalAlias)
        if (spki == null) {
            failPairing("approval key missing")
            return closeLink(link.id, "approval key missing")
        }
        val hostId = ProtocolV2.hostId(p.qr.hostStaticPub)
        val pop = ProtocolV2.popInput(hostId, p.qr.invitationId, t.channelBinding, spki)
        val der = when (val s = Keys.signApproval(p.approvalAlias, pop)) {
            is SignResult.Signed -> s.der.toByteArray()
            else -> {
                failPairing("the fingerprint expired; start the pairing again")
                return closeLink(link.id, "no proof of possession")
            }
        }
        val popSig = try {
            ProtocolV2.derToRawLowS(der)
        } catch (_: ProtocolV2Exception) {
            failPairing("could not format the proof of possession")
            return closeLink(link.id, "bad signature format")
        }
        val label = deviceLabel()
        link.send(
            WireMessage(
                "ENROLL_OFFER",
                mapOf(
                    "approval_pub" to WireField.Bytes(spki),
                    "device_label" to WireField.Text(label),
                    "pop_sig" to WireField.Bytes(popSig),
                ),
            ),
        )
        listener.onEnrollmentHandshake(clock())
        p.conn = link.id
        p.peer = link.channel.peerAddress
        p.code = ProtocolV2.sasCode(t.channelBinding)
        p.phase = PairingPhase.CONFIRM
        log("Connected for pairing")
    }

    /** §6.1-safe device label, at most 64 bytes. */
    private fun deviceLabel(): String {
        val raw = "${Build.MANUFACTURER} ${Build.MODEL}".filter { it.code in 0x20..0x7E }
        return raw.take(64)
    }

    /** "The codes match": the owner compared the phone's code with the computer's. */
    fun confirmCode() = post {
        val p = pairing ?: return@post
        val link = p.conn?.let { links[it] } ?: return@post
        if (p.phase != PairingPhase.CONFIRM) return@post
        link.send(WireMessage("ENROLL_CONFIRMED", emptyMap()))
        p.phase = PairingPhase.SAVING
        log("Codes confirmed on the phone")
        publish()
    }

    private fun onPairingMessage(link: Link, m: WireMessage) {
        val p = pairing
        when (m.name) {
            "PING" -> link.send(WireMessage("PONG", mapOf("seq" to WireField.Uint(uint(m, "seq")))))
            "ENROLL_ACCEPT" -> {
                if (p == null || p.conn != link.id || p.phase != PairingPhase.SAVING || text(m, "account") != p.qr.account) {
                    return protocolError(link)
                }
                val enrollment = PhoneEnrollment(
                    state = PhoneEnrollmentState.ACCEPTED,
                    enrollmentId = bytes(m, "enrollment_id").toList(),
                    psk = bytes(m, "psk").toList(),
                    hostStaticPublic = p.qr.hostStaticPub.toList(),
                    hostLabel = p.qr.hostLabel,
                    account = p.qr.account,
                    noiseKeyAlias = p.noiseAlias,
                    approvalKeyAlias = p.approvalAlias,
                )
                // Stored durably first; only then ENROLL_DONE (§7.5). A failed
                // save that left a record file may have stored it: that record
                // must be removed before pairing again.
                if (!lifecycle.onEnrollAccept(enrollment, clock())) {
                    if (store.present()) recordUnreadable = true
                    failPairing("cannot store the pairing on this phone")
                    return closeLink(link.id, "storage")
                }
                p.enrollmentId = enrollment.enrollmentId
                controller = newController(enrollment)
                listener.onEnrollmentState(lifecycle.state)
                link.send(WireMessage("ENROLL_DONE", mapOf("enrollment_id" to WireField.Bytes(bytes(m, "enrollment_id")))))
                log("Pairing stored")
            }
            "ENROLL_ACTIVE" -> {
                if (p == null || p.conn != link.id || p.phase != PairingPhase.SAVING) {
                    return protocolError(link)
                }
                val id = bytes(m, "enrollment_id").toList()
                // §7.5: another ID is ignored; ACTIVE is shown only once stored.
                if (p.enrollmentId != id) return
                lifecycle.onEnrollActive(id)
                listener.onEnrollmentState(lifecycle.state)
                if (lifecycle.state == PhoneEnrollmentState.ACTIVE) {
                    lifecycle.enrollment?.let { controller = newController(it) }
                    p.phase = PairingPhase.DONE
                    log("Paired")
                }
            }
            "ENROLL_REJECT" -> {
                val why = when (uint(m, "reason").toInt()) {
                    1 -> "the invitation expired"
                    2 -> "cancelled on the computer (or a second phone used the code)"
                    3 -> "the computer refused the offer"
                    4 -> "the codes did not match"
                    5 -> "the computer could not store the pairing"
                    else -> "refused"
                }
                failPairing(why)
                closeLink(link.id, "pairing refused")
            }
            "ERROR" -> closeLink(link.id, "the computer reported an error")
            else -> protocolError(link)
        }
    }

    private fun dropPairingKeys(p: Pairing) {
        // Keys of a pairing that never reached ACCEPTED are deleted; an
        // ACCEPTED pairing's keys belong to the enrollment now.
        if (lifecycle.enrollment?.noiseKeyAlias != p.noiseAlias) {
            Keys.delete(p.noiseAlias)
            Keys.delete(p.approvalAlias)
        }
    }

    private fun failPairing(why: String) {
        val p = pairing ?: return
        if (p.phase == PairingPhase.DONE || p.phase == PairingPhase.FAILED) return
        p.phase = PairingPhase.FAILED
        p.note = why
        dropPairingKeys(p)
        listener.onCancel()
        log("Pairing failed: $why")
        syncListening()
    }

    fun cancelPairing() = post {
        val p = pairing ?: return@post
        links.values.filter { it.mode == 2 }.map { it.id }.forEach { closeLink(it, "cancelled") }
        failPairing("cancelled")
        pairing = null
        publish()
    }

    fun dismissPairing() = post {
        val p = pairing ?: return@post
        if (p.phase == PairingPhase.DONE || p.phase == PairingPhase.FAILED) pairing = null
        publish()
    }

    fun tryAgain() = post {
        lifecycle.tryAgain(clock())
        publish()
    }

    /** "Remove pairing" (§8): the keys, then the record; the computer's record stays until revoked. */
    fun removePairing(done: (Boolean) -> Unit) = post {
        // An unreadable record cannot name its keys: every pairing key goes,
        // then the record.
        val ok = if (recordUnreadable) Keys.deleteAllPairingKeys() && store.delete() else lifecycle.removePairing()
        if (ok && recordUnreadable) {
            recordUnreadable = false
            lifecycle = EnrollmentLifecycle(store, clock())
        }
        if (ok) {
            links.keys.toList().forEach { closeLink(it, "pairing removed") }
            controller = null
            networks.clear()
            // The next pairing starts as a new install does: Bluetooth on, Wi-Fi off
            // (ADR 0014 point 9). Pairing over Wi-Fi switches Wi-Fi on again itself.
            setBluetoothPref(BLUETOOTH_DEFAULT)
            setWifiPref(WIFI_DEFAULT)
            setTailnetPref(TAILNET_DEFAULT)
            refreshWifiGate()
            refreshTailnetGate()
            listener.onEnrollmentState(PhoneEnrollmentState.NONE)
            syncListening()
            log("Pairing removed on this phone")
        }
        publish()
        done(ok)
    }

    // ------------------------------------------------------------ carriers (§9.2, §9.3, §9.4)

    private fun bluetoothPairable() =
        BluetoothTransport.supported(context) && BluetoothTransport.permitted(context) && BluetoothTransport.adapterOn(context)

    private fun bluetoothUsable() = bluetoothEnabled && bluetoothPairable()

    private fun setBluetoothPref(on: Boolean) {
        bluetoothEnabled = on
        prefs.edit().putBoolean("bluetooth", on).apply()
    }

    private fun setWifiPref(on: Boolean) {
        wifiEnabled = on
        prefs.edit().putBoolean("wifi", on).apply()
    }

    private fun setTailnetPref(on: Boolean) {
        tailnetEnabled = on
        prefs.edit().putBoolean("tailnet", on).apply()
    }

    /** The tailnet gate of [PhoneListener]: switched on, and a VPN network with a tailnet address (§9.4). */
    private fun refreshTailnetGate() {
        listener.onTailnetReady(tailnetEnabled && tnet != null)
    }

    /** The Wi-Fi gate of [PhoneListener]: switched on, and on a network the user approved (§5.4). */
    private fun refreshWifiGate() {
        val n = net
        listener.onNetworkApproved(wifiEnabled && n != null && n.id in networks.list())
    }

    private fun closeLinks(carrier: Carrier, why: String) =
        links.values.filter { it.channel.carrier == carrier }.map { it.id }.forEach { closeLink(it, why) }

    /** The user's Bluetooth switch (Settings, or choosing Bluetooth to pair). */
    fun setBluetoothEnabled(on: Boolean) = post {
        if (on == bluetoothEnabled) return@post
        setBluetoothPref(on)
        if (on) bluetoothRetryAt = 0L
        log(if (on) "Bluetooth switched on" else "Bluetooth switched off")
        if (!on) closeLinks(Carrier.BLUETOOTH, "Bluetooth switched off")
        syncListening()
        publish()
    }

    /** The user's Wi-Fi switch. */
    fun setWifiEnabled(on: Boolean) = post {
        if (on == wifiEnabled) return@post
        setWifiPref(on)
        log(if (on) "Wi-Fi switched on" else "Wi-Fi switched off")
        refreshWifiGate()
        if (!on) closeLinks(Carrier.WIFI, "Wi-Fi switched off")
        syncListening()
        publish()
    }

    /** The user's Tailscale switch (Settings, §9.4). */
    fun setTailnetEnabled(on: Boolean) = post {
        if (on == tailnetEnabled) return@post
        setTailnetPref(on)
        log(if (on) "Tailscale switched on" else "Tailscale switched off")
        refreshTailnetGate()
        if (!on) closeLinks(Carrier.TAILNET, "Tailscale switched off")
        syncListening()
        publish()
    }

    /** "Approve this network": the Wi-Fi the phone is on now becomes one it listens on (§5.4). */
    fun approveCurrentNetwork() = post {
        val id = net?.id ?: return@post
        networks.add(id)
        log("Wi-Fi network approved")
        refreshWifiGate()
        syncListening()
        publish()
    }

    fun removeNetwork(id: String) = post {
        networks.remove(id)
        log("Wi-Fi network removed")
        refreshWifiGate()
        if (net?.id == id) closeLinks(Carrier.WIFI, "the Wi-Fi network is no longer approved")
        syncListening()
        publish()
    }

    /** A permission result or the phone's Bluetooth turning on or off. */
    fun bluetoothChanged() = post {
        bluetoothRetryAt = 0L
        syncListening()
        publish()
    }

    fun screenOff() = post {
        approvalSession.onScreenLocked()
        publish()
    }

    companion object {
        /** Whether a build starts with Bluetooth on, and whether pairing preselects it (ADR 0014).
         *  Wi-Fi stays a choice on the pairing page and a switch in Settings; a stored switch is
         *  never overridden. */
        const val BLUETOOTH_DEFAULT = true

        /** Whether a build starts with "Receive requests over Wi-Fi" on (ADR 0014: Bluetooth on,
         *  Wi-Fi off for a new pairing). Pairing over Wi-Fi turns it on and approves that network
         *  (§5.4); otherwise it is a switch in Settings. */
        const val WIFI_DEFAULT = false

        /** Whether a build starts with "Receive requests over Tailscale" on: off (ADR 0017); the
         *  user switches it on in Settings and lists the phone's tailnet address on the computer. */
        const val TAILNET_DEFAULT = false

        /** §5.3: either side closes after 45 s without a valid message. */
        const val IDLE_MS = 45_000

        /** Bounds on work queued between threads. The engine allows 2 pending
         *  handshakes and 1 ready session (§5.4); these leave room for that and
         *  close anything beyond. */
        const val ACCEPT_BACKLOG = 8
        const val MAX_QUEUED_ACCEPTS = 8
        const val MAX_QUEUED_FRAMES = 16
        const val MAX_UNSENT = 16

        /** A write that makes no progress for this long closes its link. */
        const val WRITE_STALL_MS = 10_000L

        /** Delay before retrying Bluetooth advertising after an asynchronous failure. */
        const val BLUETOOTH_ADVERTISE_BACKOFF_MS = 30_000L
    }
}
