package dev.pocketpam.core

import java.util.Locale

/*
 * When the phone listens and advertises for the host's transport helper,
 * docs/protocol_v2.md §9.2 and §5.4, checked by PhoneListenerTest (§15 T15).
 *
 * The phone listens on a system-chosen TCP port and advertises it with
 * DNS-SD as _pocketpam._tcp, only on an approved Wi-Fi network, and only
 * while it holds an enrollment (ACCEPTED or ACTIVE) or has scanned an
 * invitation: from the scan until the mode = 2 session ends, the user
 * cancels, or 130 s pass without a completed mode = 2 handshake. A scanned
 * invitation lives in memory only, so a new instance (app restart) has none.
 * The instance name is 16 random lowercase hex characters, new each time the
 * listener starts; the TXT record is empty.
 *
 * Bluetooth LE is a second carrier (§9.3, ADR 0014) with its own condition
 * instead of the approved network: the user has switched it on, the runtime
 * permissions are granted, and the phone's Bluetooth is on. An enrollment
 * listens on every carrier that is ready; a scanned invitation listens only on
 * the carrier the user chose for pairing, under the same 130 s rule.
 *
 * A Tailscale tailnet is a third carrier (§9.4, ADR 0017), for requests only:
 * the user has switched it on and Android reports a VPN network with a tailnet
 * address. It never listens for pairing and advertises nothing.
 */

/** The ways the host's helper can reach the phone: the local Wi-Fi (§9.2), Bluetooth LE (§9.3), and a Tailscale tailnet (§9.4). */
enum class Carrier { WIFI, BLUETOOTH, TAILNET }

/** What the phone advertises while it listens. */
data class Advertisement(val serviceType: String, val instanceName: String, val txt: Map<String, ByteArray>)

/**
 * @param randomBytes a CSPRNG: returns n random bytes (8 are drawn for each
 *   instance name).
 * @param enrollment the stored enrollment state when the app starts.
 */
class PhoneListener(
    private val randomBytes: (Int) -> ByteArray,
    enrollment: PhoneEnrollmentState,
) {
    private class Scan(val scannedAt: Long, var handshake: Boolean, val via: Carrier)

    private var enrollmentState = enrollment
    private var approved = false
    private var bluetoothReady = false
    private var bluetoothOn = false
    private var tailnetReady = false
    private var tailnetOn = false
    private var scan: Scan? = null
    private var instanceName: String? = null

    /** Whether the phone should be advertising and listening over Bluetooth LE now. */
    val bluetoothListening: Boolean
        get() = bluetoothOn

    /** The current Wi-Fi (DNS-SD) advertisement, or null while not listening there. */
    val advertisement: Advertisement?
        get() = instanceName?.let { Advertisement(SERVICE_TYPE, it, emptyMap()) }

    /** Starts or stops the listener as the rules now say; each start draws a new name. */
    private fun update() {
        val enrolled = enrollmentState != PhoneEnrollmentState.NONE
        val listen = approved && (enrolled || scan?.via == Carrier.WIFI)
        if (listen && instanceName == null) {
            instanceName = randomBytes(8).joinToString("") { String.format(Locale.ROOT, "%02x", it) }
        } else if (!listen) {
            instanceName = null
        }
        bluetoothOn = bluetoothReady && (enrolled || scan?.via == Carrier.BLUETOOTH)
        // Requests only: pairing never uses the tailnet (§7.3, §9.4).
        tailnetOn = tailnetReady && enrolled
    }

    /** Whether the current Wi-Fi network is one the user approved (§5.4). */
    fun onNetworkApproved(approved: Boolean) {
        this.approved = approved
        update()
    }

    /** Whether the phone should be listening on its tailnet address now (§9.4). */
    val tailnetListening: Boolean
        get() = tailnetOn

    /** Whether the tailnet can listen now: switched on, and a VPN network with a tailnet address (§9.4). */
    fun onTailnetReady(ready: Boolean) {
        tailnetReady = ready
        update()
    }

    /** Whether Bluetooth can listen now: switched on, permitted, and the adapter on (§9.3). */
    fun onBluetoothReady(ready: Boolean) {
        bluetoothReady = ready
        update()
    }

    /** The stored enrollment changed (§7.5). */
    fun onEnrollmentState(state: PhoneEnrollmentState) {
        enrollmentState = state
        update()
    }

    /** An invitation QR code was scanned and parsed; [via] is the carrier the user chose for pairing. */
    fun onInvitationScanned(nowElapsedMs: Long, via: Carrier = Carrier.WIFI) {
        scan = Scan(nowElapsedMs, false, via)
        update()
    }

    /** A mode = 2 handshake completed (message 2 decrypted). */
    fun onEnrollmentHandshake(nowElapsedMs: Long) {
        scan?.handshake = true
    }

    /** The mode = 2 session ended, for any reason. */
    fun onEnrollmentSessionEnded() {
        scan = null
        update()
    }

    /** The user cancelled pairing. */
    fun onCancel() {
        scan = null
        update()
    }

    /** Timer check: a scan with no completed handshake ends after 130 s. */
    fun onTick(nowElapsedMs: Long) {
        val s = scan
        if (s != null && !s.handshake && nowElapsedMs >= s.scannedAt + SCAN_WAIT_MS) scan = null
        update()
    }

    companion object {
        const val SERVICE_TYPE = "_pocketpam._tcp"
        const val SCAN_WAIT_MS = 130_000L
    }
}
