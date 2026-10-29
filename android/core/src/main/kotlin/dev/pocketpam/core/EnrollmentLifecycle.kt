package dev.pocketpam.core

/**
 * The phone's enrollment lifecycle (docs/protocol_v2.md §7.5, §5.4), checked
 * by EnrollmentLifecycleTest. Time is the phone's elapsed-time clock in
 * milliseconds (display only), which restarts from zero after an app restart
 * or a reboot; a new [EnrollmentLifecycle] is created each time.
 */

enum class PhoneEnrollmentState { NONE, ACCEPTED, ACTIVE }

/** What the phone keeps for its one enrollment (§7.5 ACCEPTED). */
data class PhoneEnrollment(
    val state: PhoneEnrollmentState,
    val enrollmentId: List<Byte>,
    val psk: List<Byte>,
    val hostStaticPublic: List<Byte>,
    val hostLabel: String,
    val account: String,
    val noiseKeyAlias: String,
    val approvalKeyAlias: String,
)

/** Durable storage for the one enrollment and its two keys; each call
 *  returns false on failure. */
interface EnrollmentStore {
    fun load(): PhoneEnrollment?
    fun save(enrollment: PhoneEnrollment): Boolean
    /** Delete the stored enrollment record. */
    fun delete(): Boolean
    /** Delete a Keystore key (the Noise static key or the approval key). */
    fun deleteKey(alias: String): Boolean
}

/** What the UI shows (§7.5). */
enum class EnrollmentDisplay {
    /** No enrollment: pairing is possible. */
    NOT_PAIRED,
    /** ACCEPTED, less than 10 min since it was stored (or since Try again). */
    CONFIRMING,
    /** ACCEPTED for 10 min or more: "pairing not confirmed", Try again / Remove pairing. */
    NOT_CONFIRMED,
    ACTIVE,
    /** ACTIVE but handshakes fail: "cannot reach or confirm the computer". */
    ACTIVE_UNREACHABLE,
}

class EnrollmentLifecycle(private val store: EnrollmentStore, nowElapsedMs: Long) {
    private var current: PhoneEnrollment? = store.load()

    /** Start of the 10 min display period while ACCEPTED: creation (an app
     *  restart or reboot restarts it), storing ACCEPTED, or Try again. */
    private var periodStart = nowElapsedMs

    /** ACTIVE and the last mode 1 handshake failed (display only). */
    private var unreachable = false

    /** The current state, loaded from the store when created. */
    val state: PhoneEnrollmentState get() = current?.state ?: PhoneEnrollmentState.NONE

    /** The stored enrollment, if any. */
    val enrollment: PhoneEnrollment? get() = current

    /** Only one enrollment per phone (§5.4): false while ACCEPTED or ACTIVE. */
    fun canPair(): Boolean = current == null

    /** ENROLL_ACCEPT received: store everything as ACCEPTED durably first.
     *  Returns true if ENROLL_DONE may now be sent (the store succeeded).
     *  Refused (false, nothing changed) while an enrollment exists (§5.4). */
    fun onEnrollAccept(enrollment: PhoneEnrollment, nowElapsedMs: Long): Boolean {
        if (current != null) return false
        val accepted = enrollment.copy(state = PhoneEnrollmentState.ACCEPTED)
        if (!store.save(accepted)) return false
        current = accepted
        periodStart = nowElapsedMs
        unreachable = false
        return true
    }

    private fun activate() {
        val c = current ?: return
        val active = c.copy(state = PhoneEnrollmentState.ACTIVE)
        // Only once stored: otherwise the phone stays ACCEPTED (revision 26).
        if (store.save(active)) current = active
    }

    /** ENROLL_ACTIVE received: ACTIVE, stored, if the ID is ours. If the store
     *  fails the phone stays ACCEPTED (revision 26) and a later handshake
     *  activates it. */
    fun onEnrollActive(enrollmentId: List<Byte>) {
        val c = current ?: return
        if (c.state == PhoneEnrollmentState.ACCEPTED && c.enrollmentId == enrollmentId) activate()
    }

    /** A `mode = 1` handshake's message 2 decrypted: the host has an active
     *  record, so ACCEPTED becomes ACTIVE (a lost ENROLL_ACTIVE, §7.5). */
    fun onSessionHandshakeSucceeded() {
        unreachable = false
        if (current?.state == PhoneEnrollmentState.ACCEPTED) activate()
    }

    /** A `mode = 1` handshake failed (no message 2, or it did not decrypt).
     *  Never proof of revocation: nothing is deleted. */
    fun onSessionHandshakeFailed() {
        if (current?.state == PhoneEnrollmentState.ACTIVE) unreachable = true
    }

    /** "Try again" on the not-confirmed screen: keep trying, and start a new
     *  10-minute display period (revision 24). A no-op in any other display
     *  state (revision 26). */
    fun tryAgain(nowElapsedMs: Long) {
        if (display(nowElapsedMs) == EnrollmentDisplay.NOT_CONFIRMED) periodStart = nowElapsedMs
    }

    /** "Remove pairing" (§8), from ACCEPTED or ACTIVE: delete both keys, then
     *  the record. Returns false if any step failed; the record is kept until
     *  both keys are gone, so a retry can finish. The host record stays until
     *  revoked. */
    fun removePairing(): Boolean {
        val c = current ?: return true
        val noiseGone = store.deleteKey(c.noiseKeyAlias)
        val approvalGone = store.deleteKey(c.approvalKeyAlias)
        if (!noiseGone || !approvalGone || !store.delete()) return false
        current = null
        unreachable = false
        return true
    }

    fun display(nowElapsedMs: Long): EnrollmentDisplay = when (current?.state) {
        null, PhoneEnrollmentState.NONE -> EnrollmentDisplay.NOT_PAIRED
        PhoneEnrollmentState.ACCEPTED ->
            if (nowElapsedMs - periodStart >= NOT_CONFIRMED_AFTER_MS) EnrollmentDisplay.NOT_CONFIRMED else EnrollmentDisplay.CONFIRMING
        PhoneEnrollmentState.ACTIVE -> if (unreachable) EnrollmentDisplay.ACTIVE_UNREACHABLE else EnrollmentDisplay.ACTIVE
    }

    companion object {
        const val NOT_CONFIRMED_AFTER_MS = 10 * 60 * 1000L
    }
}
