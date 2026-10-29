package dev.pocketpam.core

/**
 * The phone's handling of sudo requests (docs/protocol_v2.md §6.5) and of its
 * connections (§5.4), checked by PhoneRequestsTest. Times are the phone's
 * elapsed-time clock in milliseconds; the countdown is display only (§2: the
 * daemon enforces `D`).
 */

/** A strictly parsed REQUEST (§6.2). */
data class WireRequest(
    val requestId: List<Byte>,
    val nonce: List<Byte>,
    val account: String,
    val service: String,
    val deadlineS: Long,
    val issuedAt: Long,
)

/** What the Keystore did when asked to sign (§6.5 item 5, P13 Finding 2). */
sealed class SignResult {
    /** A DER signature. */
    data class Signed(val der: List<Byte>) : SignResult()
    /** The key needs a fresh strong-biometric authentication. */
    object NeedsAuthentication : SignResult()
    /** KeyPermanentlyInvalidatedException (the fingerprint set changed). */
    object Invalidated : SignResult()
    object Failed : SignResult()
}

fun interface ApprovalSigner {
    fun sign(approvalInput: ByteArray): SignResult
}

/** What the controller asks the app to do. */
sealed class PhoneAction {
    /** Show or update the prompt. */
    object ShowPrompt : PhoneAction()
    /** Send `DECISION` on [session], always the session that carried the
     *  REQUEST (§6.5 item 4); [sigRaw] only for approve, [reason] only for
     *  cannot_approve. */
    data class SendDecision(
        val session: Long,
        val requestId: List<Byte>,
        val decision: Int,
        val sigRaw: List<Byte>?,
        val reason: Int?,
    ) : PhoneAction()
    /** Protocol violation: send `ERROR(BAD_MESSAGE)` and close the session. */
    data class ProtocolError(val session: Long) : PhoneAction()
    /** Show the strong-biometric prompt before Approve can work. */
    object NeedBiometric : PhoneAction()
    /** The tap did nothing (no pending request, or Approve disabled). */
    data class Ignored(val why: String) : PhoneAction()
}

/** What the prompt shows (§6.5 item 1). */
data class PromptView(
    /** The host label stored at enrollment, never one from a message. */
    val hostLabel: String,
    val account: String,
    val service: String,
    val remainingMs: Long,
    val approveEnabled: Boolean,
    /** Identifies this prompt: a decision carries the ticket of the prompt it
     *  was made on and is ignored once that request is gone (ADR 0006). */
    val ticket: Long,
)

/**
 * Pending-request handling for the one enrollment. [channelBinding] of the
 * current session is given with each REQUEST so the approval input binds it.
 */
class PhoneRequestController(
    private val enrollment: PhoneEnrollment,
    private val session: ApprovalSession,
    private val signer: ApprovalSigner,
) {
    private class Pending(val session: Long, val binding: List<Byte>, val request: WireRequest, val receivedAt: Long, val ticket: Long)

    private var pending: Pending? = null
    private var lastTicket = 0L
    private var repairing = false

    private fun remaining(p: Pending, nowMs: Long): Long =
        (p.request.deadlineS * 1000 - (nowMs - p.receivedAt)).coerceAtLeast(0)

    /** Approve is disabled 2 s before the countdown ends (§2 approve cut-off). */
    private fun approveEnabled(p: Pending, nowMs: Long) = remaining(p, nowMs) > APPROVE_CUTOFF_MS

    fun onRequest(sessionId: Long, channelBinding: List<Byte>, request: WireRequest, nowMs: Long): PhoneAction {
        // §6.5 item 1: another account, or a second REQUEST while one is
        // pending, is a protocol error; the session closes with its request.
        if (request.account != enrollment.account || pending != null) {
            if (pending?.session == sessionId) pending = null
            return PhoneAction.ProtocolError(sessionId)
        }
        pending = Pending(sessionId, channelBinding, request, nowMs, ++lastTicket)
        return PhoneAction.ShowPrompt
    }

    /** `HELLO_ACK` on a session: its `host_label` is never displayed after
     *  enrollment (§6.5 item 1); the stored label stays. */
    fun onHelloAck(sessionId: Long, hostLabel: String) {
        // Deliberately unused: the stored label is shown.
    }

    /** `CLOSE` for [requestId] on [sessionId]: discard the pending request if
     *  both match it (revision 26: a CLOSE on another session does nothing). */
    fun onClose(sessionId: Long, requestId: List<Byte>, outcome: Int) {
        val p = pending ?: return
        if (p.session == sessionId && p.request.requestId == requestId) pending = null
    }

    /** The session closed or was replaced (by [PhoneConnections]): discard its
     *  pending request; one on another session is untouched. */
    fun onSessionClosed(sessionId: Long) {
        if (pending?.session == sessionId) pending = null
    }

    /** The pending request if [ticket] is the one on screen for it, else null. */
    private fun shown(ticket: Long): Pending? = pending?.takeIf { it.ticket == ticket }

    private fun decide(decision: Int, sigRaw: List<Byte>?, reason: Int?): PhoneAction {
        val p = pending ?: return PhoneAction.Ignored("no pending request")
        pending = null // one decision per request
        return PhoneAction.SendDecision(p.session, p.request.requestId, decision, sigRaw, reason)
    }

    /** Approve tapped on the prompt with [ticket]. [inApp] is false for a
     *  notification or the lock screen. After a decision is sent, or once
     *  another request has replaced the one shown, taps are ignored. */
    fun approve(nowMs: Long, inApp: Boolean, ticket: Long): PhoneAction {
        val p = shown(ticket) ?: return PhoneAction.Ignored("not the request on screen")
        if (!inApp) return PhoneAction.Ignored("approve only in the app")
        if (!approveEnabled(p, nowMs)) return PhoneAction.Ignored("too close to the deadline")
        val elapsedSinceUnlock = session.elapsedSinceUnlockMillis() ?: return PhoneAction.NeedBiometric
        val r = p.request
        val input = ProtocolV2.approvalInput(
            ProtocolV2.hostId(enrollment.hostStaticPublic.toByteArray()),
            enrollment.enrollmentId.toByteArray(),
            p.binding.toByteArray(),
            r.requestId.toByteArray(),
            r.nonce.toByteArray(),
            r.account,
            r.service,
            r.deadlineS.toULong(),
            r.issuedAt.toULong(),
        )
        return when (val signed = signer.sign(input)) {
            is SignResult.Signed -> try {
                decide(DECISION_APPROVE, ProtocolV2.derToRawLowS(signed.der.toByteArray()).toList(), null)
            } catch (e: ProtocolV2Exception) {
                decide(DECISION_CANNOT_APPROVE, null, REASON_OTHER)
            }
            SignResult.Invalidated -> {
                repairing = true
                decide(DECISION_CANNOT_APPROVE, null, REASON_KEY_STALE)
            }
            // Refused shortly after an in-app biometric prompt: the key is stale (§6.5 item 5).
            // Later in the session, the HardwareAuthToken simply expired: re-prompt instead.
            SignResult.NeedsAuthentication -> {
                if (elapsedSinceUnlock < ApprovalSession.STALE_KEY_WINDOW_MS) {
                    repairing = true
                    decide(DECISION_CANNOT_APPROVE, null, REASON_KEY_STALE)
                } else {
                    session.lock()
                    PhoneAction.NeedBiometric
                }
            }
            SignResult.Failed -> decide(DECISION_CANNOT_APPROVE, null, REASON_OTHER)
        }
    }

    /** Deny tapped. With [pauseAfterDeny] off the Deny is sent as decision 5,
     *  so the computer starts no deny window (ADR 0013). */
    fun deny(nowMs: Long, ticket: Long, pauseAfterDeny: Boolean = true): PhoneAction =
        if (shown(ticket) == null) {
            PhoneAction.Ignored("not the request on screen")
        } else {
            decide(if (pauseAfterDeny) DECISION_DENY else DECISION_DENY_NO_WINDOW, null, null)
        }

    /** "Use password" tapped. With [pauseAfterPassword] off it is sent as
     *  decision 6, so the computer starts no password window and the next
     *  `sudo` asks this phone again (ADR 0015). */
    fun usePassword(nowMs: Long, ticket: Long, pauseAfterPassword: Boolean = true): PhoneAction =
        if (shown(ticket) == null) {
            PhoneAction.Ignored("not the request on screen")
        } else {
            decide(if (pauseAfterPassword) DECISION_USE_PASSWORD else DECISION_PASSWORD_NO_WINDOW, null, null)
        }

    /** True once a stale key was detected (§6.5 item 5): the app asks the
     *  user to pair again. */
    fun needsRepairing(): Boolean = repairing

    /** The pending prompt, or null. */
    fun prompt(nowMs: Long): PromptView? = pending?.let {
        PromptView(enrollment.hostLabel, it.request.account, it.request.service, remaining(it, nowMs), approveEnabled(it, nowMs), it.ticket)
    }

    companion object {
        const val APPROVE_CUTOFF_MS = 2_000L
        const val DECISION_APPROVE = 1
        const val DECISION_DENY = 2
        const val DECISION_USE_PASSWORD = 3
        const val DECISION_CANNOT_APPROVE = 4
        const val DECISION_DENY_NO_WINDOW = 5
        const val DECISION_PASSWORD_NO_WINDOW = 6
        const val REASON_KEY_STALE = 1
        const val REASON_OTHER = 3
    }
}

/** What happens to a connection (§5.4). */
sealed class ConnAction {
    data class Close(val conn: Long) : ConnAction()
    /** [conn] is the ready session now; [replaced] was closed for it. */
    data class Ready(val conn: Long, val replaced: Long?) : ConnAction()
}

/** The phone's connections: one ready session, at most 2 pending inbound. */
class PhoneConnections {
    private val pending = LinkedHashMap<Long, Long>() // conn -> opened at
    private var readyConn: Long? = null

    private fun expire(nowMs: Long): List<ConnAction> {
        val late = pending.filterValues { nowMs >= it + HANDSHAKE_WAIT_MS }.keys.toList()
        late.forEach { pending.remove(it) }
        return late.map { ConnAction.Close(it) }
    }

    fun onInbound(conn: Long, nowMs: Long): List<ConnAction> {
        val out = expire(nowMs).toMutableList()
        if (pending.size >= MAX_PENDING) {
            out += ConnAction.Close(conn) // the pending ones are kept
        } else {
            pending[conn] = nowMs
        }
        return out
    }

    /** Message 2 decrypted on [conn]. Only this replaces the ready session. */
    fun onHandshakeComplete(conn: Long, nowMs: Long): List<ConnAction> {
        val opened = pending[conn] ?: return emptyList() // closed already
        pending.remove(conn)
        if (nowMs >= opened + HANDSHAKE_WAIT_MS) return listOf(ConnAction.Close(conn))
        val old = readyConn
        readyConn = conn
        return listOf(ConnAction.Ready(conn, old))
    }

    fun onHandshakeFailed(conn: Long, nowMs: Long): List<ConnAction> =
        if (pending.remove(conn) != null) listOf(ConnAction.Close(conn)) else emptyList()

    fun onClosed(conn: Long, nowMs: Long): List<ConnAction> {
        pending.remove(conn)
        if (readyConn == conn) readyConn = null
        return emptyList()
    }

    fun tick(nowMs: Long): List<ConnAction> = expire(nowMs)

    val ready: Long? get() = readyConn

    companion object {
        const val MAX_PENDING = 2
        const val HANDSHAKE_WAIT_MS = 10_000L
    }
}

/**
 * Sliding-window rate limit on inbound connections before the phone starts a
 * Noise handshake (Keystore TEE agreement and reader/writer threads). Bounds
 * both short bursts and sustained churn across all carriers.
 */
class InboundRateLimiter(
    private val maxPerSecond: Int = MAX_PER_SECOND,
    private val maxPerMinute: Int = MAX_PER_MINUTE,
) {
    private val recent = ArrayDeque<Long>()
    private var lastNow = Long.MIN_VALUE

    /** Returns true and records the attempt if within both windows; false otherwise. */
    fun allow(nowMs: Long): Boolean {
        if (nowMs < lastNow) recent.clear()
        lastNow = nowMs
        while (recent.isNotEmpty() && nowMs - recent.first() >= MINUTE_MS) recent.removeFirst()
        if (recent.size >= maxPerMinute) return false
        val inLastSecond = recent.count { nowMs - it < SECOND_MS }
        if (inLastSecond >= maxPerSecond) return false
        recent.addLast(nowMs)
        return true
    }

    companion object {
        const val SECOND_MS = 1_000L
        const val MINUTE_MS = 60_000L
        const val MAX_PER_SECOND = 4
        const val MAX_PER_MINUTE = 30
    }
}
