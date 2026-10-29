package dev.pocketpam.core

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phone behaviour, docs/protocol_v2.md §15 T13 (§6.5, §5.4, revision 26):
 * stale-key detection, CLOSE handling, no approval outside the app session,
 * decisions only on the session that carried the request, inbound
 * connections not dropping a ready session, one request at a time. One
 * enrollment only is in EnrollmentLifecycleTest.
 *
 * Not testable at this layer, left for the on-device T13 run: that a
 * notification or lock-screen handler cannot reach [PhoneRequestController.approve]
 * with `inApp = true`, Keystore key generation per enrollment and exclusion
 * from backup and device transfer (§6.5 item 7), and listening only on
 * approved Wi-Fi networks (§5.4).
 *
 *
 */
class PhoneRequestsTest {

    private val v = JSONObject(File("../../tests/vectors/approval_v2.json").readText())
    private val basic = v.getJSONArray("approval_input").let { a ->
        (0 until a.length()).map { a.getJSONObject(it) }.single { it.getString("name") == "basic" }
    }
    private val input = basic.getJSONObject("input")

    private fun hex(s: String): List<Byte> = List(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun keyedSig(name: String): List<Byte> {
        val a = v.getJSONObject("keyed").getJSONArray("signatures")
        return hex((0 until a.length()).map { a.getJSONObject(it) }.single { it.getString("name") == name }.getString("sig"))
    }

    private fun fixture(name: String) = hex(v.getJSONObject("keyed").getJSONObject("fixtures").getString(name))

    private val sessionMs = ApprovalSession.SESSION_MILLIS
    private val deadlineMs = 30_000L

    /** An enrollment and request that make the approval input the vectors' "basic" one. */
    private fun enrollment() = PhoneEnrollment(
        state = PhoneEnrollmentState.ACTIVE,
        enrollmentId = hex(input.getString("enrollment_id")),
        psk = List(32) { 0x22.toByte() },
        hostStaticPublic = hex(input.getString("host_static_pub")),
        hostLabel = "workstation (stored)",
        account = "alice",
        noiseKeyAlias = "noise-1",
        approvalKeyAlias = "approval-1",
    )

    private fun request(id: String = input.getString("request_id"), account: String = "alice") = WireRequest(
        requestId = hex(id),
        nonce = hex(input.getString("nonce")),
        account = account,
        service = input.getString("service"),
        deadlineS = input.getLong("deadline_s"),
        issuedAt = input.getLong("issued_at"),
    )

    private val binding = hex(input.getString("channel_binding"))
    private val rid = hex(input.getString("request_id"))

    private class Harness(signer: (ByteArray) -> SignResult) {
        var now = 1_000L
        val signed = mutableListOf<List<Byte>>()
        val session = ApprovalSession({ now })
        val signerCalls get() = signed.size
        val sign = ApprovalSigner { input -> signed += input.toList(); signer(input) }
    }

    private fun harness(result: SignResult, unlocked: Boolean = true): Pair<Harness, PhoneRequestController> {
        val h = Harness { result }
        if (unlocked) h.session.onStrongBiometricSuccess()
        return h to PhoneRequestController(enrollment(), h.session, h.sign)
    }

    private val lowS = SignResult.Signed(fixture("der_low_s"))

    /** The ticket of the prompt on screen at [now], as the app's buttons carry it. */
    private fun PhoneRequestController.shown(now: Long) = prompt(now)?.ticket ?: 0L

    /** ADR 0006: a decision applies only to the request the
     *  user saw. A tap, and the approval after the fingerprint prompt, carry
     *  the ticket of the prompt they were made on; once that request is gone,
     *  even if another has arrived since, they are ignored and nothing is
     *  signed. */
    @Test
    fun t13DecisionBoundToTheDisplayedRequest() {
        val (h, c) = harness(lowS)
        c.onRequest(7, binding, request(), h.now)
        val seenA = c.prompt(h.now)!!.ticket
        c.onClose(7, rid, 5) // A expires while the fingerprint prompt is up
        c.onRequest(7, binding, request(), h.now) // B, even with the same ID
        val taps = listOf(
            { c.approve(h.now, inApp = true, ticket = seenA) },
            { c.deny(h.now, seenA) },
            { c.usePassword(h.now, seenA) },
        )
        for (tap in taps) assertTrue(tap() is PhoneAction.Ignored)
        assertEquals(0, h.signerCalls)
        val seenB = c.prompt(h.now)!!.ticket
        assertTrue("B gets its own ticket", seenB != seenA)
        assertTrue(c.approve(h.now, inApp = true, ticket = seenB) is PhoneAction.SendDecision)
        assertEquals(1, h.signerCalls)
    }

    @Test
    fun t13ApproveSignsTheExactInputAndNormalizesHighS() {
        for ((der, want) in listOf(fixture("der_low_s") to keyedSig("valid_low_s"), fixture("der_high_s") to keyedSig("normalized_from_high_s"))) {
            val (h, c) = harness(SignResult.Signed(der))
            assertEquals(PhoneAction.ShowPrompt, c.onRequest(7, binding, request(), h.now))
            // A HELLO_ACK label never replaces the stored one.
            c.onHelloAck(7, "evil-host")
            val p = c.prompt(h.now)!!
            assertEquals("workstation (stored)", p.hostLabel)
            assertEquals(Triple("alice", "sudo", deadlineMs), Triple(p.account, p.service, p.remainingMs))
            assertTrue(p.approveEnabled)
            val a = c.approve(h.now + 1, inApp = true, ticket = c.shown(h.now + 1))
            assertEquals(PhoneAction.SendDecision(7, rid, 1, want, null), a)
            assertEquals(listOf(hex(basic.getString("expected"))), h.signed)
            assertNull("answered requests leave no prompt", c.prompt(h.now + 2))
            // Another host key or service must change what is signed.
            for (change in listOf("host", "service")) {
                val h2 = Harness { SignResult.Failed }
                h2.session.onStrongBiometricSuccess()
                val e = if (change == "host") enrollment().copy(hostStaticPublic = List(32) { 9 }) else enrollment()
                val c2 = PhoneRequestController(e, h2.session, h2.sign)
                val req = if (change == "service") request().copy(service = "su") else request()
                c2.onRequest(7, binding, req, h2.now)
                c2.approve(h2.now, inApp = true, ticket = c2.shown(h2.now))
                assertEquals(1, h2.signerCalls)
                assertTrue("$change is not in the signed input", h2.signed[0] != hex(basic.getString("expected")))
            }
            // Repeated taps send nothing more (one decision per request).
            assertTrue(c.approve(h.now + 3, inApp = true, ticket = c.shown(h.now + 3)) is PhoneAction.Ignored)
            assertTrue(c.deny(h.now + 3, c.shown(h.now + 3)) is PhoneAction.Ignored)
            assertEquals(1, h.signerCalls)
        }
    }

    /** §6.5 item 2: never from a notification or the lock screen, never
     *  without the app session (including one locked or expired while the
     *  request waits), never once 2 s or less remain. */
    @Test
    fun t13NoApprovalOutsideTheAppSession() {
        val (h1, c1) = harness(lowS)
        c1.onRequest(7, binding, request(), h1.now)
        assertTrue(c1.approve(h1.now, inApp = false, ticket = c1.shown(h1.now)) is PhoneAction.Ignored)
        assertEquals(0, h1.signerCalls)

        val (h2, c2) = harness(lowS, unlocked = false)
        c2.onRequest(7, binding, request(), h2.now)
        assertEquals(PhoneAction.NeedBiometric, c2.approve(h2.now, inApp = true, ticket = c2.shown(h2.now)))
        assertEquals(0, h2.signerCalls)

        // The screen locks while the request waits.
        val (h3, c3) = harness(lowS)
        c3.onRequest(7, binding, request(), h3.now)
        h3.session.onScreenLocked()
        assertEquals(PhoneAction.NeedBiometric, c3.approve(h3.now + 1, inApp = true, ticket = c3.shown(h3.now + 1)))

        // The app session (unlocked at 1 s) ends at sessionMs while the request waits.
        val (h4, c4) = harness(lowS)
        h4.now = 1_000 + sessionMs - 10_000
        c4.onRequest(7, binding, request(), h4.now)
        h4.now = 1_000 + sessionMs
        assertEquals(PhoneAction.NeedBiometric, c4.approve(h4.now, inApp = true, ticket = c4.shown(h4.now)))
        assertEquals(0, h4.signerCalls)

        // Cut-off: enabled with more than 2 s left, disabled at 2 s.
        val (h5, c5) = harness(lowS)
        val t = h5.now
        c5.onRequest(7, binding, request(), t)
        assertTrue(c5.prompt(t + deadlineMs - 2_001)!!.approveEnabled)
        assertEquals(false, c5.prompt(t + deadlineMs - 2_000)!!.approveEnabled)
        assertTrue(c5.approve(t + deadlineMs - 2_000, inApp = true, ticket = c5.shown(t + deadlineMs - 2_000)) is PhoneAction.Ignored)
        assertEquals(0, h5.signerCalls)

        // The countdown follows deadline_s: 5 s gives a 3 s window.
        val (h6, c6) = harness(lowS)
        c6.onRequest(7, binding, request().copy(deadlineS = 5), h6.now)
        assertEquals(5_000L, c6.prompt(h6.now)!!.remainingMs)
        assertTrue(c6.prompt(h6.now + 2_999)!!.approveEnabled)
        assertEquals(false, c6.prompt(h6.now + 3_000)!!.approveEnabled)
    }

    /** §6.5 item 3: Deny and Use password need no fingerprint. */
    @Test
    fun t13DenyAndPasswordNeedNoBiometric() {
        for (tap in listOf(2, 3)) {
            val (h, c) = harness(SignResult.Failed, unlocked = false)
            c.onRequest(7, binding, request(), h.now)
            val a = if (tap == 2) c.deny(h.now, c.shown(h.now)) else c.usePassword(h.now, c.shown(h.now))
            assertEquals(PhoneAction.SendDecision(7, rid, tap, null, null), a)
            assertEquals(0, h.signerCalls)
        }
    }

    /** §6.5 item 3, ADR 0013: a Deny is decision 2 with the pause after a Deny
     *  on (the default) and decision 5 with it off; neither needs a fingerprint. */
    @Test
    fun t13DenyWithoutWindow() {
        for ((pause, sent) in listOf(true to 2, false to 5)) {
            val (h, c) = harness(SignResult.Failed, unlocked = false)
            c.onRequest(7, binding, request(), h.now)
            assertEquals(PhoneAction.SendDecision(7, rid, sent, null, null), c.deny(h.now, c.shown(h.now), pauseAfterDeny = pause))
            assertEquals(0, h.signerCalls)
        }
        val encoded = ProtocolV2.encodeDecision(rid.toByteArray(), 5, null, null)
        assertEquals(ProtocolV2.DECISION_LEN, encoded.size)
        val (name, fields) = ProtocolV2.decodeMessage(encoded)
        assertEquals("DECISION", name)
        assertEquals(WireField.Uint(5UL), fields["decision"])
    }

    /** §6.5 item 3, ADR 0015: "Use password" is decision 3 with the pause after
     *  Use password on (the default here) and decision 6 with it off; neither
     *  needs a fingerprint. */
    @Test
    fun t13UsePasswordWithoutWindow() {
        for ((pause, sent) in listOf(true to 3, false to 6)) {
            val (h, c) = harness(SignResult.Failed, unlocked = false)
            c.onRequest(7, binding, request(), h.now)
            assertEquals(PhoneAction.SendDecision(7, rid, sent, null, null), c.usePassword(h.now, c.shown(h.now), pauseAfterPassword = pause))
            assertEquals(0, h.signerCalls)
        }
        val encoded = ProtocolV2.encodeDecision(rid.toByteArray(), 6, null, null)
        assertEquals(ProtocolV2.DECISION_LEN, encoded.size)
        val (name, fields) = ProtocolV2.decodeMessage(encoded)
        assertEquals("DECISION", name)
        assertEquals(WireField.Uint(6UL), fields["decision"])
    }

    /** §6.5 item 5: a refusal within the app session means a stale key:
     *  cannot_approve(1) and pair again; any other failure cannot_approve(3). */
    @Test
    fun t13StaleKey() {
        for (r in listOf(SignResult.NeedsAuthentication, SignResult.Invalidated)) {
            val (h, c) = harness(r)
            c.onRequest(7, binding, request(), h.now)
            assertEquals(false, c.needsRepairing())
            assertEquals(PhoneAction.SendDecision(7, rid, 4, null, 1), c.approve(h.now + 1, inApp = true, ticket = c.shown(h.now + 1)))
            assertTrue("a stale key must ask the user to pair again", c.needsRepairing())
        }
        val (h, c) = harness(SignResult.Failed)
        c.onRequest(7, binding, request(), h.now)
        assertEquals(PhoneAction.SendDecision(7, rid, 4, null, 3), c.approve(h.now + 1, inApp = true, ticket = c.shown(h.now + 1)))
        assertEquals(false, c.needsRepairing())

        // Late in the session (>= STALE_KEY_WINDOW_MS), NeedsAuthentication means the
        // Keystore HardwareAuthToken expired slightly ahead of the UI timer: re-prompt
        // rather than permanently marking the key stale.
        val (hLate, cLate) = harness(SignResult.NeedsAuthentication)
        hLate.now += ApprovalSession.STALE_KEY_WINDOW_MS
        cLate.onRequest(7, binding, request(), hLate.now)
        assertEquals(PhoneAction.NeedBiometric, cLate.approve(hLate.now, inApp = true, ticket = cLate.shown(hLate.now)))
        assertEquals(false, cLate.needsRepairing())
        assertEquals(false, hLate.session.isUnlocked)
        assertTrue("pending request stays active for biometric re-prompt", cLate.prompt(hLate.now) != null)

        // KeyPermanentlyInvalidatedException still marks needsRepairing even late in the session.
        val (hInv, cInv) = harness(SignResult.Invalidated)
        hInv.now += ApprovalSession.STALE_KEY_WINDOW_MS + 1_000L
        cInv.onRequest(7, binding, request(), hInv.now)
        assertEquals(PhoneAction.SendDecision(7, rid, 4, null, 1), cInv.approve(hInv.now, inApp = true, ticket = cInv.shown(hInv.now)))
        assertTrue(cInv.needsRepairing())
    }

    /** §6.5 item 1: an account mismatch or a second REQUEST is a protocol
     *  error, which closes the session and so discards its pending request. */
    @Test
    fun t13ProtocolErrors() {
        val (h1, c1) = harness(lowS)
        assertEquals(PhoneAction.ProtocolError(7), c1.onRequest(7, binding, request(account = "bob"), h1.now))
        assertNull(c1.prompt(h1.now))

        val (h2, c2) = harness(lowS)
        c2.onRequest(7, binding, request(), h2.now)
        assertEquals(PhoneAction.ProtocolError(7), c2.onRequest(7, binding, request(id = "ff".repeat(16)), h2.now))
        assertNull("the session closes, so its pending request is discarded", c2.prompt(h2.now))
        assertTrue(c2.approve(h2.now, inApp = true, ticket = c2.shown(h2.now)) is PhoneAction.Ignored)
        assertEquals(0, h2.signerCalls)

        // Display values never cause a rejection (§6.5 item 6), past or future.
        for (issued in listOf(0L, Long.MAX_VALUE)) {
            val (h, c) = harness(lowS)
            assertEquals(PhoneAction.ShowPrompt, c.onRequest(7, binding, request().copy(issuedAt = issued), h.now))
        }
    }

    /** §6.5 item 4 (revision 26): CLOSE counts only on the request's session;
     *  the request's session closing or being replaced discards it; a decision
     *  is never sent on another session. */
    @Test
    fun t13CloseAndSessions() {
        val (h, c) = harness(lowS)
        c.onRequest(7, binding, request(), h.now)
        c.onClose(7, hex("ee".repeat(16)), 6)
        c.onClose(8, rid, 6)
        c.onSessionClosed(8)
        assertTrue("CLOSE for another ID, or on another session, changes nothing", c.prompt(h.now) != null)
        c.onClose(7, rid, 6)
        assertNull(c.prompt(h.now))
        assertTrue(c.approve(h.now, inApp = true, ticket = c.shown(h.now)) is PhoneAction.Ignored)

        // Replacement: session 9 becomes ready and replaces 7 (PhoneConnections),
        // the app tells the controller, and the old request is gone for good.
        val conns = PhoneConnections()
        conns.onInbound(7, 0)
        conns.onHandshakeComplete(7, 1)
        val (h2, c2) = harness(lowS)
        c2.onRequest(7, binding, request(), h2.now)
        conns.onInbound(9, 10)
        val ready = conns.onHandshakeComplete(9, 20)
        assertEquals(listOf(ConnAction.Ready(9, 7)), ready)
        c2.onSessionClosed(7)
        for (tap in listOf({ c2.approve(h2.now, inApp = true, ticket = c2.shown(h2.now)) }, { c2.deny(h2.now, c2.shown(h2.now)) }, { c2.usePassword(h2.now, c2.shown(h2.now)) })) {
            assertTrue(tap() is PhoneAction.Ignored)
        }
        assertEquals(0, h2.signerCalls)
        // A new request on session 9 is answered on session 9.
        c2.onRequest(9, binding, request(id = "aa".repeat(16)), h2.now)
        assertEquals(PhoneAction.SendDecision(9, hex("aa".repeat(16)), 2, null, null), c2.deny(h2.now, c2.shown(h2.now)))
    }

    /** §5.4 (revision 26): inbound connections never drop the ready session;
     *  at most 2 pending, a third closed at once; each pending one closed at
     *  exactly 10 s and never made ready afterwards; only a completed
     *  handshake replaces the ready session. */
    @Test
    fun t13InboundConnections() {
        val c = PhoneConnections()
        assertEquals(emptyList<ConnAction>(), c.onInbound(1, 0))
        assertEquals(listOf(ConnAction.Ready(1, null)), c.onHandshakeComplete(1, 10))
        assertEquals(1L, c.ready)
        assertEquals(emptyList<ConnAction>(), c.onInbound(2, 100))
        assertEquals(emptyList<ConnAction>(), c.onInbound(3, 200))
        assertEquals(listOf(ConnAction.Close(4)), c.onInbound(4, 300))
        assertEquals(listOf(ConnAction.Close(2)), c.onHandshakeFailed(2, 400))
        assertEquals(1L, c.ready)
        assertEquals(emptyList<ConnAction>(), c.tick(200 + 9_999))
        assertEquals(listOf(ConnAction.Close(3)), c.tick(200 + 10_000))
        assertEquals(emptyList<ConnAction>(), c.onHandshakeComplete(3, 200 + 10_001))
        assertEquals("a late handshake must not replace the ready session", 1L, c.ready)
        // Expired without any tick in between: still refused.
        c.onInbound(6, 12_000)
        assertEquals(listOf(ConnAction.Close(6)), c.onHandshakeComplete(6, 22_000))
        assertEquals(1L, c.ready)
        c.onInbound(5, 25_000)
        assertEquals(listOf(ConnAction.Ready(5, 1)), c.onHandshakeComplete(5, 25_050))
        assertEquals(5L, c.ready)
        assertEquals(emptyList<ConnAction>(), c.onClosed(5, 26_000))
        assertNull(c.ready)
    }

    @Test
    fun t13InboundRateLimiterBoundsBurstAndSustainedChurn() {
        val rl = InboundRateLimiter(maxPerSecond = 4, maxPerMinute = 10)
        // Burst cap: 4 allowed within 1 s, 5th refused.
        for (i in 0 until 4) assertTrue(rl.allow(1_000L + i * 10L))
        assertEquals(false, rl.allow(1_500L))
        // Recovers after 1 s passes.
        for (i in 0 until 4) assertTrue(rl.allow(2_000L + i * 10L))
        assertEquals(false, rl.allow(2_500L))
        // Sustained per-minute cap (10 total): 2 more allowed, 11th refused even after 1 s.
        assertTrue(rl.allow(3_000L))
        assertTrue(rl.allow(3_010L))
        assertEquals(false, rl.allow(10_000L))
        // Recovers once the oldest entries age past 60 s.
        assertTrue(rl.allow(61_000L))
        // Backwards clock resets safely instead of locking out.
        assertTrue(rl.allow(500L))
    }
}
