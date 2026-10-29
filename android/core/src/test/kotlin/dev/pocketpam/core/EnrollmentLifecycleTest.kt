package dev.pocketpam.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phone enrollment lifecycle, docs/protocol_v2.md §15 T12 (§7.5, §5.4,
 * revision 24): ACCEPTED stored before ENROLL_DONE, ACTIVE by ENROLL_ACTIVE or
 * by a successful mode 1 handshake (lost ENROLL_ACTIVE), no automatic
 * deletion, the 10 min display period on the elapsed clock (restarting after
 * an app restart or reboot), Remove pairing, and one enrollment per phone.
 */
class EnrollmentLifecycleTest {

    private class FakeStore(var saved: PhoneEnrollment? = null) : EnrollmentStore {
        var saveFails = false
        var deleteFails = false
        val keys = mutableSetOf("noise-1", "approval-1")
        val failingKeys = mutableSetOf<String>()
        val writes = mutableListOf<PhoneEnrollmentState>()
        override fun load() = saved
        override fun save(enrollment: PhoneEnrollment): Boolean {
            if (saveFails) return false
            saved = enrollment
            writes += enrollment.state
            return true
        }
        override fun delete(): Boolean {
            if (deleteFails) return false
            saved = null
            return true
        }
        override fun deleteKey(alias: String): Boolean {
            if (alias in failingKeys) return false
            keys.remove(alias)
            return true
        }
    }

    private val tenMin = 10 * 60 * 1000L
    private val id = List(16) { 0xE1.toByte() }

    private fun accept(state: PhoneEnrollmentState = PhoneEnrollmentState.ACCEPTED) = PhoneEnrollment(
        state = state,
        enrollmentId = id,
        psk = List(32) { 0x22.toByte() },
        hostStaticPublic = List(32) { 0x33.toByte() },
        hostLabel = "workstation",
        account = "alice",
        noiseKeyAlias = "noise-1",
        approvalKeyAlias = "approval-1",
    )

    @Test
    fun t12AcceptedStoredBeforeEnrollDone() {
        val store = FakeStore()
        val life = EnrollmentLifecycle(store, 1_000)
        assertEquals(PhoneEnrollmentState.NONE, life.state)
        assertTrue(life.canPair())
        // Nothing to activate without an enrollment.
        life.onSessionHandshakeSucceeded()
        life.onEnrollActive(id)
        assertEquals(PhoneEnrollmentState.NONE, life.state)
        assertNull(store.saved)
        assertTrue("ENROLL_DONE must be allowed once ACCEPTED is stored", life.onEnrollAccept(accept(), 90_000))
        assertEquals(PhoneEnrollmentState.ACCEPTED, store.saved?.state)
        assertEquals(accept(), store.saved)
        assertFalse("only one enrollment per phone", life.canPair())
        // A second ENROLL_ACCEPT (another pairing) is refused and changes nothing.
        val other = accept().copy(enrollmentId = List(16) { 0x77.toByte() }, account = "bob")
        assertFalse(life.onEnrollAccept(other, 95_000))
        assertEquals(accept(), store.saved)
        // A failed store: ENROLL_DONE must not be sent, and nothing is ACCEPTED.
        val failing = FakeStore().also { it.saveFails = true }
        val l2 = EnrollmentLifecycle(failing, 1_000)
        assertFalse(l2.onEnrollAccept(accept(), 1_000))
        assertEquals(PhoneEnrollmentState.NONE, l2.state)
        assertTrue(l2.canPair())
    }

    @Test
    fun t12ActiveByEnrollActiveOrHandshake() {
        val store = FakeStore()
        val life = EnrollmentLifecycle(store, 0)
        life.onEnrollAccept(accept(), 0)
        life.onEnrollActive(List(16) { 0x99.toByte() })
        assertEquals("ENROLL_ACTIVE with another ID must not activate", PhoneEnrollmentState.ACCEPTED, life.state)
        life.onEnrollActive(id)
        assertEquals(PhoneEnrollmentState.ACTIVE, life.state)
        assertEquals("activation keeps every field", accept(PhoneEnrollmentState.ACTIVE), store.saved)
        assertFalse(life.onEnrollAccept(accept().copy(account = "bob"), 1))
        assertEquals("a refused pairing changes nothing", accept(PhoneEnrollmentState.ACTIVE), store.saved)
        assertEquals(setOf("noise-1", "approval-1"), store.keys)
        // ENROLL_ACTIVE whose store fails: still ACCEPTED (revision 26); a later
        // successful handshake activates.
        val s3 = FakeStore()
        val l3 = EnrollmentLifecycle(s3, 0)
        l3.onEnrollAccept(accept(), 10)
        s3.saveFails = true
        l3.onEnrollActive(id)
        assertEquals(PhoneEnrollmentState.ACCEPTED, l3.state)
        l3.onSessionHandshakeSucceeded()
        assertEquals(PhoneEnrollmentState.ACCEPTED, l3.state)
        s3.saveFails = false
        l3.onSessionHandshakeSucceeded()
        assertEquals(PhoneEnrollmentState.ACTIVE, s3.saved?.state)
        // Lost ENROLL_ACTIVE: the first mode 1 message 2 that decrypts activates.
        val s2 = FakeStore()
        val l2 = EnrollmentLifecycle(s2, 0)
        l2.onEnrollAccept(accept(), 0)
        l2.onSessionHandshakeFailed()
        assertEquals(PhoneEnrollmentState.ACCEPTED, l2.state)
        l2.onSessionHandshakeSucceeded()
        assertEquals(PhoneEnrollmentState.ACTIVE, l2.state)
        assertEquals(PhoneEnrollmentState.ACTIVE, s2.saved?.state)
    }

    /** No automatic deletion; the 10 min display period is measured on the
     *  elapsed clock from when ACCEPTED was stored, reached at exactly 10 min. */
    @Test
    fun t12NotConfirmedAfterTenMinutesNeverDeleted() {
        val store = FakeStore()
        // Created at 1 s, ACCEPTED stored at 5 s: the period runs from 5 s.
        val t0 = 5_000L
        val life = EnrollmentLifecycle(store, 1_000)
        life.onEnrollAccept(accept(), t0)
        assertEquals(EnrollmentDisplay.CONFIRMING, life.display(t0 + tenMin - 1))
        assertEquals(EnrollmentDisplay.NOT_CONFIRMED, life.display(t0 + tenMin))
        repeat(50) { life.onSessionHandshakeFailed() }
        val late = t0 + 24 * 60 * tenMin
        assertEquals(EnrollmentDisplay.NOT_CONFIRMED, life.display(late))
        assertEquals(PhoneEnrollmentState.ACCEPTED, store.saved?.state)
        // Try again starts a new 10 min period (revision 24), on a clock that only moves forward.
        // (Try again outside NOT_CONFIRMED is a no-op: tested in t12TryAgainOnlyWhenNotConfirmed.)
        life.tryAgain(late + 1)
        assertEquals(EnrollmentDisplay.CONFIRMING, life.display(late + 1 + tenMin - 1))
        assertEquals(EnrollmentDisplay.NOT_CONFIRMED, life.display(late + 1 + tenMin))
    }

    /** Revision 26: Try again does nothing while CONFIRMING or ACTIVE. */
    @Test
    fun t12TryAgainOnlyWhenNotConfirmed() {
        val store = FakeStore()
        val life = EnrollmentLifecycle(store, 0)
        life.onEnrollAccept(accept(), 1_000)
        life.tryAgain(1_000 + tenMin / 2)
        assertEquals("Try again while CONFIRMING must not extend the period",
            EnrollmentDisplay.NOT_CONFIRMED, life.display(1_000 + tenMin))
        val active = EnrollmentLifecycle(FakeStore(accept(PhoneEnrollmentState.ACTIVE)), 0)
        active.tryAgain(5)
        assertEquals(EnrollmentDisplay.ACTIVE, active.display(6))
    }

    /** App restart or reboot while ACCEPTED: the state is loaded, and the
     *  display period starts again from zero on the new elapsed clock. */
    @Test
    fun t12RestartWhileAccepted() {
        // A real acceptance, then the app dies.
        val store = FakeStore()
        EnrollmentLifecycle(store, 0).onEnrollAccept(accept(), 3_000)
        // App restart: the elapsed clock continued (now 700 s); the period restarts from creation.
        val restarted = EnrollmentLifecycle(store, 700_000)
        assertEquals(PhoneEnrollmentState.ACCEPTED, restarted.state)
        assertFalse(restarted.canPair())
        assertEquals(EnrollmentDisplay.CONFIRMING, restarted.display(700_000 + tenMin - 1))
        assertEquals(EnrollmentDisplay.NOT_CONFIRMED, restarted.display(700_000 + tenMin))
        // Reboot: the elapsed clock restarted near zero.
        val rebooted = EnrollmentLifecycle(store, 42)
        assertEquals(EnrollmentDisplay.CONFIRMING, rebooted.display(42 + tenMin - 1))
        assertEquals(EnrollmentDisplay.NOT_CONFIRMED, rebooted.display(42 + tenMin))
        // The lost ENROLL_ACTIVE case after the reboot: a mode 1 handshake activates.
        rebooted.onSessionHandshakeSucceeded()
        assertEquals(accept(PhoneEnrollmentState.ACTIVE), store.saved)
    }

    /** ACTIVE with failing handshakes: "cannot reach or confirm", never deleted;
     *  a success clears it. */
    @Test
    fun t12ActiveUnreachable() {
        val store = FakeStore(accept(PhoneEnrollmentState.ACTIVE))
        val life = EnrollmentLifecycle(store, 0)
        assertEquals(EnrollmentDisplay.ACTIVE, life.display(1))
        life.onSessionHandshakeFailed()
        assertEquals(EnrollmentDisplay.ACTIVE_UNREACHABLE, life.display(2))
        repeat(100) { life.onSessionHandshakeFailed() }
        assertEquals(PhoneEnrollmentState.ACTIVE, store.saved?.state)
        life.onSessionHandshakeSucceeded()
        assertEquals(EnrollmentDisplay.ACTIVE, life.display(3))
        // ENROLL_ACTIVE on an ACTIVE phone changes nothing; no re-write needed.
        life.onEnrollActive(id)
        assertEquals(PhoneEnrollmentState.ACTIVE, life.state)
    }

    /** Remove pairing deletes local keys; afterwards pairing is possible again.
     *  A failed delete keeps the enrollment. */
    @Test
    fun t12RemovePairing() {
        for (from in listOf(PhoneEnrollmentState.ACTIVE, PhoneEnrollmentState.ACCEPTED)) {
            // A key that cannot be deleted: the record stays, so a retry can finish.
            val store = FakeStore(accept(from))
            store.failingKeys += "approval-1"
            val life = EnrollmentLifecycle(store, 0)
            assertFalse(life.removePairing())
            assertEquals(from, life.state)
            assertEquals(accept(from), store.saved)
            assertFalse(life.canPair())
            // The record delete failing after both keys are gone: still not paired again.
            store.failingKeys.clear()
            store.deleteFails = true
            assertFalse(life.removePairing())
            assertTrue("both keys must be deleted", store.keys.isEmpty())
            store.deleteFails = false
            assertTrue(life.removePairing())
            assertNull(store.saved)
            assertEquals(PhoneEnrollmentState.NONE, life.state)
            assertTrue(life.canPair())
            assertEquals(EnrollmentDisplay.NOT_PAIRED, life.display(1))
        }
    }
}
