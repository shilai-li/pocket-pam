package dev.pocketpam.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApprovalSessionTest {
    private var nowMillis = 1_000_000L
    private val session = ApprovalSession(clock = { nowMillis })

    @Test
    fun startsLocked() {
        assertFalse(session.isUnlocked)
        assertEquals(0L, session.remainingMillis())
    }

    @Test
    fun biometricSuccessOpensSessionBelowKeystoreValidity() {
        session.onStrongBiometricSuccess()
        assertTrue(session.isUnlocked)
        assertEquals(295_000L, session.remainingMillis())
        assertEquals(0L, session.elapsedSinceUnlockMillis())

        nowMillis += 294_999L
        assertTrue(session.isUnlocked)
        assertEquals(1L, session.remainingMillis())
        assertEquals(294_999L, session.elapsedSinceUnlockMillis())
    }

    @Test
    fun windowClosesExactlyAtSessionMillis() {
        session.onStrongBiometricSuccess()
        nowMillis += 295_000L
        assertFalse(session.isUnlocked)
        assertEquals(0L, session.remainingMillis())
        assertEquals(null, session.elapsedSinceUnlockMillis())
    }

    @Test
    fun expiredWindowStaysClosedEvenIfClockLaterMisbehaves() {
        session.onStrongBiometricSuccess()
        nowMillis += 400_000L
        assertFalse(session.isUnlocked)
        nowMillis -= 200_000L
        assertFalse(session.isUnlocked)
    }

    @Test
    fun screenLockEndsTheSessionEarly() {
        session.onStrongBiometricSuccess()
        nowMillis += 10_000L
        session.onScreenLocked()
        assertFalse(session.isUnlocked)
    }

    @Test
    fun clockGoingBackwardsLocks() {
        session.onStrongBiometricSuccess()
        nowMillis -= 1L
        assertFalse(session.isUnlocked)
    }

    @Test
    fun newUnlockRestartsTheWindowButNeverExtendsPastSessionMillis() {
        session.onStrongBiometricSuccess()
        nowMillis += 200_000L
        session.onStrongBiometricSuccess()
        assertEquals(295_000L, session.remainingMillis())
    }
}
