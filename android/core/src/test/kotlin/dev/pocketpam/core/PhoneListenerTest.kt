package dev.pocketpam.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * docs/protocol_v2.md §15 T15, phone side (§9.2, §5.4): the phone listens and
 * advertises only on an approved network, only while enrolled or after a
 * scan (ending with the mode = 2 session, a cancel, 130 s without a
 * handshake, or an app restart), with a random 16-hex instance name that is
 * new per listener start, and an empty TXT record.
 */
class PhoneListenerTest {

    /** A deterministic "CSPRNG": each call returns the next counter bytes. */
    private class Counter {
        var calls = 0
        val sizes = mutableListOf<Int>()
        fun next(n: Int): ByteArray {
            calls++
            sizes += n
            return ByteArray(n) { (calls * 16 + it).toByte() }
        }
    }

    private fun listener(state: PhoneEnrollmentState, approved: Boolean = true, rng: Counter = Counter()): PhoneListener =
        PhoneListener(rng::next, state).also { it.onNetworkApproved(approved) }

    @Test
    fun enrolledPhoneAdvertisesWithRandomNameAndNoTxt() {
        for (state in listOf(PhoneEnrollmentState.ACCEPTED, PhoneEnrollmentState.ACTIVE)) {
            val rng = Counter()
            val l = listener(state, rng = rng)
            val ad = assertNotNullAd(l, "$state")
            assertEquals("_pocketpam._tcp", ad.serviceType)
            assertEquals("the lowercase hex of the 8 CSPRNG bytes drawn", "1011121314151617", ad.instanceName)
            assertEquals("one draw of 8 bytes per listener start", listOf(8), rng.sizes)
            assertTrue("empty TXT record", ad.txt.isEmpty())
        }
        assertNull("no enrollment, no scan: nothing", listener(PhoneEnrollmentState.NONE).advertisement)
    }

    @Test
    fun onlyOnApprovedNetworks() {
        val l = listener(PhoneEnrollmentState.ACTIVE, approved = false)
        assertNull(l.advertisement)
        l.onNetworkApproved(true)
        assertNotNull(l.advertisement)
        l.onNetworkApproved(false)
        assertNull("stops when the network is no longer approved", l.advertisement)
    }

    @Test
    fun instanceNameIsNewPerListenerStartAndStableMeanwhile() {
        val rng = Counter()
        val l = listener(PhoneEnrollmentState.ACTIVE, rng = rng)
        val first = assertNotNullAd(l, "start").instanceName
        l.onTick(60_000)
        l.onNetworkApproved(true) // unchanged
        assertEquals("stable while listening", first, assertNotNullAd(l, "same listener").instanceName)
        l.onNetworkApproved(false)
        l.onNetworkApproved(true)
        val second = assertNotNullAd(l, "restarted").instanceName
        assertNotEquals("new listener, new name", first, second)
        assertEquals("from the second draw", "2021222324252627", second)
        assertEquals(2, rng.calls)
    }

    @Test
    fun enrollmentRemovedStopsListening() {
        val l = listener(PhoneEnrollmentState.ACTIVE)
        l.onEnrollmentState(PhoneEnrollmentState.NONE)
        assertNull(l.advertisement)
    }

    @Test
    fun scannedInvitationListensUntil130sWithoutHandshake() {
        val l = listener(PhoneEnrollmentState.NONE)
        l.onInvitationScanned(1_000)
        assertNotNull("listening after the scan", l.advertisement)
        l.onTick(130_999)
        assertNotNull(l.advertisement)
        l.onTick(131_000)
        assertNull("130 s without a completed mode = 2 handshake", l.advertisement)
    }

    @Test
    fun scannedInvitationWithHandshakeListensUntilTheSessionEnds() {
        val l = listener(PhoneEnrollmentState.NONE)
        l.onInvitationScanned(0)
        l.onEnrollmentHandshake(20_000)
        l.onTick(200_000)
        assertNotNull("a completed handshake: the session, not the 130 s, decides", l.advertisement)
        l.onEnrollmentSessionEnded()
        assertNull("session over without an enrollment", l.advertisement)

        // Reaching ACCEPTED hands over to the enrollment rule.
        val m = listener(PhoneEnrollmentState.NONE)
        m.onInvitationScanned(0)
        m.onEnrollmentHandshake(1_000)
        m.onEnrollmentState(PhoneEnrollmentState.ACCEPTED)
        m.onEnrollmentSessionEnded()
        m.onTick(500_000)
        assertNotNull("ACCEPTED keeps it listening", m.advertisement)
    }

    @Test
    fun cancelAndAppRestartEndAScan() {
        val l = listener(PhoneEnrollmentState.NONE)
        l.onInvitationScanned(0)
        l.onCancel()
        assertNull("cancelled", l.advertisement)

        // An app restart builds a new instance from the store: the scan is gone.
        val before = listener(PhoneEnrollmentState.NONE)
        before.onInvitationScanned(0)
        assertNotNull(before.advertisement)
        val after = listener(PhoneEnrollmentState.NONE)
        after.onTick(1_000)
        assertNull("scan kept in memory only", after.advertisement)
    }

    @Test
    fun scanOnUnapprovedNetworkDoesNotListen() {
        val l = listener(PhoneEnrollmentState.NONE, approved = false)
        l.onInvitationScanned(0)
        assertNull(l.advertisement)
        l.onNetworkApproved(true)
        assertNotNull("listens once the network is approved, within the 130 s", l.advertisement)
    }

    // ---- Bluetooth (§9.3, ADR 0014): a second carrier with its own condition.

    private fun bluetooth(state: PhoneEnrollmentState, wifi: Boolean = false, bluetoothReady: Boolean = true): PhoneListener =
        listener(state, approved = wifi).also { it.onBluetoothReady(bluetoothReady) }

    @Test
    fun anEnrolledPhoneListensOnBluetoothOnlyWhenItIsReady() {
        val l = bluetooth(PhoneEnrollmentState.ACTIVE, bluetoothReady = false)
        assertTrue("not ready: not listening", !l.bluetoothListening)
        l.onBluetoothReady(true)
        assertTrue(l.bluetoothListening)
        assertNull("Wi-Fi is a separate carrier and its gate is closed", l.advertisement)
        l.onBluetoothReady(false)
        assertTrue("Bluetooth switched off, permission lost, or adapter off", !l.bluetoothListening)
        l.onBluetoothReady(true)
        l.onEnrollmentState(PhoneEnrollmentState.NONE)
        assertTrue("no enrollment, no scan: nothing", !l.bluetoothListening)
    }

    @Test
    fun anEnrollmentListensOnEveryCarrierThatIsReady() {
        val l = bluetooth(PhoneEnrollmentState.ACTIVE, wifi = true)
        assertNotNull(l.advertisement)
        assertTrue(l.bluetoothListening)
        l.onNetworkApproved(false)
        assertNull(l.advertisement)
        assertTrue("Wi-Fi going away does not stop Bluetooth", l.bluetoothListening)
    }

    @Test
    fun aScanListensOnlyOnTheCarrierTheUserChose() {
        val bt = bluetooth(PhoneEnrollmentState.NONE, wifi = true)
        bt.onInvitationScanned(0, Carrier.BLUETOOTH)
        assertTrue(bt.bluetoothListening)
        assertNull("an approved Wi-Fi network does not listen for a Bluetooth pairing", bt.advertisement)

        val wifi = bluetooth(PhoneEnrollmentState.NONE, wifi = true)
        wifi.onInvitationScanned(0, Carrier.WIFI)
        assertNotNull(wifi.advertisement)
        assertTrue("a ready Bluetooth does not listen for a Wi-Fi pairing", !wifi.bluetoothListening)

        val default = bluetooth(PhoneEnrollmentState.NONE, wifi = true)
        default.onInvitationScanned(0)
        assertNotNull("Wi-Fi is the default carrier of a scan", default.advertisement)
    }

    @Test
    fun theBluetoothScanEndsLikeAnyOtherScan() {
        val l = bluetooth(PhoneEnrollmentState.NONE)
        l.onInvitationScanned(1_000, Carrier.BLUETOOTH)
        l.onTick(130_999)
        assertTrue(l.bluetoothListening)
        l.onTick(131_000)
        assertTrue("130 s without a completed handshake", !l.bluetoothListening)

        val m = bluetooth(PhoneEnrollmentState.NONE)
        m.onInvitationScanned(0, Carrier.BLUETOOTH)
        m.onEnrollmentHandshake(20_000)
        m.onTick(200_000)
        assertTrue("a completed handshake: the session decides", m.bluetoothListening)
        m.onEnrollmentSessionEnded()
        assertTrue(!m.bluetoothListening)

        val c = bluetooth(PhoneEnrollmentState.NONE)
        c.onInvitationScanned(0, Carrier.BLUETOOTH)
        c.onCancel()
        assertTrue("cancelled", !c.bluetoothListening)
    }

    @Test
    fun aBluetoothScanWaitsForBluetoothToBeReady() {
        val l = bluetooth(PhoneEnrollmentState.NONE, bluetoothReady = false)
        l.onInvitationScanned(0, Carrier.BLUETOOTH)
        assertTrue(!l.bluetoothListening)
        l.onBluetoothReady(true)
        assertTrue("listens once ready, within the 130 s", l.bluetoothListening)
    }

    private fun assertNotNullAd(l: PhoneListener, what: String): Advertisement {
        val ad = l.advertisement
        assertNotNull(what, ad)
        return ad!!
    }
}
