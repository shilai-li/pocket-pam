package dev.pocketpam.core

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * docs/protocol_v2.md §15 T17, phone side (§9.4, §5.4, ADR 0017): the tailnet
 * address rule from `tests/vectors/tailnet_v2.json`, the accept filter, when
 * the phone listens on its tailnet address, and which connections end on a
 * change of the Wi-Fi network and of the tailnet network.
 */
class TailnetTest {
    private val vectors = JSONObject(File("../../tests/vectors/tailnet_v2.json").readText())

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    private fun quad(s: String): ByteArray = s.split(".").map { it.toInt().toByte() }.toByteArray()

    @Test
    fun portMatchesTheVectors() {
        assertEquals(vectors.getInt("port"), Tailnet.PORT)
    }

    @Test
    fun addressRuleFollowsTheVectors() {
        val cases = vectors.getJSONArray("address_rule").objects()
        assertTrue(cases.any { it.getBoolean("tailnet") } && cases.any { !it.getBoolean("tailnet") })
        for (c in cases) {
            assertEquals(c.getString("name"), c.getBoolean("tailnet"), Tailnet.isTailnet(quad(c.getString("address"))))
        }
        assertFalse("not IPv4", Tailnet.isTailnet(ByteArray(16)))
    }

    @Test
    fun acceptsOnlyTailnetPeersOtherThanItself() {
        val own = quad("100.101.102.103")
        assertTrue(Tailnet.accepts(quad("100.101.102.104"), own))
        assertFalse("its own address", Tailnet.accepts(own, own))
        assertFalse("a LAN peer reaching the tailnet socket", Tailnet.accepts(quad("192.168.0.2"), own))
        assertFalse("Tailscale's service address", Tailnet.accepts(quad("100.100.100.100"), own))
        assertFalse("IPv6", Tailnet.accepts(ByteArray(16), own))
    }

    private fun listener(state: PhoneEnrollmentState) = PhoneListener({ n -> ByteArray(n) }, state)

    @Test
    fun listensOnTheTailnetOnlyWhenReadyAndEnrolled() {
        for (state in listOf(PhoneEnrollmentState.ACCEPTED, PhoneEnrollmentState.ACTIVE)) {
            val l = listener(state)
            assertFalse("off until the switch and a tailnet network", l.tailnetListening)
            l.onTailnetReady(true)
            assertTrue("$state", l.tailnetListening)
            l.onTailnetReady(false)
            assertFalse(l.tailnetListening)
        }
        val none = listener(PhoneEnrollmentState.NONE)
        none.onTailnetReady(true)
        assertFalse("no enrollment: nothing to receive", none.tailnetListening)
    }

    @Test
    fun neverListensOnTheTailnetForPairing() {
        val l = listener(PhoneEnrollmentState.NONE)
        l.onTailnetReady(true)
        l.onInvitationScanned(0, Carrier.WIFI)
        assertFalse(l.tailnetListening)
        l.onInvitationScanned(0, Carrier.BLUETOOTH)
        assertFalse(l.tailnetListening)
    }

    @Test
    fun theTailnetDoesNotDisturbWifiOrBluetoothListening() {
        val l = listener(PhoneEnrollmentState.ACTIVE)
        l.onNetworkApproved(true)
        l.onBluetoothReady(true)
        val name = l.advertisement?.instanceName
        l.onTailnetReady(true)
        l.onTailnetReady(false)
        assertEquals("the DNS-SD listener is not restarted", name, l.advertisement?.instanceName)
        assertTrue(l.bluetoothListening)
    }

    @Test
    fun whichConnectionsEndOnWhichNetworkChange() {
        assertTrue(closesOnNetworkChange(Carrier.WIFI))
        assertFalse("the tailnet roams across Wi-Fi changes", closesOnNetworkChange(Carrier.TAILNET))
        assertFalse(closesOnNetworkChange(Carrier.BLUETOOTH))
        assertTrue(closesOnTailnetChange(Carrier.TAILNET))
        assertFalse("a VPN coming or going is not a Wi-Fi change", closesOnTailnetChange(Carrier.WIFI))
        assertFalse(closesOnTailnetChange(Carrier.BLUETOOTH))
    }
}
