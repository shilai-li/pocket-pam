package dev.pocketpam.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What a change of the phone's IP network may touch (docs/protocol_v2.md §5.4,
 * §9.3): switching Wi-Fi off must not close a working Bluetooth session, and
 * Android's separate callbacks must never pair Wi-Fi's capabilities with mobile
 * data's addresses (e.g., "Wi-Fi network: wifi 10.0.2.0/24").
 */
class NetworkChangesTest {
    @Test
    fun `a Bluetooth connection survives a change of the Wi-Fi network`() {
        assertFalse("Bluetooth does not run over any IP network", closesOnNetworkChange(Carrier.BLUETOOTH))
        assertTrue("a TCP connection ends with the network it was made on", closesOnNetworkChange(Carrier.WIFI))
    }

    // Android hands over a network's capabilities and its link properties in
    // separate calls; the default network can change between them.
    private data class Caps(val name: String)
    private data class Props(val name: String)

    @Test
    fun `capabilities and link properties of one network are paired`() {
        val s = NetworkCallbackState<String, Caps, Props>()
        assertNull("half of a network is not a network yet", s.capabilities("wifi", Caps("wifi")))
        assertEquals(Caps("wifi") to Props("wifi"), s.linkProperties("wifi", Props("wifi")))
    }

    @Test
    fun `one network's capabilities are never paired with another network's link properties`() {
        val s = NetworkCallbackState<String, Caps, Props>()
        s.capabilities("wifi", Caps("wifi"))
        s.linkProperties("wifi", Props("wifi"))
        // Wi-Fi off: mobile data becomes the default network.
        assertNull("mobile data's capabilities with Wi-Fi's addresses", s.capabilities("cell", Caps("cell")))
        assertEquals(Caps("cell") to Props("cell"), s.linkProperties("cell", Props("cell")))
        // Wi-Fi back: its capabilities arrive first and must not take mobile data's addresses.
        assertNull("the bug: Wi-Fi's capabilities with mobile data's addresses", s.capabilities("wifi2", Caps("wifi2")))
        assertEquals(Caps("wifi2") to Props("wifi2"), s.linkProperties("wifi2", Props("wifi2")))
    }

    @Test
    fun `an update of the current network keeps its other half`() {
        val s = NetworkCallbackState<String, Caps, Props>()
        s.capabilities("wifi", Caps("wifi"))
        s.linkProperties("wifi", Props("wifi"))
        assertEquals(Caps("wifi, stronger") to Props("wifi"), s.capabilities("wifi", Caps("wifi, stronger")))
        assertEquals(Caps("wifi, stronger") to Props("wifi, new route"), s.linkProperties("wifi", Props("wifi, new route")))
    }

    @Test
    fun `losing the current network clears it, losing another changes nothing`() {
        val s = NetworkCallbackState<String, Caps, Props>()
        s.capabilities("wifi", Caps("wifi"))
        s.linkProperties("wifi", Props("wifi"))
        assertFalse("not the network in use", s.lost("cell"))
        assertEquals(Caps("wifi") to Props("wifi"), s.capabilities("wifi", Caps("wifi")))
        assertTrue(s.lost("wifi"))
        assertNull("after the loss nothing of it is remembered", s.linkProperties("wifi", Props("wifi")))
    }
}
