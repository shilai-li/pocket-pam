package dev.pocketpam.core

/**
 * Whether a connection over [carrier] ends when the phone's Wi-Fi network changes
 * (docs/protocol_v2.md §5.4, §9.3, §9.4). A Wi-Fi connection ends with the network
 * it was made on: another address, subnet, gateway, or Android network. A
 * Bluetooth connection runs over no IP network, so switching Wi-Fi off or moving
 * to mobile data must not touch it. A tailnet connection roams with the tailnet
 * and ends only on a tailnet change ([closesOnTailnetChange]).
 */
fun closesOnNetworkChange(carrier: Carrier): Boolean = carrier == Carrier.WIFI

/**
 * Android's network callbacks report a network's capabilities and its link
 * properties in separate calls, and the active network can change between them
 * (Wi-Fi off: mobile data; Wi-Fi back: Wi-Fi again). This pairs the two halves of
 * one network only: when a call is about another network, what was known of the
 * previous one is dropped, so Wi-Fi's capabilities are never paired with mobile
 * data's addresses (e.g., "Wi-Fi network: wifi 10.0.2.0/24").
 *
 * Each call returns both halves of the current network once both are known, and
 * null while one is missing.
 */
class NetworkCallbackState<N : Any, C : Any, L : Any> {
    private var network: N? = null
    private var caps: C? = null
    private var props: L? = null

    fun capabilities(n: N, c: C): Pair<C, L>? {
        switchTo(n)
        caps = c
        return both()
    }

    fun linkProperties(n: N, l: L): Pair<C, L>? {
        switchTo(n)
        props = l
        return both()
    }

    /** The network [n] is gone. Returns whether it was the one in use (then nothing of it is kept). */
    fun lost(n: N): Boolean {
        if (n != network) return false
        network = null
        caps = null
        props = null
        return true
    }

    private fun switchTo(n: N) {
        if (n != network) {
            network = n
            caps = null
            props = null
        }
    }

    private fun both(): Pair<C, L>? {
        val c = caps ?: return null
        val l = props ?: return null
        return c to l
    }
}
