package dev.pocketpam.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import dev.pocketpam.core.NetworkCallbackState
import dev.pocketpam.core.Tailnet
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Locale

/** The current Wi-Fi network: its identity, this phone's IPv4 address and
 *  prefix length on it (the listener binds there), and Android's handle for
 *  the network, which changes when the phone rejoins even with the same
 *  address. */
data class WifiNet(val id: String, val address: Inet4Address, val prefixLength: Int, val handle: Long) {
    /** Whether [peer] is an IPv4 address on this network's subnet and not this phone itself. */
    fun onLink(peer: InetAddress?): Boolean =
        peer is Inet4Address &&
            prefixLength in 1..32 &&
            peer != address &&
            (bits(peer) and mask(prefixLength)) == (bits(address) and mask(prefixLength))
}

/** The phone's Tailscale VPN network (docs/protocol_v2.md §9.4): its tailnet
 *  address (the tailnet listener binds there) and Android's handle for the
 *  network. A new handle or address is a tailnet change (§5.4). */
data class TailnetNet(val address: Inet4Address, val handle: Long) {
    val id: String get() = "tailnet ${address.hostAddress}"
}

private fun bits(a: Inet4Address): Int = a.address.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }

private fun mask(prefix: Int): Int = if (prefix == 0) 0 else (-1 shl (32 - prefix))

/**
 * Recognizing an approved Wi-Fi network (docs/protocol_v2.md §5.4) without the
 * location permission that reading the SSID needs: a Wi-Fi network is
 * identified by its IPv4 subnet and default gateway. Two networks with the
 * same subnet and gateway look the same; that only widens where the phone
 * listens, never what it accepts (every session is authenticated by Noise
 * with the paired computer's key).
 */
object Networks {
    fun identify(network: Network?, caps: NetworkCapabilities?, lp: LinkProperties?): WifiNet? {
        if (network == null) return null
        if (caps == null || lp == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
        // A VPN can list Wi-Fi as its underlying transport; it is never the Wi-Fi network (§5.4).
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        val v4 = lp.linkAddresses.firstOrNull { it.address is Inet4Address } ?: return null
        val prefix = v4.prefixLength
        val net = bits(v4.address as Inet4Address) and mask(prefix)
        val subnet = String.format(
            Locale.ROOT,
            "%d.%d.%d.%d/%d",
            net ushr 24,
            (net shr 16) and 0xFF,
            (net shr 8) and 0xFF,
            net and 0xFF,
            prefix,
        )
        val gateway = lp.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress ?: "none"
        return WifiNet("wifi $subnet via $gateway", v4.address as Inet4Address, prefix, network.networkHandle)
    }

    /** The phone's Tailscale network: a VPN whose link properties have an
     *  IPv4 tailnet address (§9.4). Another VPN without one is not a tailnet. */
    fun identifyTailnet(network: Network?, caps: NetworkCapabilities?, lp: LinkProperties?): TailnetNet? {
        if (network == null || caps == null || lp == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        val a = lp.linkAddresses.map { it.address }.firstOrNull { it is Inet4Address && Tailnet.isTailnet(it.address) } ?: return null
        return TailnetNet(a as Inet4Address, network.networkHandle)
    }

    /** Calls [onChange] with the best Wi-Fi network whenever it changes
     *  (§5.4, revision 42). It asks for Wi-Fi itself, not the default network:
     *  while a VPN such as Tailscale is up, the VPN is the default network and
     *  would hide the Wi-Fi (a request for Wi-Fi transport excludes VPNs). The
     *  two halves Android reports separately are paired for one network only
     *  ([NetworkCallbackState]); while a new network is half known, the phone is
     *  not on a Wi-Fi network it can name. */
    fun watch(context: Context, onChange: (WifiNet?) -> Unit): ConnectivityManager.NetworkCallback {
        val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        return watchBest(context, request, onChange, ::identify)
    }

    /** Calls [onChange] with the phone's tailnet network whenever it changes
     *  (§9.4): the best VPN network, identified by [identifyTailnet]. */
    fun watchTailnet(context: Context, onChange: (TailnetNet?) -> Unit): ConnectivityManager.NetworkCallback {
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            // A tailnet without an exit node need not offer the internet.
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        return watchBest(context, request, onChange, ::identifyTailnet)
    }

    private fun <T> watchBest(
        context: Context,
        request: NetworkRequest,
        onChange: (T?) -> Unit,
        identify: (Network, NetworkCapabilities, LinkProperties) -> T?,
    ): ConnectivityManager.NetworkCallback {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val callback = object : ConnectivityManager.NetworkCallback() {
            private val state = NetworkCallbackState<Network, NetworkCapabilities, LinkProperties>()

            override fun onCapabilitiesChanged(network: Network, c: NetworkCapabilities) {
                val both = state.capabilities(network, c)
                onChange(both?.let { identify(network, it.first, it.second) })
            }

            override fun onLinkPropertiesChanged(network: Network, l: LinkProperties) {
                val both = state.linkProperties(network, l)
                onChange(both?.let { identify(network, it.first, it.second) })
            }

            override fun onLost(network: Network) {
                if (state.lost(network)) onChange(null)
            }
        }
        cm.registerBestMatchingNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
        return callback
    }

    fun unwatch(context: Context, callback: ConnectivityManager.NetworkCallback) {
        context.getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback)
    }
}
