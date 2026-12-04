package org.emulebb.android

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import java.net.Inet4Address

/** Read-only addresses from Android's current network inventory. */
internal class PhoneAddresses(
    private val connectivity: ConnectivityManager,
    private val handler: Handler,
    private val render: (String) -> Unit,
) {
    private data class Connection(
        val capabilities: NetworkCapabilities? = null,
        val properties: LinkProperties? = null,
    )

    private val networks = mutableMapOf<Network, Connection>()
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        if (callback != null) return
        val listener = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (callback !== this) return
                networks[network] = (networks[network] ?: Connection()).copy(capabilities = caps)
                refresh()
            }

            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                if (callback !== this) return
                networks[network] = (networks[network] ?: Connection()).copy(properties = properties)
                refresh()
            }

            override fun onLost(network: Network) {
                if (callback !== this) return
                networks.remove(network)
                refresh()
            }
        }
        callback = listener
        val request = NetworkRequest.Builder().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                clearCapabilities()
            } else {
                // WHY: Older builders start with these capabilities and cannot clear them as a group.
                removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
                removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
        }
        connectivity.registerNetworkCallback(request.build(), listener, handler)
        refresh()
    }

    fun stop() {
        callback?.let(connectivity::unregisterNetworkCallback)
        callback = null
        networks.clear()
    }

    fun localHosts(): List<String> = networks.values.flatMap { (caps, properties) ->
        if (caps == null || (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) return@flatMap emptyList()
        properties?.linkAddresses.orEmpty().mapNotNull { link ->
            val address = link.address
            if (address is Inet4Address && !address.isLoopbackAddress && !address.isAnyLocalAddress &&
                !address.isMulticastAddress) address.hostAddress else null
        }
    }.distinct().sorted()

    private fun refresh() {
        val addresses = networks.values.flatMap { (caps, properties) ->
            val label = when {
                caps == null -> properties?.interfaceName ?: "Network"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                else -> properties?.interfaceName ?: "Network"
            }
            properties?.linkAddresses.orEmpty().mapNotNull { link ->
                val ip = link.address
                ip.hostAddress?.takeUnless { ip.isAnyLocalAddress || ip.isLoopbackAddress || ip.isMulticastAddress }
                    ?.let { "$label  $it" }
            }
        }.distinct().sorted()
        render("LAN and interface addresses\n" + addresses.ifEmpty { listOf("None") }.joinToString("\n"))
    }
}
