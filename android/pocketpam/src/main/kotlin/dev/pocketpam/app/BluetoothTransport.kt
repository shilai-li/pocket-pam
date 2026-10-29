package dev.pocketpam.app

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.content.pm.PackageManager
import android.os.ParcelUuid
import dev.pocketpam.core.BleTransport
import java.io.IOException

/**
 * The phone's Bluetooth LE listener (docs/protocol_v2.md §9.3, ADR 0014): an
 * insecure LE L2CAP server (no bonding; the Noise channel is the security) and
 * a connectable advertisement carrying one service UUID and, in the scan
 * response, the server's PSM. Nothing else is advertised: no name, no account,
 * no host. The runtime decides when to [start] and [stop]; accepted sockets go
 * to [onAccepted] on the accept thread, where the runtime only queues them.
 */
@SuppressLint("MissingPermission") // [permitted] is checked by the caller before [start]; failures are caught
class BluetoothTransport(
    private val context: Context,
    private val onAccepted: (BluetoothServerSocket, BluetoothSocket) -> Unit,
    private val onAdvertiseFailed: (Int) -> Unit,
    private val onEvent: (String) -> Unit,
) {
    private val adapter get() = context.getSystemService(BluetoothManager::class.java)?.adapter
    private var server: BluetoothServerSocket? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var callback: AdvertiseCallback? = null

    val listening: Boolean get() = server != null

    /** Whether [s] is the currently active L2CAP server socket. */
    fun isCurrentServer(s: BluetoothServerSocket): Boolean = server === s

    /** Opens the server and starts advertising; false (after cleaning up) if either fails. */
    fun start(): Boolean {
        if (server != null) return true
        val a = adapter ?: return false
        return try {
            var s: BluetoothServerSocket? = null
            for (attempt in 1..MAX_PSM_ATTEMPTS) {
                val c = a.listenUsingInsecureL2capChannel()
                if (c.psm in BleTransport.PSM_MIN..BleTransport.PSM_MAX) {
                    s = c
                    break
                }
                c.close()
            }
            if (s == null) {
                onEvent("Bluetooth: no usable channel number")
                return false
            }
            server = s
            Thread({ acceptLoop(s) }, "pocketpam-bt-accept").start()
            advertise(a.bluetoothLeAdvertiser, s.psm)
        } catch (e: SecurityException) {
            onEvent("Bluetooth: permission missing")
            stop()
            false
        } catch (e: IOException) {
            onEvent("Bluetooth: cannot listen (${e.javaClass.simpleName})")
            stop()
            false
        }
    }

    private fun advertise(adv: BluetoothLeAdvertiser?, psm: Int): Boolean {
        if (adv == null) {
            onEvent("Bluetooth: advertising is not available")
            stop()
            return false
        }
        val uuid = ParcelUuid(BleTransport.SERVICE_UUID)
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addServiceUuid(uuid)
            .build()
        val scanResponse = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addServiceData(uuid, BleTransport.serviceData(psm))
            .build()
        val cb = object : AdvertiseCallback() {
            override fun onStartSuccess(settingsInEffect: AdvertiseSettings) = onEvent("Advertising over Bluetooth")
            override fun onStartFailure(errorCode: Int) = onAdvertiseFailed(errorCode)
        }
        callback = cb
        advertiser = adv
        adv.startAdvertising(settings, data, scanResponse, cb)
        return true
    }

    private fun acceptLoop(s: BluetoothServerSocket) {
        while (true) {
            val socket = try {
                s.accept()
            } catch (_: IOException) {
                return
            }
            onAccepted(s, socket)
        }
    }

    fun stop() {
        callback?.let { cb -> runCatching { advertiser?.stopAdvertising(cb) } }
        callback = null
        advertiser = null
        runCatching { server?.close() }
        server = null
    }

    companion object {
        private const val MAX_PSM_ATTEMPTS = 3

        /** The runtime permissions of Android 12+ that listening and advertising need ("Nearby devices"). */
        val PERMISSIONS = arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)

        fun permitted(context: Context) =
            PERMISSIONS.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

        fun supported(context: Context) = context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

        fun adapterOn(context: Context) = context.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
    }
}
