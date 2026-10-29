package dev.pocketpam.core

import java.util.UUID

/*
 * The Bluetooth LE transport's fixed values and the PSM encoding,
 * docs/protocol_v2.md §9.3, checked by BleVectorsTest against
 * tests/vectors/ble_v2.json (§15 T16). The platform builds the advertising
 * structures; this holds what both sides must agree on.
 */

/** A service-data value that is not exactly a PSM in the allowed range. */
class BleServiceDataException(val code: String) : Exception(code)

object BleTransport {
    /** The PocketPAM service UUID (§2), the only thing the phone advertises besides the PSM. */
    val SERVICE_UUID: UUID = UUID.fromString("f997571b-730a-46cd-af84-91ca427168e4")

    /** The dynamic LE PSM range (§2); the system assigns one in it. */
    const val PSM_MIN = 0x0080
    const val PSM_MAX = 0x00FF

    /** The service UUID as AD structures carry it: the canonical bytes reversed. */
    fun uuidAirOrder(): ByteArray {
        val canonical = ByteArray(16)
        for (i in 0 until 8) {
            canonical[i] = (SERVICE_UUID.mostSignificantBits ushr (56 - 8 * i)).toByte()
            canonical[8 + i] = (SERVICE_UUID.leastSignificantBits ushr (56 - 8 * i)).toByte()
        }
        return canonical.reversedArray()
    }

    /** The data after the UUID in the scan response's service data: the PSM, 2 bytes big-endian. */
    fun serviceData(psm: Int): ByteArray {
        if (psm !in PSM_MIN..PSM_MAX) throw BleServiceDataException("psm_out_of_range")
        return byteArrayOf((psm ushr 8).toByte(), psm.toByte())
    }

    /** What the helper accepts from a service-data value: exactly 2 bytes, a PSM in range. */
    fun parseServiceData(data: ByteArray): Int {
        if (data.size != 2) throw BleServiceDataException("bad_length")
        val psm = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        if (psm !in PSM_MIN..PSM_MAX) throw BleServiceDataException("psm_out_of_range")
        return psm
    }
}
