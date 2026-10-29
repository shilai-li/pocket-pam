package dev.pocketpam.core

import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * docs/protocol_v2.md §15 T16, the encoding half (§9.3): the PSM in the
 * scan response's service data, from `tests/vectors/ble_v2.json`.
 */
class BleVectorsTest {
    private val vectors = JSONObject(File("../../tests/vectors/ble_v2.json").readText())

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }

    private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

    @Test
    fun constantsMatchTheVectors() {
        assertEquals(vectors.getString("service_uuid"), BleTransport.SERVICE_UUID.toString())
        assertEquals(vectors.getInt("psm_min"), BleTransport.PSM_MIN)
        assertEquals(vectors.getInt("psm_max"), BleTransport.PSM_MAX)
        assertEquals(
            "the UUID in AD-structure order: the canonical bytes reversed",
            vectors.getString("service_uuid_air_order"),
            BleTransport.uuidAirOrder().toHex(),
        )
    }

    @Test
    fun serviceDataEncodesThePsmBigEndian() {
        val cases = vectors.getJSONArray("encode").objects()
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            assertEquals(c.getString("name"), c.getString("service_data"), BleTransport.serviceData(c.getInt("psm")).toHex())
        }
    }

    @Test
    fun aPsmOutsideTheDynamicRangeIsNotEncoded() {
        val cases = vectors.getJSONArray("encode_rejected").objects()
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val e = runCatching { BleTransport.serviceData(c.getInt("psm")) }.exceptionOrNull()
            assertTrue(c.getString("name"), e is BleServiceDataException)
            assertEquals(c.getString("name"), c.getString("error"), (e as BleServiceDataException).code)
        }
    }

    @Test
    fun serviceDataParsesToThePsm() {
        for (c in vectors.getJSONArray("parse").objects()) {
            assertEquals(c.getString("name"), c.getInt("psm"), BleTransport.parseServiceData(hex(c.getString("service_data"))))
        }
    }

    @Test
    fun malformedServiceDataIsRefused() {
        val cases = vectors.getJSONArray("parse_rejected").objects()
        assertTrue(cases.isNotEmpty())
        for (c in cases) {
            val e = runCatching { BleTransport.parseServiceData(hex(c.getString("service_data"))) }.exceptionOrNull()
            assertTrue(c.getString("name"), e is BleServiceDataException)
            assertEquals(c.getString("name"), c.getString("error"), (e as BleServiceDataException).code)
        }
    }
}
