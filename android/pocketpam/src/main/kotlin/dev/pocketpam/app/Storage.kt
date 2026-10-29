package dev.pocketpam.app

import android.system.Os
import android.system.OsConstants
import dev.pocketpam.core.EnrollmentStore
import dev.pocketpam.core.PhoneEnrollment
import dev.pocketpam.core.PhoneEnrollmentState
import java.io.File
import java.io.FileOutputStream
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

private fun List<Byte>.hex() = joinToString("") { String.format(Locale.ROOT, "%02x", it) }
private fun String.unhex(): List<Byte> = List(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }

/** fsync of a directory, so a rename or unlink in it is durable. */
private fun syncDir(dir: File) {
    val fd = Os.open(dir.path, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(fd)
    } finally {
        Os.close(fd)
    }
}

/** Writes `bytes` to `file` durably: a temporary file, fsync, rename, then
 *  fsync of the directory. True only once all of it is done. */
private fun writeDurably(file: File, bytes: ByteArray): Boolean = try {
    val tmp = File(file.parentFile, file.name + ".tmp")
    FileOutputStream(tmp).use { out ->
        out.write(bytes)
        out.fd.sync()
    }
    tmp.renameTo(file) && run { syncDir(file.parentFile!!); true }
} catch (_: Exception) {
    false
}

/** Deletes `file` durably: unlink if present, then always fsync the
 *  directory, so a retry after a failed fsync does not report a deletion
 *  that may not be durable. */
private fun deleteDurably(file: File): Boolean = try {
    if (file.exists() && !file.delete()) {
        false
    } else {
        syncDir(file.parentFile!!)
        true
    }
} catch (_: Exception) {
    false
}

/** The stored record exists but cannot be read (Keystore, I/O, or format).
 *  This is not the same as having no pairing: pairing again stays blocked
 *  until the user removes it. */
class UnreadableRecord(cause: Exception) : Exception("the stored pairing cannot be read", cause)

/**
 * The one enrollment (docs/protocol_v2.md §7.5), in the app's no-backup
 * directory, encrypted with the Keystore storage key (AES-256-GCM, a fresh
 * 12-byte IV per write). Keys are deleted from the Keystore.
 */
class EnrollmentFileStore(dir: File) : EnrollmentStore {
    private val file = File(dir, "enrollment.bin")

    /** The record, or null if there is none; throws [UnreadableRecord] if
     *  there is one that cannot be read. */
    override fun load(): PhoneEnrollment? {
        if (!file.exists()) return null
        return try {
            val data = file.readBytes()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, Keys.storageKey(), GCMParameterSpec(128, data, 0, 12))
            val o = JSONObject(String(cipher.doFinal(data, 12, data.size - 12), Charsets.UTF_8))
            PhoneEnrollment(
                state = PhoneEnrollmentState.valueOf(o.getString("state")),
                enrollmentId = o.getString("enrollment_id").unhex(),
                psk = o.getString("psk").unhex(),
                hostStaticPublic = o.getString("host_static_public").unhex(),
                hostLabel = o.getString("host_label"),
                account = o.getString("account"),
                noiseKeyAlias = o.getString("noise_key_alias"),
                approvalKeyAlias = o.getString("approval_key_alias"),
            )
        } catch (e: Exception) {
            throw UnreadableRecord(e)
        }
    }

    override fun save(enrollment: PhoneEnrollment): Boolean = try {
        val json = JSONObject()
            .put("state", enrollment.state.name)
            .put("enrollment_id", enrollment.enrollmentId.hex())
            .put("psk", enrollment.psk.hex())
            .put("host_static_public", enrollment.hostStaticPublic.hex())
            .put("host_label", enrollment.hostLabel)
            .put("account", enrollment.account)
            .put("noise_key_alias", enrollment.noiseKeyAlias)
            .put("approval_key_alias", enrollment.approvalKeyAlias)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, Keys.storageKey())
        writeDurably(file, cipher.iv + cipher.doFinal(json.toString().toByteArray(Charsets.UTF_8)))
    } catch (_: Exception) {
        false
    }

    override fun delete(): Boolean = deleteDurably(file)

    /** Whether a record file exists, readable or not: after a failed save it
     *  may hold that save (the rename can succeed and the directory fsync
     *  fail), so the outcome is uncertain. */
    fun present(): Boolean = file.exists()

    override fun deleteKey(alias: String): Boolean = Keys.delete(alias)
}

/** Networks the user approved for listening (§5.4); not secret. Cached in
 *  memory so `Runtime.publish()` never performs disk I/O. */
class ApprovedNetworks(dir: File) {
    private val file = File(dir, "networks.json")
    private var cached: Set<String>? = null

    private fun readFromDisk(): Set<String> = try {
        if (!file.exists()) {
            emptySet()
        } else {
            JSONArray(file.readText()).let { a -> (0 until a.length()).map { a.getString(it) }.toSet() }
        }
    } catch (_: Exception) {
        emptySet()
    }

    fun list(): Set<String> = cached ?: readFromDisk().also { cached = it }

    fun add(id: String): Boolean {
        val next = list() + id
        return writeDurably(file, JSONArray(next).toString().toByteArray()).also { ok -> if (ok) cached = next }
    }

    fun remove(id: String): Boolean {
        val next = list() - id
        return writeDurably(file, JSONArray(next).toString().toByteArray()).also { ok -> if (ok) cached = next }
    }

    fun clear(): Boolean = deleteDurably(file).also { ok -> if (ok) cached = emptySet() }
}
