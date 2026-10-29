package dev.pocketpam.app

import android.content.Intent
import dev.pocketpam.core.Carrier

/**
 * Debug builds only: accept a pairing code from an intent extra, so the
 * pairing flow can be driven over adb without a camera
 * (`am start -n dev.pocketpam.app/.MainActivity --es dev.pocketpam.app.INVITATION PPAM2:...`).
 * Release builds use the version in src/release, which ignores it.
 */
object DebugHooks {
    fun invitation(intent: Intent?): String? = intent?.getStringExtra("dev.pocketpam.app.INVITATION")

    /** `--es dev.pocketpam.app.VIA bluetooth` (or `wifi`) picks the carrier of that pairing. */
    fun carrier(intent: Intent?): Carrier? = when (intent?.getStringExtra("dev.pocketpam.app.VIA")) {
        "bluetooth" -> Carrier.BLUETOOTH
        "wifi" -> Carrier.WIFI
        else -> null
    }
}
