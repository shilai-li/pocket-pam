package dev.pocketpam.app

import android.content.Intent
import dev.pocketpam.core.Carrier

/** Release builds: pairing codes come only from the camera. */
object DebugHooks {
    @Suppress("UNUSED_PARAMETER")
    fun invitation(intent: Intent?): String? = null

    @Suppress("UNUSED_PARAMETER")
    fun carrier(intent: Intent?): Carrier? = null
}
