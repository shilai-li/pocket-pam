package dev.pocketpam.core

/**
 * In-app approval session opened by a strong-biometric unlock (ADR 0006).
 *
 * This is UI state only. The enforced bound is the Keystore key's
 * authentication validity; this class must never extend it. [clock] returns
 * monotonic milliseconds (SystemClock.elapsedRealtime on Android).
 */
class ApprovalSession(
    private val clock: () -> Long,
    val maxMillis: Long = SESSION_MILLIS,
) {
    private var unlockedAtMillis: Long? = null

    val isUnlocked: Boolean
        get() = remainingMillis() > 0

    fun onStrongBiometricSuccess() {
        unlockedAtMillis = clock()
    }

    fun onScreenLocked() = lock()

    fun lock() {
        unlockedAtMillis = null
    }

    fun remainingMillis(): Long {
        val elapsed = elapsedSinceUnlockMillis() ?: return 0
        return maxMillis - elapsed
    }

    /** Milliseconds elapsed since the last strong-biometric unlock, or null if locked or expired. */
    fun elapsedSinceUnlockMillis(): Long? {
        val start = unlockedAtMillis ?: return null
        val elapsed = clock() - start
        if (elapsed < 0 || elapsed >= maxMillis) {
            lock()
            return null
        }
        return elapsed
    }

    companion object {
        /** 295 seconds: slightly below the 300 s Keystore validity (ADR 0006)
         *  so the UI session closes before the HardwareAuthToken expires. */
        const val SESSION_MILLIS = 295_000L

        /** Window after an in-app strong-biometric unlock during which a
         *  Keystore UserNotAuthenticatedException indicates a stale key (§6.5 item 5). */
        const val STALE_KEY_WINDOW_MS = 5_000L
    }
}
