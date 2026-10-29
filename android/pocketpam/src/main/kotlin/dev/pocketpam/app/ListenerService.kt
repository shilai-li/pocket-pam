package dev.pocketpam.app

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.ServiceCompat

/**
 * Keeps the process in the foreground while the phone listens, so Android
 * does not stop the listener in the background (measured in P13; some
 * vendors also need "allow background activity" for the app).
 */
class ListenerService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            (application as PocketPamApp).listenerNotification(),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        return START_STICKY
    }

    companion object {
        private const val NOTIFICATION_ID = 2
    }
}
