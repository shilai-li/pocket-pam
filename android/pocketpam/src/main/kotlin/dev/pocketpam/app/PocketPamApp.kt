package dev.pocketpam.app

import android.Manifest
import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/** Holds the [Runtime] for the life of the process and does what it asks of the platform. */
class PocketPamApp : Application(), Shell {
    lateinit var runtime: Runtime
        private set

    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = runtime.screenOff()
    }

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).apply {
            createNotificationChannel(NotificationChannel(REQUESTS, "Approval requests", NotificationManager.IMPORTANCE_HIGH))
            createNotificationChannel(NotificationChannel(LISTENER, "Listening", NotificationManager.IMPORTANCE_LOW))
        }
        runtime = Runtime(this, this)
        runtime.start()
        Networks.watch(this) { runtime.onNetwork(it) }
        Networks.watchTailnet(this) { runtime.onTailnet(it) }
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** Opens the app only: approval is never offered on a notification or the lock screen (§6.5 item 2). */
    override fun notifyRequest(account: String, service: String, hostLabel: String) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val generic = NotificationCompat.Builder(this, REQUESTS)
            .setSmallIcon(R.drawable.ic_stat_pocketpam)
            .setContentTitle("PocketPAM request")
            .build()
        val n = NotificationCompat.Builder(this, REQUESTS)
            .setSmallIcon(R.drawable.ic_stat_pocketpam)
            .setContentTitle("$service request for $account")
            .setContentText("On ${hostLabel.ifEmpty { "your computer" }}. Open PocketPAM to respond.")
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(generic)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .setTimeoutAfter(REQUEST_NOTIFICATION_MS)
            .build()
        try {
            NotificationManagerCompat.from(this).notify(REQUEST_ID, n)
        } catch (_: SecurityException) {
        }
    }

    override fun clearRequestNotification() {
        NotificationManagerCompat.from(this).cancel(REQUEST_ID)
    }

    override fun listeningChanged(listening: Boolean) {
        val intent = Intent(this, ListenerService::class.java)
        try {
            if (listening) ContextCompat.startForegroundService(this, intent) else stopService(intent)
        } catch (_: Exception) {
            // Android refuses a foreground service started from the background;
            // the listener still runs while the process lives.
        }
    }

    fun listenerNotification() = NotificationCompat.Builder(this, LISTENER)
        .setSmallIcon(R.drawable.ic_stat_pocketpam)
        .setContentTitle("PocketPAM")
        .setContentText("Ready for approval requests from your computer")
        .setOngoing(true)
        .setContentIntent(openApp())
        .build()

    companion object {
        const val REQUESTS = "requests"
        const val LISTENER = "listener"
        private const val REQUEST_ID = 1
        private const val REQUEST_NOTIFICATION_MS = 35_000L
    }
}
