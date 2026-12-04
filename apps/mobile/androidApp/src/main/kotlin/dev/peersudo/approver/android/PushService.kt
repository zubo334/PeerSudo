package dev.peersudo.approver.android

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Log
import com.google.firebase.Firebase
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.google.firebase.messaging.messaging
import dev.peersudo.approver.AndroidKeystore
import dev.peersudo.approver.AppSettings
import dev.peersudo.approver.Push
import dev.peersudo.approver.registerPush
import kotlinx.coroutines.runBlocking

/**
 * FCM is only a hint to open the app (spec 14): the message carries no request
 * content, and the app fetches and verifies everything from the relay itself.
 */
class PushService : FirebaseMessagingService() {
    override fun onRegistered(token: String) {
        AppSettings().pushToken = token
        registerWithRelay()
    }

    override fun onMessageReceived(message: RemoteMessage) {
        if (message.data["type"] == "pending_requests_changed") showPendingNotification(this)
    }
}

class FcmPush : Push {
    /** False when the build has no Firebase project (no google-services.json). */
    override fun refresh(): Boolean = try {
        Firebase.messaging.register().addOnFailureListener { Log.w("PeerSudo", "FCM registration failed", it) }
        Thread { registerWithRelay() }.start()
        true
    } catch (e: IllegalStateException) {
        false
    }
}

/** Blocking; call off the main thread. */
private fun registerWithRelay() {
    if (!AndroidKeystore.exists()) return
    runCatching { runBlocking { registerPush(AppSettings(), AndroidKeystore.publicKey()) } }
        .onFailure { Log.w("PeerSudo", "push token registration failed", it) }
}

private fun showPendingNotification(context: Context) {
    if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
    val manager = context.getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(NotificationChannel("requests", "承認待ちの要求", NotificationManager.IMPORTANCE_HIGH))
    val open = PendingIntent.getActivity(
        context,
        0,
        Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE,
    )
    val notification = Notification.Builder(context, "requests")
        .setSmallIcon(android.R.drawable.ic_lock_lock)
        .setContentTitle("PeerSudo")
        .setContentText("承認待ちの要求があります。アプリで内容を確認してください。")
        .setContentIntent(open)
        .setAutoCancel(true)
        .build()
    manager.notify(1, notification)
}
