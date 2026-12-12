package io.sbeasy.android

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import io.sbeasy.android.core.CoreGraph
import io.sbeasy.android.core.SubscriptionReminder

internal object SubscriptionNotifications {
    const val OPEN_FEEDS = "io.sbeasy.android.action.OPEN_FEEDS"
    private const val CHANNEL = "subscription_reminders"
    private const val NOTIFICATION_ID = 51823

    fun check(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        val prefs = context.getSharedPreferences(CHANNEL, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val reminder = SubscriptionReminder.collect(CoreGraph.repository.subscriptions.value, now)
        if (reminder == null) {
            if (prefs.contains("fingerprint")) {
                prefs.edit { remove("fingerprint") }
                manager.cancel(NOTIFICATION_ID)
            }
            return
        }
        if (!reminder.shouldSend(now, prefs.getString("fingerprint", null), prefs.getLong("sent_at", 0L))) return
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) return
        if (!manager.areNotificationsEnabled()) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "订阅到期和流量", NotificationManager.IMPORTANCE_DEFAULT))
            if (manager.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE) return
        }
        val intent = Intent(context, MainActivity::class.java).setAction(OPEN_FEEDS)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        val open = PendingIntent.getActivity(context, NOTIFICATION_ID, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val message = listOfNotNull(
            if (reminder.expiring > 0) "${reminder.expiring} 个订阅已到期或将在 3 天内到期" else null,
            if (reminder.lowQuota > 0) "${reminder.lowQuota} 个订阅剩余流量不超过 10%" else null,
        ).joinToString(" · ")
        val notice = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_more)
            .setContentTitle("sb-easy 订阅提醒").setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(open).setAutoCancel(true).build()
        try {
            manager.notify(NOTIFICATION_ID, notice)
            prefs.edit {
                putString("fingerprint", reminder.fingerprint)
                putLong("sent_at", now)
            }
        } catch (_: SecurityException) {
            // Permission can be revoked between the check and posting.
        }
    }
}
