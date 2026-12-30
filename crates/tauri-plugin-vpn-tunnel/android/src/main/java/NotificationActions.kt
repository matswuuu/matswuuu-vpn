package dev.matswuuu.vpn.tunnel

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.SystemClock

/**
 * The buttons of the VPN's notification: Disconnect while connected, and Connect on the
 * notification left after disconnecting with that button. Both go the way a tap on the
 * widget goes ([WidgetTapActivity]): silently to the running app, or else opening it.
 */
object NotificationActions {
  private const val EXTRA_FROM_NOTIFICATION = "fromNotification"

  /** The notification left after disconnecting with the button (the VPN's own is 1). */
  private const val DISCONNECTED = 2

  /** How long after the Disconnect button the VPN going off counts as its doing. */
  private const val OFFER_MS = 30_000L

  /**
   * When the Disconnect button was tapped ([SystemClock.elapsedRealtime]), or 0: once off,
   * offer to connect again.
   */
  @Volatile
  private var disconnectTapped = 0L

  /** The button: [title] (Disconnect or Connect), toggling the VPN like the widget. */
  fun action(context: Context, title: String): Notification.Action {
    val tap = PendingIntent.getActivity(
      context,
      2,
      Intent(context, WidgetTapActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        .putExtra(EXTRA_FROM_NOTIFICATION, true),
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
    return Notification.Action.Builder(Icon.createWithResource(context, R.drawable.vpn_tile_icon), title, tap)
      .build()
  }

  /** A tap that reached [WidgetTapActivity] with [intent], the VPN being in [state]. */
  fun tapped(intent: Intent, state: String) {
    if (intent.getBooleanExtra(EXTRA_FROM_NOTIFICATION, false) && state == "on") {
      disconnectTapped = SystemClock.elapsedRealtime()
    }
  }

  /**
   * The VPN is now in [state] ([VpnWidget.update]): off after the Disconnect button, a
   * notification offers to connect through [label] again; connecting takes it away.
   */
  fun stateChanged(context: Context, label: String, state: String, locale: String) {
    val manager = context.getSystemService(NotificationManager::class.java)
    if (state != "off") {
      // Connecting again (or disconnecting, after the button: the offer waits for off).
      manager.cancel(DISCONNECTED)
      return
    }
    val tapped = disconnectTapped
    disconnectTapped = 0L
    if (tapped == 0L || SystemClock.elapsedRealtime() - tapped > OFFER_MS || label.isEmpty()) return
    val s = context.localizedFor(locale)
    val open = context.packageManager.getLaunchIntentForPackage(context.packageName)?.let {
      PendingIntent.getActivity(context, 0, it, PendingIntent.FLAG_IMMUTABLE)
    }
    val notification = Notification.Builder(context, TunnelService.CHANNEL)
      .setSmallIcon(context.applicationInfo.icon)
      .setContentTitle(s.getString(R.string.tile_off))
      .setContentText(label)
      .setContentIntent(open)
      .setAutoCancel(true)
      .setOnlyAlertOnce(true)
      .addAction(action(context, s.getString(R.string.vpn_connect)))
      .build()
    manager.notify(DISCONNECTED, notification)
  }
}
