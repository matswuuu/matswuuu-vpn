package dev.matswuuu.vpn.tunnel

import android.app.Activity
import android.os.Bundle

/**
 * Where a tap on the home-screen widget (or a button of the VPN's notification) goes: an activity that shows nothing (a widget can
 * only start activities from the background, and this one may need to open the app). It hands
 * the tap to the running app ([VpnWidget.toggleSilently]), or else opens the app with
 * [VpnWidget.TOGGLE_URL], and is gone at once. Its own task, so the app's isn't brought up.
 */
class WidgetTapActivity : Activity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    if (savedInstanceState == null) {
      NotificationActions.tapped(intent, VpnWidget.current(this).state)
      if (!VpnWidget.toggleSilently(this)) {
        VpnWidget.toggleLaunch(this)?.let { startActivity(it) }
      }
    }
    finish()
  }
}
