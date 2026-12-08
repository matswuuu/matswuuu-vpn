package dev.matswuuu.vpn.tunnel

import android.app.Activity
import android.app.Application
import android.content.Context
import android.net.VpnService
import android.os.Bundle
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.lang.ref.WeakReference

/** The tunnel to set up; the values here are the defaults for any field not given. */
@InvokeArg
class StartArgs {
  var session: String = "matswuuu-vpn"
  var mtu: Int = 1500
  var address4: String = "172.19.0.1"
  var prefix4: Int = 30
  var address6: String = "fdfe:dcba:9876::1"
  var prefix6: Int = 126
  /** Comma-separated. */
  var dns: String = "1.1.1.1"
  /** `ip/prefix` each; empty for all IPv4 and IPv6 traffic. */
  var routes: Array<String> = arrayOf()
  /** BCP 47 tag of the app's language; empty = the device's. */
  var locale: String = ""
}

/** What the home-screen widget shows ([VpnWidget.update]). */
@InvokeArg
class WidgetArgs {
  /** The VPN connected through last; empty for none yet. */
  var label: String = ""
  /** `off`, `connecting` or `on`. */
  var state: String = "off"
  /** What is happening now, while connecting; empty for the default text. */
  var detail: String = ""
  /** BCP 47 tag of the app's language; empty = the device's. */
  var locale: String = ""
}

/**
 * The app's VPN: [prepare] asks the user to allow it, [start] establishes the TUN through
 * [TunnelService] and hands its fd to the caller (the app's Rust side, which feeds it to the
 * core), [stop] takes it down.
 */
@TauriPlugin
class TunnelPlugin(activity: Activity) : Plugin(activity) {
  /**
   * Not the activity: the plugin outlives the one it was made with when the app is closed
   * while connected and opened again (the process stays, the activity doesn't).
   */
  private val context: Context = activity.applicationContext

  /** The app's activity while it is in the foreground (any of them, like the plugin). */
  @Volatile
  private var resumed: WeakReference<Activity>? = null

  init {
    activity.application.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
      override fun onActivityResumed(a: Activity) {
        resumed = WeakReference(a)
      }

      override fun onActivityPaused(a: Activity) {
        if (resumed?.get() === a) resumed = null
      }

      override fun onActivityCreated(a: Activity, state: Bundle?) {}
      override fun onActivityStarted(a: Activity) {}
      override fun onActivityStopped(a: Activity) {}
      override fun onActivitySaveInstanceState(a: Activity, state: Bundle) {}
      override fun onActivityDestroyed(a: Activity) {}
    })
    // The plugin may be made once its activity is resumed already, which the callback missed.
    resumed = WeakReference(activity)
  }

  private fun prepared(granted: Boolean) = JSObject().apply {
    put("granted", granted)
    put("nativeLibraryDir", context.applicationInfo.nativeLibraryDir)
  }

  @Command
  fun prepare(invoke: Invoke) {
    val intent = VpnService.prepare(context)
    if (intent == null) {
      invoke.resolve(prepared(true))
    } else {
      startActivityForResult(invoke, intent, "vpnConsent")
    }
  }

  @ActivityCallback
  fun vpnConsent(invoke: Invoke, result: ActivityResult) {
    invoke.resolve(prepared(result.resultCode == Activity.RESULT_OK))
  }

  @Command
  fun start(invoke: Invoke) {
    val args = invoke.parseArgs(StartArgs::class.java)
    TunnelService.onEstablished = { fd, error ->
      if (fd != null) {
        invoke.resolve(JSObject().apply { put("fd", fd) })
      } else {
        invoke.reject(error ?: context.localizedFor(args.locale).getString(R.string.vpn_setup_failed_plain))
      }
    }
    try {
      context.startForegroundService(TunnelService.startIntent(context, args))
    } catch (e: Exception) {
      TunnelService.onEstablished = null
      invoke.reject(context.localizedFor(args.locale).getString(R.string.vpn_start_failed, e.message))
    }
  }

  @Command
  fun stop(invoke: Invoke) {
    TunnelService.stop(context)
    invoke.resolve()
  }

  @Command
  fun status(invoke: Invoke) {
    invoke.resolve(JSObject().apply {
      put("state", if (TunnelService.running) "connected" else "disconnected")
    })
  }

  @Command
  fun updateWidget(invoke: Invoke) {
    val args = invoke.parseArgs(WidgetArgs::class.java)
    VpnWidget.update(context, args.label, args.state, args.detail, args.locale)
    invoke.resolve()
  }

  /** Back to where the user came from, if the app is still in the foreground. */
  @Command
  fun moveToBack(invoke: Invoke) {
    resumed?.get()?.let { it.runOnUiThread { it.moveTaskToBack(true) } }
    invoke.resolve()
  }
}
