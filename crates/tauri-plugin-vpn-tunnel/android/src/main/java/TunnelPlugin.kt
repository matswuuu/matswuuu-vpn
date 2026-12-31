package dev.matswuuu.vpn.tunnel

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.lang.ref.WeakReference

/**
 * The tunnel to set up ([TunnelBridge]'s `start`); the values here are the defaults for any
 * field not given.
 */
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
  /**
   * Leave this app's own traffic (and its child processes') out of the VPN. Off: the core's
   * sockets to the server are protected instead ([TunnelBridge]'s `protect`).
   */
  var excludeSelf: Boolean = true
}

/** What the VPN's notification shows while connected ([TunnelService.showStats]). */
class NotificationArgs {
  /** What the VPN connects through. */
  var server: String = ""
  /** How: `VLESS · REALITY · TCP`. */
  var protocol: String = ""
  /** Bytes received and sent since connecting. */
  var rx: Long = 0
  var tx: Long = 0
  /** Bytes per second received and sent lately. */
  var rxSpeed: Long = 0
  var txSpeed: Long = 0
  /** Unix time of connecting, in seconds. */
  var since: Long = 0
  /** BCP 47 tag of the app's language; empty = the device's. */
  var locale: String = ""
  /** Show all the above; otherwise only that the VPN is connected, through [server]. */
  var details: Boolean = true
}

/** Where taps on the widget go while the app runs ([VpnWidget.watch]). */
@InvokeArg
class WatchWidgetArgs {
  lateinit var channel: Channel
}

/** A new version of the app to install ([UpdateInstaller]). */
@InvokeArg
class InstallArgs {
  /** The downloaded APK. */
  var path: String = ""
  /** BCP 47 tag of the app's language; empty = the device's. */
  var locale: String = ""
}

/**
 * The app's VPN: [prepare] asks the user to allow it. Starting it, stopping it and the rest
 * need no activity, and go through [TunnelBridge] (the plugin's calls fail once the app's
 * activity is gone, while the VPN runs on).
 */
@TauriPlugin(
  permissions = [
    // Android 13+: without it the VPN's notification (its speed and traffic) isn't shown.
    Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = "notifications"),
  ]
)
class TunnelPlugin(activity: Activity) : Plugin(activity) {
  companion object {
    private const val PREFS = "vpn_tunnel"
    private const val ASKED_NOTIFICATIONS = "askedNotifications"

    /** Whether showing the notification was asked for already ([prepare]). */
    fun askedNotifications(context: Context): Boolean =
      context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ASKED_NOTIFICATIONS, false)
  }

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

  /**
   * Ask for the VPN (and, the first time on Android 13+, for showing its notification): the
   * notification is asked for once, while the app is in the foreground, and connecting goes
   * on whatever the answer.
   */
  @Command
  fun prepare(invoke: Invoke) {
    if (askNotifications()) {
      context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putBoolean(ASKED_NOTIFICATIONS, true)
        .apply()
      requestPermissionForAlias("notifications", invoke, "notificationsAnswered")
    } else {
      prepareVpn(invoke)
    }
  }

  @PermissionCallback
  fun notificationsAnswered(invoke: Invoke) {
    prepareVpn(invoke)
  }

  private fun askNotifications(): Boolean =
    resumed?.get() != null && TunnelBridge.wouldAskNotifications(context)

  private fun prepareVpn(invoke: Invoke) {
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
  fun watchWidget(invoke: Invoke) {
    val args = invoke.parseArgs(WatchWidgetArgs::class.java)
    VpnWidget.watch(args.channel)
    invoke.resolve()
  }

  /**
   * Install a new version of the app: the system asks the user, then replaces the app. The first
   * time, the user allows the app to install apps in the settings this opens first.
   */
  @Command
  fun installApk(invoke: Invoke) {
    if (context.packageManager.canRequestPackageInstalls()) {
      installNow(invoke)
    } else {
      val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
      startActivityForResult(invoke, intent, "installPermission")
    }
  }

  /** Back from the settings (they always report "canceled"): installs if now allowed. */
  @ActivityCallback
  fun installPermission(invoke: Invoke, @Suppress("UNUSED_PARAMETER") result: ActivityResult) {
    if (context.packageManager.canRequestPackageInstalls()) {
      installNow(invoke)
    } else {
      val args = invoke.parseArgs(InstallArgs::class.java)
      invoke.reject(context.localizedFor(args.locale).getString(R.string.update_not_allowed))
    }
  }

  private fun installNow(invoke: Invoke) {
    val args = invoke.parseArgs(InstallArgs::class.java)
    // Copying the APK into the session takes a while.
    Thread {
      try {
        UpdateInstaller.install(context, File(args.path))
        invoke.resolve()
      } catch (e: Exception) {
        invoke.reject(e.message ?: e.toString())
      }
    }.start()
  }

  /** Back to where the user came from, if the app is still in the foreground. */
  @Command
  fun moveToBack(invoke: Invoke) {
    resumed?.get()?.let { it.runOnUiThread { it.moveTaskToBack(true) } }
    invoke.resolve()
  }
}
