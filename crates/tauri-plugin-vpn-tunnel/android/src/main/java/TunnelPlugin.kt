package dev.matswuuu.vpn.tunnel

import android.app.Activity
import android.net.VpnService
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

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
}

/**
 * The app's VPN: [prepare] asks the user to allow it, [start] establishes the TUN through
 * [TunnelService] and hands its fd to the caller (the app's Rust side, which feeds it to the
 * core), [stop] takes it down.
 */
@TauriPlugin
class TunnelPlugin(private val activity: Activity) : Plugin(activity) {
  private fun prepared(granted: Boolean) = JSObject().apply {
    put("granted", granted)
    put("nativeLibraryDir", activity.applicationInfo.nativeLibraryDir)
  }

  @Command
  fun prepare(invoke: Invoke) {
    val intent = VpnService.prepare(activity)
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
        invoke.reject(error ?: "could not set up the VPN")
      }
    }
    try {
      activity.startForegroundService(TunnelService.startIntent(activity, args))
    } catch (e: Exception) {
      TunnelService.onEstablished = null
      invoke.reject("could not start the VPN service: ${e.message}")
    }
  }

  @Command
  fun stop(invoke: Invoke) {
    TunnelService.stop(activity)
    invoke.resolve()
  }

  @Command
  fun status(invoke: Invoke) {
    invoke.resolve(JSObject().apply {
      put("state", if (TunnelService.running) "connected" else "disconnected")
    })
  }
}
