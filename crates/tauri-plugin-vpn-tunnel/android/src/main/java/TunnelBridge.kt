package dev.matswuuu.vpn.tunnel

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The commands the app's Rust side needs while the app has no activity, called straight over
 * JNI with the application's context ([call]).
 *
 * Tauri's plugin calls go through the app's activity, and once it is closed (swiped away
 * from the recents screen, or backed out of) there is none: every call fails. The process
 * lives on with the VPN in the foreground, and the connection must keep working: protecting
 * AmneziaWG's new sockets, noticing the VPN taken away, the notification, the widget, and
 * disconnecting or connecting again from the notification, the widget or the tile.
 *
 * Called from the Rust side's worker threads, never the main one: [start] waits for the
 * service.
 */
object TunnelBridge {
  /** How long [start] waits for the service to establish the TUN. */
  private const val START_TIMEOUT_S = 30L

  /** A command's failure, its message for the user. */
  private class Failure(message: String) : Exception(message)

  /**
   * Run [command] with [args] (JSON); returns `{"ok": result}`, or `{"error": message}`.
   */
  @JvmStatic
  fun call(context: Context, command: String, args: String): String {
    val app = context.applicationContext ?: context
    val reply = JSONObject()
    try {
      // No arguments come as `null` (Rust's `()`), or nothing at all.
      val json = if (args.isBlank() || args.trim() == "null") JSONObject() else JSONObject(args)
      reply.put("ok", run(app, command, json))
    } catch (e: Failure) {
      reply.put("error", e.message)
    } catch (e: Exception) {
      reply.put("error", "$command: $e")
    }
    return reply.toString()
  }

  private fun run(context: Context, command: String, args: JSONObject): Any = when (command) {
    "prepare" -> prepare(context)
    "start" -> start(context, startArgs(args))
    "stop" -> {
      TunnelService.stop(context)
      JSONObject.NULL
    }
    "status" -> JSONObject().put("state", if (TunnelService.running) "connected" else "disconnected")
    "protect" -> JSONObject().put("protected", protect(args.optJSONArray("fds")))
    "updateNotification" -> {
      TunnelService.showStats(notificationArgs(args))
      JSONObject.NULL
    }
    "updateWidget" -> {
      VpnWidget.update(
        context,
        args.optString("label"),
        args.optString("state", "off"),
        args.optString("detail"),
        args.optString("locale"),
      )
      JSONObject.NULL
    }
    else -> throw Failure("unknown command $command")
  }

  /**
   * Whether the VPN is allowed already (`granted`), and whether the plugin's `prepare` would
   * ask for showing the notification first (`ask`): neither needs the app's activity.
   */
  private fun prepare(context: Context): JSONObject = JSONObject()
    .put("granted", VpnService.prepare(context) == null)
    .put("ask", wouldAskNotifications(context))
    .put("nativeLibraryDir", context.applicationInfo.nativeLibraryDir)

  /** [TunnelPlugin.prepare] asks for the notification permission once, on Android 13+. */
  fun wouldAskNotifications(context: Context): Boolean =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
      context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
      !TunnelPlugin.askedNotifications(context)

  /** Start [TunnelService] for [args], and wait for its TUN: `{"fd": n}`. */
  private fun start(context: Context, args: StartArgs): JSONObject {
    val strings = context.localizedFor(args.locale)
    val done = CountDownLatch(1)
    // Set by whichever comes first: the service's answer, or giving up on it.
    val settled = AtomicBoolean(false)
    var fd: Int? = null
    var error: String? = null
    TunnelService.onEstablished = { established, why ->
      if (settled.compareAndSet(false, true)) {
        fd = established
        error = why
        done.countDown()
      } else {
        // Too late: nobody owns this TUN, so it goes, and with it the VPN.
        established?.let { ParcelFileDescriptor.adoptFd(it).close() }
        TunnelService.stop(context)
      }
    }
    try {
      context.startForegroundService(TunnelService.startIntent(context, args))
    } catch (e: Exception) {
      TunnelService.onEstablished = null
      throw Failure(strings.getString(R.string.vpn_start_failed, e.message))
    }
    if (!done.await(START_TIMEOUT_S, TimeUnit.SECONDS)) {
      if (settled.compareAndSet(false, true)) {
        // A service starting later finds no callback, and stops.
        TunnelService.onEstablished = null
        TunnelService.stop(context)
        throw Failure(strings.getString(R.string.vpn_start_timeout, START_TIMEOUT_S.toInt()))
      }
      // The answer came just now.
      done.await()
    }
    val established = fd
      ?: throw Failure(error ?: strings.getString(R.string.vpn_setup_failed_plain))
    return JSONObject().put("fd", established)
  }

  /** Keep the sockets [fds] out of the VPN: false without one, or if any was refused. */
  private fun protect(fds: JSONArray?): Boolean {
    val service = TunnelService.instance ?: return false
    if (fds == null || fds.length() == 0) return false
    return (0 until fds.length()).all {
      val fd = fds.getInt(it)
      fd >= 0 && service.protect(fd)
    }
  }

  private fun startArgs(json: JSONObject) = StartArgs().apply {
    session = json.optString("session", session)
    mtu = json.optInt("mtu", mtu)
    address4 = json.optString("address4", address4)
    prefix4 = json.optInt("prefix4", prefix4)
    address6 = json.optString("address6", address6)
    prefix6 = json.optInt("prefix6", prefix6)
    dns = json.optString("dns", dns)
    json.optJSONArray("routes")?.let { list ->
      routes = Array(list.length()) { list.getString(it) }
    }
    locale = json.optString("locale", locale)
    excludeSelf = json.optBoolean("excludeSelf", excludeSelf)
  }

  private fun notificationArgs(json: JSONObject) = NotificationArgs().apply {
    server = json.optString("server")
    protocol = json.optString("protocol")
    rx = json.optLong("rx")
    tx = json.optLong("tx")
    rxSpeed = json.optLong("rxSpeed")
    txSpeed = json.optLong("txSpeed")
    since = json.optLong("since")
    locale = json.optString("locale")
    details = json.optBoolean("details", true)
  }
}
