package dev.matswuuu.vpn.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build

/**
 * Establishes the VPN's TUN: all traffic, IPv4 and IPv6 (or the routes given). Unless
 * [StartArgs.excludeSelf] is off, this app's own is left out (the core the app runs is a
 * child process of it, so it reaches the server directly); otherwise the core's sockets to
 * the server must be [protect]ed ([TunnelPlugin.protect]). The fd is detached and handed
 * over; whoever got it closes it, which ends the VPN.
 */
class TunnelService : VpnService() {
  companion object {
    const val ACTION_START = "dev.matswuuu.vpn.tunnel.START"
    const val ACTION_STOP = "dev.matswuuu.vpn.tunnel.STOP"
    private const val CHANNEL = "vpn"
    private const val NOTIFICATION = 1

    // The extras of ACTION_START: the fields of StartArgs.
    private const val EXTRA_SESSION = "session"
    private const val EXTRA_MTU = "mtu"
    private const val EXTRA_ADDRESS4 = "address4"
    private const val EXTRA_PREFIX4 = "prefix4"
    private const val EXTRA_ADDRESS6 = "address6"
    private const val EXTRA_PREFIX6 = "prefix6"
    private const val EXTRA_DNS = "dns"
    private const val EXTRA_ROUTES = "routes"
    private const val EXTRA_LOCALE = "locale"
    private const val EXTRA_EXCLUDE_SELF = "excludeSelf"

    /** The service while it runs: [protect] needs it. */
    @Volatile
    var instance: TunnelService? = null
      private set

    /** Called once with the TUN's fd, or why there is none. */
    @Volatile
    var onEstablished: ((Int?, String?) -> Unit)? = null

    @Volatile
    var running = false
      private set

    /** The intent that starts the tunnel [args] describes. */
    fun startIntent(context: Context, args: StartArgs): Intent =
      Intent(context, TunnelService::class.java)
        .setAction(ACTION_START)
        .putExtra(EXTRA_SESSION, args.session)
        .putExtra(EXTRA_MTU, args.mtu)
        .putExtra(EXTRA_ADDRESS4, args.address4)
        .putExtra(EXTRA_PREFIX4, args.prefix4)
        .putExtra(EXTRA_ADDRESS6, args.address6)
        .putExtra(EXTRA_PREFIX6, args.prefix6)
        .putExtra(EXTRA_DNS, args.dns)
        .putExtra(EXTRA_ROUTES, args.routes)
        .putExtra(EXTRA_LOCALE, args.locale)
        .putExtra(EXTRA_EXCLUDE_SELF, args.excludeSelf)

    /** The [StartArgs] [startIntent] put in [intent], with StartArgs' defaults for missing ones. */
    private fun startArgs(intent: Intent) = StartArgs().apply {
      session = intent.getStringExtra(EXTRA_SESSION) ?: session
      mtu = intent.getIntExtra(EXTRA_MTU, mtu)
      address4 = intent.getStringExtra(EXTRA_ADDRESS4) ?: address4
      prefix4 = intent.getIntExtra(EXTRA_PREFIX4, prefix4)
      address6 = intent.getStringExtra(EXTRA_ADDRESS6) ?: address6
      prefix6 = intent.getIntExtra(EXTRA_PREFIX6, prefix6)
      dns = intent.getStringExtra(EXTRA_DNS) ?: dns
      routes = intent.getStringArrayExtra(EXTRA_ROUTES) ?: routes
      locale = intent.getStringExtra(EXTRA_LOCALE) ?: locale
      excludeSelf = intent.getBooleanExtra(EXTRA_EXCLUDE_SELF, excludeSelf)
    }

    /** `ip/prefix` (or a bare `ip`, a host route) as address and prefix length. */
    private fun cidr(s: String): Pair<String, Int> {
      val parts = s.trim().split('/', limit = 2)
      val prefix = parts.getOrNull(1)?.toInt() ?: if (parts[0].contains(':')) 128 else 32
      return parts[0] to prefix
    }

    fun stop(context: Context) {
      if (!running) return
      try {
        context.startService(Intent(context, TunnelService::class.java).setAction(ACTION_STOP))
      } catch (_: Exception) {
        // Not running any more.
      }
    }
  }

  override fun onCreate() {
    super.onCreate()
    instance = this
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      shutDown()
      return START_NOT_STICKY
    }
    // Started for a tunnel: a foreground service from here on, as Android requires.
    val args = intent?.let { startArgs(it) } ?: StartArgs()
    goForeground(args.session, args.locale)
    val callback = onEstablished
    onEstablished = null
    if (intent?.action != ACTION_START || callback == null) {
      // Restarted by the system without the app asking: there's no core to feed.
      shutDown()
      return START_NOT_STICKY
    }
    try {
      val builder = Builder()
        .setSession(args.session)
        .setMtu(args.mtu)
        .setBlocking(false)
      if (args.excludeSelf) builder.addDisallowedApplication(packageName)
      if (args.address4.isNotBlank()) builder.addAddress(args.address4, args.prefix4)
      if (args.address6.isNotBlank()) builder.addAddress(args.address6, args.prefix6)
      if (args.routes.isEmpty()) {
        builder.addRoute("0.0.0.0", 0).addRoute("::", 0)
      } else {
        for (route in args.routes) {
          val (address, prefix) = cidr(route)
          builder.addRoute(address, prefix)
        }
      }
      for (dns in args.dns.split(',').map { it.trim() }.filter { it.isNotEmpty() }) {
        builder.addDnsServer(dns)
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        builder.setMetered(false)
      }
      val tun =
        builder.establish()
          ?: throw IllegalStateException(localizedFor(args.locale).getString(R.string.vpn_not_allowed))
      running = true
      callback(tun.detachFd(), null)
    } catch (e: Exception) {
      shutDown()
      callback(null, localizedFor(args.locale).getString(R.string.vpn_setup_failed, e.message))
    }
    return START_NOT_STICKY
  }

  override fun onRevoke() {
    // Another VPN took over, or the user turned it off in the system settings. Closing the
    // TUN (done by its owner when the core loses it) ends the VPN; this ends the service.
    shutDown()
  }

  override fun onDestroy() {
    running = false
    if (instance === this) instance = null
    super.onDestroy()
  }

  private fun shutDown() {
    running = false
    stopForeground(STOP_FOREGROUND_REMOVE)
    stopSelf()
  }

  private fun goForeground(session: String, localeTag: String) {
    val s = localizedFor(localeTag)
    val manager = getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(
      NotificationChannel(CHANNEL, s.getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
    )
    val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
      PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
    }
    val notification = Notification.Builder(this, CHANNEL)
      .setSmallIcon(applicationInfo.icon)
      .setContentTitle(s.getString(R.string.vpn_connected))
      .setContentText(session)
      .setContentIntent(open)
      .setOngoing(true)
      .build()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
    } else {
      startForeground(NOTIFICATION, notification)
    }
  }
}
