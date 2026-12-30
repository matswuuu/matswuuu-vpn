package dev.matswuuu.vpn.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.text.format.Formatter

/**
 * Establishes the VPN's TUN: all traffic, IPv4 and IPv6 (or the routes given). Unless
 * [StartArgs.excludeSelf] is off, this app's own is left out (the core the app runs is a
 * child process of it, so it reaches the server directly); otherwise the core's sockets to
 * the server must be [protect]ed ([TunnelPlugin.protect]). The fd is detached and handed
 * over; whoever got it closes it, which ends the VPN.
 *
 * Its notification stays while the VPN is up: once connected it shows what the VPN connects
 * through, the protocol, the speed and the traffic since connecting ([showStats]; or only that
 * it is connected, with the details turned off in the app's settings), with a Disconnect button
 * ([NotificationActions]), and comes back when swiped away ([NotificationDismissed]).
 */
class TunnelService : VpnService() {
  companion object {
    const val ACTION_START = "dev.matswuuu.vpn.tunnel.START"
    const val ACTION_STOP = "dev.matswuuu.vpn.tunnel.STOP"
    /** The notification channel of the VPN's notifications. */
    const val CHANNEL = "vpn"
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

    /** Show [args] in the notification, while the VPN is up. */
    fun showStats(args: NotificationArgs) {
      instance?.stats(args)
    }

    /** The notification was swiped away: bring it back, while the VPN is up. */
    fun repost() {
      instance?.post()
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

  /** Guards [running] against a notification posted as the service goes ([shutDown]). */
  private val lock = Any()

  /** What the notification showed last, to bring it back, and to post only changes. */
  private var shown: Notification? = null
  private var shownText: String? = null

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
    // Another VPN took over, or the user turned it off in the system settings. The TUN is
    // only reset, not closed, so its owner doesn't notice: it finds out from [running] (the
    // status command) and closes it; this ends the service.
    shutDown()
  }

  override fun onDestroy() {
    running = false
    if (instance === this) instance = null
    super.onDestroy()
  }

  private fun shutDown() {
    synchronized(lock) {
      running = false
      stopForeground(STOP_FOREGROUND_REMOVE)
      shown = null
      shownText = null
    }
    stopSelf()
  }

  /** The notification's common parts: ongoing, opens the app, comes back when dismissed. */
  private fun builder(): Notification.Builder {
    val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
      PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE)
    }
    val dismissed = PendingIntent.getBroadcast(
      this,
      0,
      Intent(this, NotificationDismissed::class.java),
      PendingIntent.FLAG_IMMUTABLE,
    )
    val builder = Notification.Builder(this, CHANNEL)
      .setSmallIcon(applicationInfo.icon)
      .setContentIntent(open)
      .setDeleteIntent(dismissed)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setCategory(Notification.CATEGORY_SERVICE)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
    }
    return builder
  }

  /**
   * The notification for [args]: the server, the protocol, the speed and the traffic; or, without
   * [NotificationArgs.details], only that it is connected, through the server.
   */
  private fun stats(args: NotificationArgs) {
    if (!args.details) {
      plain(args)
      return
    }
    // Nobody sees it with the screen off; the first update after it is on shows the latest.
    if (!getSystemService(PowerManager::class.java).isInteractive) return
    val s = localizedFor(args.locale)
    fun size(bytes: Long) = Formatter.formatShortFileSize(s, bytes)
    val speed = s.getString(R.string.vpn_speed, size(args.rxSpeed), size(args.txSpeed))
    val total = size(args.rx + args.tx)
    val text = s.getString(R.string.vpn_summary, speed, total)
    val details = listOf(
      s.getString(R.string.vpn_protocol, args.protocol),
      s.getString(R.string.vpn_speed_line, speed),
      s.getString(R.string.vpn_traffic, total, size(args.rx), size(args.tx)),
    ).joinToString("\n")
    val key = listOf(args.server, args.protocol, text, details, args.since).joinToString("\u0000")
    show(key) {
      builder()
        .setContentTitle(args.server)
        .setContentText(text)
        .setSubText(args.protocol)
        .setStyle(Notification.BigTextStyle().bigText(details))
        .setWhen(args.since * 1000)
        .setShowWhen(true)
        .setUsesChronometer(true)
        .addAction(NotificationActions.action(this, s.getString(R.string.vpn_disconnect)))
        .build()
    }
  }

  /** Only that it is connected, through [NotificationArgs.server], and the Disconnect button. */
  private fun plain(args: NotificationArgs) {
    val s = localizedFor(args.locale)
    show(listOf("plain", args.server, args.locale).joinToString("\u0000")) {
      builder()
        .setContentTitle(s.getString(R.string.vpn_connected))
        .setContentText(args.server)
        .addAction(NotificationActions.action(this, s.getString(R.string.vpn_disconnect)))
        .build()
    }
  }

  /** Post what [make] builds, while the VPN is up and unless [key] says it is shown already. */
  private inline fun show(key: String, make: () -> Notification) {
    synchronized(lock) {
      if (!running || key == shownText) return
      val notification = make()
      shown = notification
      shownText = key
      getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification)
    }
  }

  /** Post the notification shown last again, while the VPN is up. */
  private fun post() {
    synchronized(lock) {
      val notification = shown ?: return
      if (!running) return
      getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification)
    }
  }

  private fun goForeground(session: String, localeTag: String) {
    val s = localizedFor(localeTag)
    val manager = getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(
      NotificationChannel(CHANNEL, s.getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
    )
    val notification = builder()
      .setContentTitle(s.getString(R.string.vpn_connected))
      .setContentText(session)
      .build()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
    } else {
      startForeground(NOTIFICATION, notification)
    }
  }
}

/**
 * The VPN's notification was swiped away (Android 14+ lets the user do that with ongoing
 * ones): it comes back while the VPN is up.
 */
class NotificationDismissed : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent) {
    TunnelService.repost()
  }
}
