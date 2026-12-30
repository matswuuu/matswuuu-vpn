package dev.matswuuu.vpn.tunnel

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.widget.RemoteViews
import app.tauri.plugin.Channel
import app.tauri.plugin.JSObject
import java.util.UUID

/**
 * The home-screen widget: the VPN the app connected through last and whether it is on. A tap
 * connects through that VPN again (or disconnects), and the app's Rust side reports every
 * change back through [update].
 *
 * While the app runs, the tap reaches the Rust side silently through the channel it
 * [watch]es with ([WidgetTapActivity], which shows nothing). Otherwise it opens the app with
 * [TOGGLE_URL], which goes back to the background once done.
 *
 * The app's activity is exported (it is the launcher's), so any app could send it the link:
 * [deepLink] lets it through only from a tap on the widget, which carries a secret token.
 */
class VpnWidget : AppWidgetProvider() {
  companion object {
    /** What the Rust side acts on. */
    const val TOGGLE_URL = "matswuuu-vpn://widget/toggle"
    private const val SCHEME = "matswuuu-vpn"
    private const val ACTION_TOGGLE = "dev.matswuuu.vpn.widget.TOGGLE"
    private const val EXTRA_TOKEN = "token"

    private const val PREFS = "vpn_widget"
    private const val KEY_LABEL = "label"
    private const val KEY_LOCALE = "locale"
    private const val KEY_TOKEN = "token"

    /**
     * `off`, `connecting` or `on`. Not saved: the connection lives in the app's process, so
     * a new process (the widget updated after the old one died) has none.
     */
    @Volatile
    private var state = "off"

    /**
     * What is happening now, while connecting; why the last connection failed, while off;
     * empty for the default text. Not saved either.
     */
    @Volatile
    private var detail = ""

    /** Where taps go while the app's Rust side runs ([watch]); gone with the process. */
    @Volatile
    private var taps: Channel? = null

    /** From the app's Rust side, once set up: send taps to [channel] from now on. */
    fun watch(channel: Channel) {
      taps = channel
    }

    /**
     * Hand a tap to the running app without showing it. False when it has to be opened
     * instead: it isn't running, there is nothing to connect through yet (it is opened to
     * choose), or the VPN needs the user's consent again (another VPN app took it over).
     */
    fun toggleSilently(context: Context): Boolean {
      val channel = taps ?: return false
      if (prefs(context).getString(KEY_LABEL, null).isNullOrEmpty()) return false
      if (state == "off" && VpnService.prepare(context) != null) return false
      return try {
        channel.send(JSObject())
        true
      } catch (_: Exception) {
        false
      }
    }

    /**
     * From the app's Rust side: the VPN's [label] (empty for none yet), its [state] and
     * [detail], and the app's language.
     */
    fun update(context: Context, label: String, state: String, detail: String, locale: String) {
      this.state = state
      this.detail = detail
      prefs(context).edit().putString(KEY_LABEL, label).putString(KEY_LOCALE, locale).apply()
      render(context)
      VpnTile.refresh(context)
      NotificationActions.stateChanged(context, label, state, locale)
    }

    /** What the widget (and [VpnTile]) shows now. */
    class Current(val label: String, val state: String, val detail: String, val locale: String)

    fun current(context: Context): Current {
      val prefs = prefs(context)
      return Current(
        prefs.getString(KEY_LABEL, null).orEmpty(),
        state,
        detail,
        prefs.getString(KEY_LOCALE, null).orEmpty(),
      )
    }

    /** Opens the app's launcher activity with [ACTION_TOGGLE]: a tap that can't be silent. */
    fun toggleIntent(context: Context): PendingIntent? {
      val intent = toggleLaunch(context) ?: return null
      return PendingIntent.getActivity(
        context,
        0,
        intent,
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
      )
    }

    /** [toggleIntent]'s intent itself. */
    fun toggleLaunch(context: Context): Intent? {
      val launch = context.packageManager.getLaunchIntentForPackage(context.packageName) ?: return null
      return Intent(ACTION_TOGGLE)
        .setComponent(launch.component)
        .putExtra(EXTRA_TOKEN, token(context))
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    /**
     * The intent the app's activity should handle instead of [intent]: a tap on the widget
     * becomes [TOGGLE_URL]; anything else using the widget's action or the link becomes a
     * plain launch. [fresh] is false when the activity is recreated, which hands it its old
     * intent again: the tap was handled already.
     */
    fun deepLink(context: Context, intent: Intent, fresh: Boolean): Intent {
      val fromWidget = intent.action == ACTION_TOGGLE
      if (!fromWidget && intent.data?.scheme != SCHEME) return intent
      val trusted =
        fromWidget &&
          fresh &&
          intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0 &&
          intent.getStringExtra(EXTRA_TOKEN) == token(context)
      return Intent(intent).apply {
        removeExtra(EXTRA_TOKEN)
        if (trusted) {
          action = Intent.ACTION_VIEW
          data = Uri.parse(TOGGLE_URL)
        } else {
          action = Intent.ACTION_MAIN
          data = null
        }
      }
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The secret a tap on the widget proves itself with, made on first use. */
    private fun token(context: Context): String {
      val prefs = prefs(context)
      return prefs.getString(KEY_TOKEN, null)
        ?: UUID.randomUUID().toString().also { prefs.edit().putString(KEY_TOKEN, it).apply() }
    }

    private fun render(context: Context) {
      val manager = AppWidgetManager.getInstance(context)
      val ids = manager.getAppWidgetIds(ComponentName(context, VpnWidget::class.java))
      if (ids.isNotEmpty()) manager.updateAppWidget(ids, views(context))
    }

    private fun views(context: Context): RemoteViews {
      val prefs = prefs(context)
      val label = prefs.getString(KEY_LABEL, null).orEmpty()
      val s = context.localizedFor(prefs.getString(KEY_LOCALE, null).orEmpty())
      val (status, button) =
        when {
          state == "on" -> s.getString(R.string.vpn_connected) to R.drawable.vpn_widget_button_on
          state == "connecting" ->
            detail.ifEmpty { s.getString(R.string.widget_connecting) } to R.drawable.vpn_widget_button_busy
          label.isEmpty() -> s.getString(R.string.widget_none) to R.drawable.vpn_widget_button_off
          else -> detail.ifEmpty { s.getString(R.string.widget_off) } to R.drawable.vpn_widget_button_off
        }
      return RemoteViews(context.packageName, R.layout.vpn_widget).apply {
        setTextViewText(R.id.vpn_widget_label, label.ifEmpty { s.getString(R.string.widget_name) })
        setTextViewText(R.id.vpn_widget_status, status)
        setInt(R.id.vpn_widget_button, "setBackgroundResource", button)
        setContentDescription(R.id.vpn_widget_button, status)
        setOnClickPendingIntent(android.R.id.background, tap(context))
      }
    }

    /** Opens [WidgetTapActivity], which toggles silently or opens the app. */
    private fun tap(context: Context): PendingIntent =
      PendingIntent.getActivity(
        context,
        1,
        Intent(context, WidgetTapActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
      )
  }

  override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
    manager.updateAppWidget(ids, views(context))
  }
}
