package dev.matswuuu.vpn.tunnel

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * The Quick Settings tile (the panel pulled down from the top of the screen): like
 * [VpnWidget], it shows the VPN the app connected through last and whether it is on, and a
 * tap connects through it again, or disconnects. The tap goes the same way as the widget's:
 * silently to the app while it runs ([VpnWidget.toggleSilently]), else it opens the app with
 * [VpnWidget.TOGGLE_URL], which goes back to the background once done. A long press opens the
 * app (the system starts its activity with ACTION_QS_TILE_PREFERENCES).
 */
class VpnTile : TileService() {
  companion object {
    /** The tile shown while the panel is open, if any. */
    @Volatile
    private var listening: VpnTile? = null

    /** What the tile shows changed ([VpnWidget.update]). */
    fun refresh(context: Context) {
      Handler(Looper.getMainLooper()).post { listening?.render() }
      try {
        requestListeningState(context, ComponentName(context, VpnTile::class.java))
      } catch (_: Exception) {
        // Not bound now: it renders anew the next time the panel opens.
      }
    }
  }

  override fun onStartListening() {
    super.onStartListening()
    listening = this
    render()
  }

  override fun onStopListening() {
    if (listening === this) listening = null
    super.onStopListening()
  }

  override fun onClick() {
    super.onClick()
    if (isLocked) unlockAndRun { toggle() } else toggle()
  }

  private fun toggle() {
    if (!VpnWidget.toggleSilently(this)) open()
  }

  @SuppressLint("StartActivityAndCollapseDeprecated")
  private fun open() {
    val tap = VpnWidget.toggleIntent(this) ?: return
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startActivityAndCollapse(tap)
    } else {
      @Suppress("DEPRECATION")
      startActivityAndCollapse(VpnWidget.toggleLaunch(this) ?: return)
    }
  }

  private fun render() {
    val tile = qsTile ?: return
    val now = VpnWidget.current(this)
    val s = localizedFor(now.locale)
    val status =
      when {
        now.state == "on" -> s.getString(R.string.vpn_connected)
        now.state == "connecting" -> now.detail.ifEmpty { s.getString(R.string.widget_connecting) }
        now.label.isEmpty() -> s.getString(R.string.tile_none)
        else -> now.detail.ifEmpty { s.getString(R.string.tile_off) }
      }
    tile.state = if (now.state == "off") Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
    tile.label = now.label.ifEmpty { s.getString(R.string.widget_name) }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) tile.subtitle = status
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) tile.stateDescription = status
    tile.updateTile()
  }
}
