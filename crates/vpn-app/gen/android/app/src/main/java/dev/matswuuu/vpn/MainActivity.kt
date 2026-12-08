package dev.matswuuu.vpn

import android.content.Intent
import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import dev.matswuuu.vpn.tunnel.VpnWidget

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    // A tap on the home-screen widget reaches the Rust side as a link (`RunEvent::Opened`).
    intent = VpnWidget.deepLink(this, intent, fresh = savedInstanceState == null)
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }

  override fun onNewIntent(intent: Intent) {
    val handled = VpnWidget.deepLink(this, intent, fresh = true)
    setIntent(handled)
    super.onNewIntent(handled)
  }
}
