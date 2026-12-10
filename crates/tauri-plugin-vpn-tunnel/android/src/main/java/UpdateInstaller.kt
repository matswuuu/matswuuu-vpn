package dev.matswuuu.vpn.tunnel

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.util.Log
import android.widget.Toast
import java.io.File

/**
 * Installs a new version of the app from an APK it downloaded, through a [PackageInstaller]
 * session: the system asks the user to confirm (the dialog [InstallReceiver] opens), then
 * replaces the app, which stops it.
 */
object UpdateInstaller {
  /** Hand [apk] to the system's installer. Blocks while copying it: not on the main thread. */
  fun install(context: Context, apk: File) {
    val installer = context.packageManager.packageInstaller
    val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
      setAppPackageName(context.packageName)
      setSize(apk.length())
    }
    val id = installer.createSession(params)
    try {
      installer.openSession(id).use { session ->
        apk.inputStream().use { input ->
          session.openWrite("base.apk", 0, apk.length()).use { output ->
            input.copyTo(output)
            session.fsync(output)
          }
        }
        val intent = Intent(context, InstallReceiver::class.java).setPackage(context.packageName)
        // Mutable: the system adds the outcome to it.
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
          (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        val pending = PendingIntent.getBroadcast(context, id, intent, flags)
        session.commit(pending.intentSender)
      }
    } catch (e: Exception) {
      installer.abandonSession(id)
      throw e
    }
  }
}

/** The outcome of an [UpdateInstaller] session: the confirmation to show, or a failure. */
class InstallReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent) {
    when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
      PackageInstaller.STATUS_PENDING_USER_ACTION -> {
        val confirm: Intent? = if (Build.VERSION.SDK_INT >= 33) {
          intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
        } else {
          @Suppress("DEPRECATION")
          intent.getParcelableExtra(Intent.EXTRA_INTENT)
        }
        confirm?.let { context.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
      }
      PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> {}
      else -> {
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: status.toString()
        Log.w("matswuuu-vpn", "installing the update failed: $message")
        Toast.makeText(context, context.getString(R.string.update_failed, message), Toast.LENGTH_LONG).show()
      }
    }
  }
}
