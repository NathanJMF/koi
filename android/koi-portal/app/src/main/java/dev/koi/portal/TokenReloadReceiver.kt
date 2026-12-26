package dev.koi.portal

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Protected by `android.permission.DUMP` in AndroidManifest.xml so only `adb shell` (UID 2000)
 * or privileged system components can trigger a session token reload.
 */
class TokenReloadReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_RELOAD_TOKEN = "dev.koi.portal.ACTION_RELOAD_TOKEN"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_RELOAD_TOKEN) return
        val appContext = context.applicationContext
        TokenStore.global.reload(
            filesDir = appContext.filesDir,
            externalFilesDir = appContext.getExternalFilesDir(null),
            sdkInt = Build.VERSION.SDK_INT
        )
        PortalRuntime.ensureServerStarted(appContext)
    }
}
