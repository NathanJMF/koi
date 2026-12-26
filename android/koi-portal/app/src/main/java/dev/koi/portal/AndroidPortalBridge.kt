package dev.koi.portal

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Android concrete implementation of [PortalBridge] connecting [LoopbackServer] to
 * [KoiAccessibilityService], [KoiImeService], [PackageManager], and [MediaScannerConnection].
 */
class AndroidPortalBridge(private val appContext: Context) : PortalBridge {
    companion object {
        private const val MEDIA_SCAN_TIMEOUT_MS = 3000L
    }

    override fun health(): HealthSnapshot = HealthSnapshot(
        accessibilityReady = KoiAccessibilityService.isReady(),
        imeReady = KoiImeService.isReady(),
        sdkInt = Build.VERSION.SDK_INT
    )

    override fun tree(): TreeResult {
        val svc = KoiAccessibilityService.current()
            ?: return TreeResult.Unavailable("accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.captureTree()
    }

    override fun tap(x: Int, y: Int): GestureOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return GestureOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.dispatchTap(x, y)
    }

    override fun longPress(x: Int, y: Int, durationMs: Int): GestureOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return GestureOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.dispatchLongPress(x, y, durationMs)
    }

    override fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Int): GestureOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return GestureOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.dispatchSwipe(x1, y1, x2, y2, durationMs)
    }

    override fun touch(action: String, x: Int, y: Int, durationMs: Int): GestureOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return GestureOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.dispatchTouch(action, x, y, durationMs)
    }

    override fun globalAction(action: String): GlobalActionOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return GlobalActionOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.performGlobal(action)
    }

    override fun focus(nodeId: String?, x: Int?, y: Int?): FocusOutcome {
        val svc = KoiAccessibilityService.current()
            ?: return FocusOutcome.Error(503, "accessibility_unavailable", "KoiAccessibilityService is not connected")
        return svc.focusTarget(nodeId, x, y)
    }

    override fun launchApp(packageName: String): AppLaunchOutcome {
        val launchIntent = appContext.packageManager.getLaunchIntentForPackage(packageName)
            ?: return AppLaunchOutcome.Error(404, "package_not_found", "No launchable activity for package")
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            appContext.startActivity(launchIntent)
            AppLaunchOutcome.Launched(packageName)
        } catch (_: ActivityNotFoundException) {
            AppLaunchOutcome.Error(404, "package_not_found", "Activity could not be started")
        } catch (_: SecurityException) {
            AppLaunchOutcome.Error(403, "launch_denied", "Permission denied launching package")
        }
    }

    override fun openUrl(url: String): OpenUrlOutcome {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            appContext.startActivity(intent)
            OpenUrlOutcome.Opened(url)
        } catch (_: ActivityNotFoundException) {
            OpenUrlOutcome.Error(404, "no_handler", "No activity found to handle URL")
        } catch (_: SecurityException) {
            OpenUrlOutcome.Error(403, "open_denied", "Permission denied opening URL")
        }
    }

    override fun scanMedia(canonicalFile: File): MediaScanOutcome {
        val latch = CountDownLatch(1)
        val scannedUri = AtomicReference<String?>(null)
        MediaScannerConnection.scanFile(
            appContext,
            arrayOf(canonicalFile.path),
            null
        ) { _, uri ->
            scannedUri.set(uri?.toString())
            latch.countDown()
        }
        val completed = latch.await(MEDIA_SCAN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        return MediaScanOutcome.Scanned(
            path = canonicalFile.path,
            scanned = completed,
            uri = scannedUri.get()
        )
    }

    override fun imeStatus(): ImeStatusSnapshot {
        val ime = KoiImeService.current()
            ?: return ImeStatusSnapshot(
                imeReady = false,
                inputConnectionReady = false,
                editorPackage = null
            )
        return ime.getStatus()
    }

    override fun commitPlainText(text: String, clear: Boolean, submit: Boolean): CommitOutcome {
        val ime = KoiImeService.current()
            ?: return CommitOutcome.Error(409, "ime_not_ready", "KoiImeService is not active")
        return ime.commitPlainText(text, clear, submit)
    }

    override fun commitSecretChars(
        expectedPackage: String,
        chars: CharArray,
        length: Int,
        clear: Boolean
    ): CommitOutcome {
        val ime = KoiImeService.current()
            ?: return CommitOutcome.Error(409, "ime_not_ready", "KoiImeService is not active")
        return ime.commitSecretChars(expectedPackage, chars, length, clear)
    }
}

/**
 * Process-level singleton coordinator for token initialization and the loopback HTTP server.
 */
object PortalRuntime {
    private val lock = Any()
    @Volatile
    private var server: LoopbackServer? = null

    fun init(appContext: Context) {
        TokenStore.global.reload(
            filesDir = appContext.filesDir,
            externalFilesDir = appContext.getExternalFilesDir(null),
            sdkInt = Build.VERSION.SDK_INT
        )
        ensureServerStarted(appContext)
    }

    fun ensureServerStarted(appContext: Context) {
        synchronized(lock) {
            val current = server
            if (current != null && current.isRunning()) return
            val bridge = AndroidPortalBridge(appContext.applicationContext)
            val srv = LoopbackServer(
                tokenStore = TokenStore.global,
                bridge = bridge,
                port = LoopbackServer.DEFAULT_PORT
            )
            try {
                srv.start()
                server = srv
            } catch (_: Exception) {
                // Keep fail-closed; retry on next service/receiver lifecycle hook.
            }
        }
    }
}
