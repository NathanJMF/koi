package dev.koi.portal

import java.io.File

/**
 * Clean abstraction between the pure-JVM LoopbackServer HTTP/crypto layer and the
 * Android AccessibilityService / InputMethodService / PackageManager implementations.
 */
interface PortalBridge {
    fun health(): HealthSnapshot
    fun tree(): TreeResult
    fun tap(x: Int, y: Int): GestureOutcome
    fun longPress(x: Int, y: Int, durationMs: Int): GestureOutcome
    fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Int): GestureOutcome
    fun touch(action: String, x: Int, y: Int, durationMs: Int): GestureOutcome
    fun globalAction(action: String): GlobalActionOutcome
    fun focus(nodeId: String?, x: Int?, y: Int?): FocusOutcome
    fun launchApp(packageName: String): AppLaunchOutcome
    fun openUrl(url: String): OpenUrlOutcome
    fun scanMedia(canonicalFile: File): MediaScanOutcome
    fun imeStatus(): ImeStatusSnapshot
    fun commitPlainText(text: String, clear: Boolean, submit: Boolean): CommitOutcome
    fun commitSecretChars(expectedPackage: String, chars: CharArray, length: Int, clear: Boolean): CommitOutcome
}

data class HealthSnapshot(
    val accessibilityReady: Boolean,
    val imeReady: Boolean,
    val sdkInt: Int
)

sealed class TreeResult {
    data class Success(
        val packageName: String,
        val activityName: String?,
        val screenWidth: Int,
        val screenHeight: Int,
        val inWebView: Boolean,
        val nodes: List<UiNodeSnapshot>,
        val redactionRects: List<RectBounds>
    ) : TreeResult()

    data class Unavailable(val code: String, val message: String) : TreeResult()
}

sealed class GestureOutcome {
    data class Dispatched(
        val x: Int,
        val y: Int,
        val x2: Int? = null,
        val y2: Int? = null,
        val durationMs: Int? = null,
        val action: String? = null
    ) : GestureOutcome()

    data class Error(val statusCode: Int, val code: String, val message: String) : GestureOutcome()
}

sealed class GlobalActionOutcome {
    data class Performed(val action: String, val performed: Boolean) : GlobalActionOutcome()
    data class Error(val statusCode: Int, val code: String, val message: String) : GlobalActionOutcome()
}

sealed class FocusOutcome {
    data class Result(
        val focused: Boolean,
        val packageName: String?,
        val inWebView: Boolean
    ) : FocusOutcome()

    data class Error(val statusCode: Int, val code: String, val message: String) : FocusOutcome()
}

sealed class AppLaunchOutcome {
    data class Launched(val packageName: String) : AppLaunchOutcome()
    data class Error(val statusCode: Int, val code: String, val message: String) : AppLaunchOutcome()
}

sealed class OpenUrlOutcome {
    data class Opened(val url: String) : OpenUrlOutcome()
    data class Error(val statusCode: Int, val code: String, val message: String) : OpenUrlOutcome()
}

sealed class MediaScanOutcome {
    data class Scanned(val path: String, val scanned: Boolean, val uri: String?) : MediaScanOutcome()
    data class Error(val statusCode: Int, val code: String, val message: String) : MediaScanOutcome()
}

data class ImeStatusSnapshot(
    val imeReady: Boolean,
    val inputConnectionReady: Boolean,
    val editorPackage: String?
)

sealed class CommitOutcome {
    data class Committed(val tainted: Boolean, val packageName: String?) : CommitOutcome()
    data class Error(val statusCode: Int, val code: String, val message: String) : CommitOutcome()
}
