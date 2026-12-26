package dev.koi.portal

import android.inputmethodservice.InputMethodService
import android.os.Handler
import android.os.Looper
import android.view.KeyEvent
import android.view.inputmethod.EditorInfo
import java.nio.CharBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Headless InputMethodService for zero-leak Keeper secret injection and plain-text typing.
 *
 * Security invariants (SEC-01, SEC-03, SEC-04):
 * - Secret commits receive transient `CharArray` buffers wrapped in `CharBuffer` (ZERO immutable
 *   JVM `String`, ZERO `ClipboardManager`, ZERO `android.util.Log`).
 * - Atomically verifies `currentInputEditorInfo?.packageName == expectedPackage` on the main
 *   thread right before `ic.commitText(...)`.
 * - Fails closed (`409 no_focused_input`) if `KoiAccessibilityService.markFocusedNodeTainted()`
 *   cannot find and taint the focused input node.
 */
class KoiImeService : InputMethodService() {
    companion object {
        private const val MAIN_THREAD_TIMEOUT_MS = 3000L
        private val instanceRef = AtomicReference<KoiImeService?>(null)

        fun current(): KoiImeService? = instanceRef.get()

        fun isReady(): Boolean = instanceRef.get() != null
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onCreate() {
        super.onCreate()
        instanceRef.set(this)
        PortalRuntime.ensureServerStarted(applicationContext)
    }

    override fun onDestroy() {
        instanceRef.compareAndSet(this, null)
        super.onDestroy()
    }

    override fun onEvaluateInputViewShown(): Boolean {
        // Keep IME headless so soft keyboard chrome does not obscure app UI during automation.
        return false
    }

    override fun onEvaluateFullscreenMode(): Boolean {
        return false
    }

    fun getStatus(): ImeStatusSnapshot {
        return runOnMainSync(
            defaultOnTimeout = ImeStatusSnapshot(
                imeReady = true,
                inputConnectionReady = false,
                editorPackage = null
            )
        ) {
            val ic = currentInputConnection
            val pkg = currentInputEditorInfo?.packageName
            ImeStatusSnapshot(
                imeReady = true,
                inputConnectionReady = ic != null,
                editorPackage = pkg
            )
        }
    }

    fun commitPlainText(text: String, clear: Boolean, submit: Boolean): CommitOutcome {
        return runOnMainSync(
            defaultOnTimeout = CommitOutcome.Error(503, "ime_timeout", "IME main-thread commit timed out")
        ) {
            val ic = currentInputConnection
                ?: return@runOnMainSync CommitOutcome.Error(409, "ime_not_ready", "No active InputConnection")
            val editorInfo = currentInputEditorInfo

            if (clear) {
                ic.performContextMenuAction(android.R.id.selectAll)
            }
            val committed = ic.commitText(text, 1)
            if (!committed) {
                return@runOnMainSync CommitOutcome.Error(500, "commit_failed", "InputConnection rejected commitText")
            }
            if (submit) {
                val actionId = (editorInfo?.imeOptions ?: 0) and EditorInfo.IME_MASK_ACTION
                val handled = if (actionId != EditorInfo.IME_ACTION_NONE && actionId != EditorInfo.IME_ACTION_UNSPECIFIED) {
                    ic.performEditorAction(actionId)
                } else {
                    ic.performEditorAction(EditorInfo.IME_ACTION_DONE)
                }
                if (!handled) {
                    ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER))
                    ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ENTER))
                }
            }
            CommitOutcome.Committed(tainted = false, packageName = editorInfo?.packageName)
        }
    }

    /**
     * Atomically verifies foreground editor package, taints the focused accessibility input node,
     * optionally selects all, and commits `CharBuffer.wrap(chars, 0, length)` directly without
     * allocating an immutable JVM String.
     */
    fun commitSecretChars(
        expectedPackage: String,
        chars: CharArray,
        length: Int,
        clear: Boolean
    ): CommitOutcome {
        return runOnMainSync(
            defaultOnTimeout = CommitOutcome.Error(503, "ime_timeout", "IME main-thread commit timed out")
        ) {
            val ic = currentInputConnection
                ?: return@runOnMainSync CommitOutcome.Error(409, "ime_not_ready", "No active InputConnection")
            val actualPackage = currentInputEditorInfo?.packageName
            if (actualPackage != expectedPackage) {
                return@runOnMainSync CommitOutcome.Error(
                    409,
                    "package_mismatch",
                    "Focused editor package does not match expectedPackage"
                )
            }

            // Fail closed BEFORE committing if the focused input node cannot be marked tainted.
            if (!KoiAccessibilityService.markFocusedNodeTainted()) {
                return@runOnMainSync CommitOutcome.Error(
                    409,
                    "no_focused_input",
                    "Unable to locate and taint focused input node"
                )
            }

            if (clear) {
                ic.performContextMenuAction(android.R.id.selectAll)
            }
            val committed = ic.commitText(CharBuffer.wrap(chars, 0, length), 1)
            if (!committed) {
                return@runOnMainSync CommitOutcome.Error(500, "commit_failed", "InputConnection rejected secret commit")
            }

            CommitOutcome.Committed(tainted = true, packageName = actualPackage)
        }
    }

    private fun <T> runOnMainSync(defaultOnTimeout: T, block: () -> T): T {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return block()
        }
        val timedOut = AtomicBoolean(false)
        val resultRef = AtomicReference<T>(defaultOnTimeout)
        val latch = CountDownLatch(1)
        val posted = mainHandler.post {
            if (!timedOut.compareAndSet(false, true)) {
                // Caller already timed out and may zeroize secret buffers; abort immediately.
                latch.countDown()
                return@post
            }
            try {
                resultRef.set(block())
            } finally {
                latch.countDown()
            }
        }
        if (!posted) return defaultOnTimeout
        val completed = latch.await(MAIN_THREAD_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        if (!completed) {
            if (timedOut.compareAndSet(false, true)) {
                return defaultOnTimeout
            }
            // Main-thread runnable already started executing `block()`; wait briefly before returning
            // so caller does not zeroize the backing CharArray mid-commit.
            latch.await(500L, TimeUnit.MILLISECONDS)
        }
        return resultRef.get()
    }
}
