package dev.koi.portal

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.graphics.Path
import android.graphics.Point
import android.graphics.Rect
import android.os.Build
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Persistent AccessibilityService providing fast `<150ms` UI hierarchy inspection,
 * in-APK password & tainted-node redaction, clamped gesture dispatch, and input focus control.
 */
class KoiAccessibilityService : AccessibilityService() {
    companion object {
        private const val MAX_TREE_NODES = 1024
        private const val MAX_TREE_DEPTH = 64
        private const val GESTURE_TIMEOUT_MS = 2000L
        private const val WEBVIEW_CLASS_NAME = "android.webkit.WebView"

        private val instanceRef = AtomicReference<KoiAccessibilityService?>(null)

        fun current(): KoiAccessibilityService? = instanceRef.get()

        fun isReady(): Boolean = instanceRef.get() != null

        /**
         * Finds the currently focused input node (`FOCUS_INPUT`) and permanently registers its
         * immutable identity in `TaintRegistry.global`.
         *
         * @return true ONLY when an active focused input node was found and recorded; false fails closed.
         */
        fun markFocusedNodeTainted(): Boolean {
            val svc = instanceRef.get() ?: return false
            return svc.markFocusedInputInternal()
        }
    }

    @Volatile
    private var lastActivityPackage: String? = null

    @Volatile
    private var lastActivityClass: String? = null

    private val nodeIdCache = ConcurrentHashMap<String, NodeIdentity>()

    private val touchLock = Any()
    private var activeStroke: GestureDescription.StrokeDescription? = null
    private var activeStrokeX: Int = 0
    private var activeStrokeY: Int = 0

    override fun onServiceConnected() {
        super.onServiceConnected()
        instanceRef.set(this)
        PortalRuntime.ensureServerStarted(applicationContext)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            val pkg = event.packageName?.toString()?.takeIf { it.isNotEmpty() }
            val cls = event.className?.toString()?.takeIf { it.isNotEmpty() }
            if (pkg != null && cls != null && !cls.startsWith("android.widget.") && !cls.startsWith("android.view.")) {
                lastActivityPackage = pkg
                lastActivityClass = cls
            }
        }
    }

    override fun onInterrupt() {
        // No-op: service remains connected.
    }

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        instanceRef.compareAndSet(this, null)
        synchronized(touchLock) {
            activeStroke = null
        }
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        instanceRef.compareAndSet(this, null)
        synchronized(touchLock) {
            activeStroke = null
        }
        super.onDestroy()
    }

    fun getScreenDimensions(): Pair<Int, Int> {
        val wm = getSystemService(Context.WINDOW_SERVICE) as? WindowManager
            ?: return Pair(1080, 1920)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = wm.currentWindowMetrics.bounds
            Pair(bounds.width().coerceAtLeast(1), bounds.height().coerceAtLeast(1))
        } else {
            val size = Point()
            @Suppress("DEPRECATION")
            wm.defaultDisplay.getRealSize(size)
            Pair(size.x.coerceAtLeast(1), size.y.coerceAtLeast(1))
        }
    }

    fun captureTree(): TreeResult {
        val root = rootInActiveWindow
            ?: return TreeResult.Unavailable("no_active_window", "No active accessibility window available")

        val (screenW, screenH) = getScreenDimensions()
        val rawNodes = ArrayList<UiNodeSnapshot>(128)
        val newNodeMap = HashMap<String, NodeIdentity>(128)
        var anyInWebView = false
        var rootPackage = root.packageName?.toString() ?: ""

        try {
            fun walk(node: AccessibilityNodeInfo, depth: Int, ancestorInWebView: Boolean) {
                if (depth > MAX_TREE_DEPTH || rawNodes.size >= MAX_TREE_NODES) return

                val className = node.className?.toString() ?: ""
                val isWebView = ancestorInWebView || isWebViewClass(className)
                if (isWebView && node.isVisibleToUser) {
                    anyInWebView = true
                }

                val pkg = node.packageName?.toString() ?: rootPackage
                if (rootPackage.isEmpty() && pkg.isNotEmpty()) {
                    rootPackage = pkg
                }

                val rect = Rect()
                node.getBoundsInScreen(rect)
                val bounds = RectBounds.fromLTRB(rect.left, rect.top, rect.right, rect.bottom)
                val uniqueId = extractUniqueId(node)
                val resId = node.viewIdResourceName

                val identity = NodeIdentity(
                    windowId = node.windowId,
                    packageName = pkg,
                    className = className,
                    viewIdResourceName = resId,
                    uniqueId = uniqueId,
                    bounds = bounds
                )
                val isSensitive = node.isPassword || TaintRegistry.global.isTainted(identity)

                val visible = node.isVisibleToUser
                if (visible || isSensitive || node.isFocused) {
                    val nodeId = "n${rawNodes.size}"
                    val snapshot = UiNodeSnapshot(
                        nodeId = nodeId,
                        windowId = node.windowId,
                        packageName = pkg,
                        className = className,
                        viewIdResourceName = resId,
                        uniqueId = uniqueId,
                        text = if (isSensitive) "" else (node.text?.toString() ?: ""),
                        contentDescription = if (isSensitive) "" else (node.contentDescription?.toString() ?: ""),
                        hintText = if (isSensitive) "" else (node.hintText?.toString() ?: ""),
                        stateDescription = if (isSensitive) "" else (extractStateDescription(node) ?: ""),
                        tooltipText = if (isSensitive) "" else (extractTooltipText(node) ?: ""),
                        bounds = bounds,
                        clickable = node.isClickable,
                        longClickable = node.isLongClickable,
                        editable = node.isEditable,
                        focusable = node.isFocusable,
                        focused = node.isFocused,
                        scrollable = node.isScrollable,
                        checkable = node.isCheckable,
                        checked = node.isChecked,
                        selected = node.isSelected,
                        enabled = node.isEnabled,
                        visibleToUser = visible,
                        isPassword = node.isPassword,
                        inWebView = isWebView,
                        tainted = isSensitive
                    )
                    rawNodes.add(snapshot)
                    newNodeMap[nodeId] = identity
                }

                val childCount = node.childCount
                for (i in 0 until childCount) {
                    if (rawNodes.size >= MAX_TREE_NODES) break
                    val child = node.getChild(i) ?: continue
                    try {
                        walk(child, depth + 1, isWebView)
                    } finally {
                        recycleQuietly(child)
                    }
                }
            }

            walk(root, 0, false)
        } finally {
            recycleQuietly(root)
        }

        nodeIdCache.clear()
        nodeIdCache.putAll(newNodeMap)

        val redacted = TreeRedactor.redact(rawNodes, TaintRegistry.global)
        val activity = if (lastActivityPackage == rootPackage) lastActivityClass else null

        return TreeResult.Success(
            packageName = rootPackage,
            activityName = activity,
            screenWidth = screenW,
            screenHeight = screenH,
            inWebView = anyInWebView,
            nodes = redacted.nodes,
            redactionRects = redacted.redactionRects
        )
    }

    fun dispatchTap(x: Int, y: Int): GestureOutcome {
        val (w, h) = getScreenDimensions()
        val cx = CoordinateClamper.clamp(x, w)
        val cy = CoordinateClamper.clamp(y, h)
        val path = Path().apply { moveTo(cx.toFloat(), cy.toFloat()) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 50L)
        val ok = executeGesture(stroke)
        return if (ok) {
            GestureOutcome.Dispatched(x = cx, y = cy, durationMs = 50)
        } else {
            GestureOutcome.Error(500, "gesture_failed", "Tap gesture was cancelled or rejected")
        }
    }

    fun dispatchLongPress(x: Int, y: Int, durationMs: Int): GestureOutcome {
        val (w, h) = getScreenDimensions()
        val cx = CoordinateClamper.clamp(x, w)
        val cy = CoordinateClamper.clamp(y, h)
        val dur = durationMs.coerceIn(100, 5000).toLong()
        val path = Path().apply { moveTo(cx.toFloat(), cy.toFloat()) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, dur)
        val ok = executeGesture(stroke)
        return if (ok) {
            GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt())
        } else {
            GestureOutcome.Error(500, "gesture_failed", "Long-press gesture was cancelled or rejected")
        }
    }

    fun dispatchSwipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Int): GestureOutcome {
        val (w, h) = getScreenDimensions()
        val cx1 = CoordinateClamper.clamp(x1, w)
        val cy1 = CoordinateClamper.clamp(y1, h)
        val cx2 = CoordinateClamper.clamp(x2, w)
        val cy2 = CoordinateClamper.clamp(y2, h)
        val dur = durationMs.coerceIn(50, 5000).toLong()
        val path = Path().apply {
            moveTo(cx1.toFloat(), cy1.toFloat())
            lineTo(cx2.toFloat(), cy2.toFloat())
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, dur)
        val ok = executeGesture(stroke)
        return if (ok) {
            GestureOutcome.Dispatched(x = cx1, y = cy1, x2 = cx2, y2 = cy2, durationMs = dur.toInt())
        } else {
            GestureOutcome.Error(500, "gesture_failed", "Swipe gesture was cancelled or rejected")
        }
    }

    fun dispatchTouch(action: String, x: Int, y: Int, durationMs: Int): GestureOutcome {
        val (w, h) = getScreenDimensions()
        val cx = CoordinateClamper.clamp(x, w)
        val cy = CoordinateClamper.clamp(y, h)
        val dur = durationMs.coerceIn(1, 5000).toLong()

        return synchronized(touchLock) {
            when (action) {
                "tap" -> {
                    activeStroke = null
                    val path = Path().apply { moveTo(cx.toFloat(), cy.toFloat()) }
                    val ok = executeGesture(GestureDescription.StrokeDescription(path, 0L, dur.coerceAtLeast(25L)))
                    if (ok) GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                    else GestureOutcome.Error(500, "gesture_failed", "Touch tap failed")
                }
                "down" -> {
                    val path = Path().apply { moveTo(cx.toFloat(), cy.toFloat()) }
                    val stroke = GestureDescription.StrokeDescription(path, 0L, dur, true)
                    val ok = executeGesture(stroke)
                    if (ok) {
                        activeStroke = stroke
                        activeStrokeX = cx
                        activeStrokeY = cy
                        GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                    } else {
                        activeStroke = null
                        GestureOutcome.Error(500, "gesture_failed", "Touch down failed")
                    }
                }
                "move" -> {
                    val prev = activeStroke
                    if (prev == null) {
                        val path = Path().apply { moveTo(cx.toFloat(), cy.toFloat()) }
                        val stroke = GestureDescription.StrokeDescription(path, 0L, dur, true)
                        val ok = executeGesture(stroke)
                        if (ok) {
                            activeStroke = stroke
                            activeStrokeX = cx
                            activeStrokeY = cy
                            GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                        } else {
                            GestureOutcome.Error(500, "gesture_failed", "Touch move failed")
                        }
                    } else {
                        val path = Path().apply {
                            moveTo(activeStrokeX.toFloat(), activeStrokeY.toFloat())
                            lineTo(cx.toFloat(), cy.toFloat())
                        }
                        val next = prev.continueStroke(path, 0L, dur, true)
                        val ok = executeGesture(next)
                        if (ok) {
                            activeStroke = next
                            activeStrokeX = cx
                            activeStrokeY = cy
                            GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                        } else {
                            activeStroke = null
                            GestureOutcome.Error(500, "gesture_failed", "Touch move failed")
                        }
                    }
                }
                "up", "cancel" -> {
                    val prev = activeStroke
                    activeStroke = null
                    if (prev == null) {
                        GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                    } else {
                        val path = Path().apply {
                            moveTo(activeStrokeX.toFloat(), activeStrokeY.toFloat())
                            lineTo(cx.toFloat(), cy.toFloat())
                        }
                        val endStroke = prev.continueStroke(path, 0L, dur, false)
                        val ok = executeGesture(endStroke)
                        if (ok) GestureOutcome.Dispatched(x = cx, y = cy, durationMs = dur.toInt(), action = action)
                        else GestureOutcome.Error(500, "gesture_failed", "Touch release failed")
                    }
                }
                else -> GestureOutcome.Error(400, "invalid_action", "Unsupported touch action")
            }
        }
    }

    fun performGlobal(action: String): GlobalActionOutcome {
        val globalId = when (action) {
            "back" -> GLOBAL_ACTION_BACK
            "home" -> GLOBAL_ACTION_HOME
            "recents" -> GLOBAL_ACTION_RECENTS
            else -> return GlobalActionOutcome.Error(400, "invalid_action", "Unknown global action")
        }
        val performed = performGlobalAction(globalId)
        return GlobalActionOutcome.Performed(action = action, performed = performed)
    }

    fun focusTarget(nodeId: String?, x: Int?, y: Int?): FocusOutcome {
        val root = rootInActiveWindow
            ?: return FocusOutcome.Error(503, "no_active_window", "No active accessibility window")

        var targetBounds: RectBounds? = null
        var actionApplied = false

        try {
            if (nodeId != null) {
                val expected = nodeIdCache[nodeId]
                    ?: return FocusOutcome.Error(404, "node_not_found", "Requested nodeId not found in latest tree")
                val found = findNodeMatching(root, expected, 0)
                if (found != null) {
                    try {
                        val r = Rect()
                        found.getBoundsInScreen(r)
                        targetBounds = RectBounds.fromLTRB(r.left, r.top, r.right, r.bottom)
                        val focused = found.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
                        val clicked = found.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                        actionApplied = focused || clicked
                    } finally {
                        if (found !== root) recycleQuietly(found)
                    }
                } else {
                    targetBounds = expected.bounds
                }
            } else if (x != null && y != null) {
                val (w, h) = getScreenDimensions()
                val cx = CoordinateClamper.clamp(x, w)
                val cy = CoordinateClamper.clamp(y, h)
                targetBounds = RectBounds(cx, cy, 1, 1)
                val found = findDeepestFocusableAt(root, cx, cy, 0)
                if (found != null) {
                    try {
                        val focused = found.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
                        val clicked = found.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                        actionApplied = focused || clicked
                    } finally {
                        if (found !== root) recycleQuietly(found)
                    }
                }
            }
        } finally {
            recycleQuietly(root)
        }

        // Tap center fallback ensures IME binds cleanly on custom/Compose editors.
        if (!actionApplied && targetBounds != null && targetBounds.isNonEmpty) {
            val tapX = targetBounds.x + targetBounds.width / 2
            val tapY = targetBounds.y + targetBounds.height / 2
            dispatchTap(tapX, tapY)
        } else if (targetBounds != null && targetBounds.isNonEmpty && nodeId != null) {
            // Brief check whether input focus actually landed; tap center if not yet focused.
            val checkFocused = findCurrentFocusedInput()
            if (checkFocused == null) {
                val tapX = targetBounds.x + targetBounds.width / 2
                val tapY = targetBounds.y + targetBounds.height / 2
                dispatchTap(tapX, tapY)
            } else {
                recycleQuietly(checkFocused)
            }
        }

        val focusedNode = findCurrentFocusedInput()
        return if (focusedNode != null) {
            try {
                val pkg = focusedNode.packageName?.toString()
                val inWebView = hasWebViewAncestor(focusedNode)
                FocusOutcome.Result(
                    focused = true,
                    packageName = pkg,
                    inWebView = inWebView
                )
            } finally {
                recycleQuietly(focusedNode)
            }
        } else {
            val activePkg = rootInActiveWindow?.let { r ->
                try {
                    r.packageName?.toString()
                } finally {
                    recycleQuietly(r)
                }
            }
            FocusOutcome.Result(
                focused = false,
                packageName = activePkg,
                inWebView = false
            )
        }
    }

    private fun markFocusedInputInternal(): Boolean {
        val focused = findCurrentFocusedInput() ?: return false
        return try {
            val rect = Rect()
            focused.getBoundsInScreen(rect)
            val fallbackRootPkg = if (focused.packageName.isNullOrEmpty()) {
                rootInActiveWindow?.let { root ->
                    try {
                        root.packageName?.toString()
                    } finally {
                        recycleQuietly(root)
                    }
                }
            } else {
                null
            }
            val pkg = focused.packageName?.toString()?.takeIf { it.isNotEmpty() } ?: fallbackRootPkg ?: ""
            val identity = NodeIdentity(
                windowId = focused.windowId,
                packageName = pkg,
                className = focused.className?.toString() ?: "",
                viewIdResourceName = focused.viewIdResourceName,
                uniqueId = extractUniqueId(focused),
                bounds = RectBounds.fromLTRB(rect.left, rect.top, rect.right, rect.bottom)
            )
            TaintRegistry.global.markTainted(identity)
            true
        } finally {
            recycleQuietly(focused)
        }
    }

    private fun findCurrentFocusedInput(): AccessibilityNodeInfo? {
        val direct = findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (direct != null) return direct
        val root = rootInActiveWindow ?: return null
        return try {
            root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        } finally {
            recycleQuietly(root)
        }
    }

    private fun findNodeMatching(
        node: AccessibilityNodeInfo,
        target: NodeIdentity,
        depth: Int
    ): AccessibilityNodeInfo? {
        if (depth > MAX_TREE_DEPTH) return null

        val pkg = node.packageName?.toString() ?: ""
        val cls = node.className?.toString() ?: ""
        val unique = extractUniqueId(node)
        val resId = node.viewIdResourceName
        val rect = Rect()
        node.getBoundsInScreen(rect)
        val bounds = RectBounds.fromLTRB(rect.left, rect.top, rect.right, rect.bottom)

        val uniqueMatch = !target.uniqueId.isNullOrEmpty() &&
            target.uniqueId == unique &&
            target.windowId == node.windowId &&
            target.packageName == pkg
        val resBoundsMatch = !target.viewIdResourceName.isNullOrEmpty() &&
            target.viewIdResourceName == resId &&
            target.className == cls &&
            target.bounds == bounds
        val exactBoundsMatch = target.viewIdResourceName.isNullOrEmpty() &&
            target.uniqueId.isNullOrEmpty() &&
            target.windowId == node.windowId &&
            target.className == cls &&
            target.bounds == bounds

        if (uniqueMatch || resBoundsMatch || exactBoundsMatch) {
            return node
        }

        val count = node.childCount
        for (i in 0 until count) {
            val child = node.getChild(i) ?: continue
            val match = findNodeMatching(child, target, depth + 1)
            if (match != null) {
                if (match !== child) recycleQuietly(child)
                return match
            }
            recycleQuietly(child)
        }
        return null
    }

    private fun findDeepestFocusableAt(
        node: AccessibilityNodeInfo,
        x: Int,
        y: Int,
        depth: Int
    ): AccessibilityNodeInfo? {
        if (depth > MAX_TREE_DEPTH) return null
        val rect = Rect()
        node.getBoundsInScreen(rect)
        if (!rect.contains(x, y)) return null

        val count = node.childCount
        for (i in count - 1 downTo 0) {
            val child = node.getChild(i) ?: continue
            val deeper = findDeepestFocusableAt(child, x, y, depth + 1)
            if (deeper != null) {
                if (deeper !== child) recycleQuietly(child)
                return deeper
            }
            recycleQuietly(child)
        }

        return if (node.isEditable || node.isFocusable || node.isClickable) node else null
    }

    private fun hasWebViewAncestor(node: AccessibilityNodeInfo): Boolean {
        if (isWebViewClass(node.className?.toString())) return true
        var current = node.parent
        var hops = 0
        while (current != null && hops < MAX_TREE_DEPTH) {
            hops++
            val isWeb = isWebViewClass(current.className?.toString())
            val next = current.parent
            recycleQuietly(current)
            if (isWeb) {
                if (next != null) recycleQuietly(next)
                return true
            }
            current = next
        }
        if (current != null) recycleQuietly(current)
        return false
    }

    private fun isWebViewClass(className: String?): Boolean {
        if (className == null) return false
        return className == WEBVIEW_CLASS_NAME || className.endsWith(".WebView")
    }

    private fun executeGesture(stroke: GestureDescription.StrokeDescription): Boolean {
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        val latch = CountDownLatch(1)
        val completed = AtomicBoolean(false)

        val accepted = dispatchGesture(
            gesture,
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    completed.set(true)
                    latch.countDown()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    completed.set(false)
                    latch.countDown()
                }
            },
            null
        )
        if (!accepted) return false
        latch.await(GESTURE_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        return completed.get()
    }

    private fun extractUniqueId(node: AccessibilityNodeInfo): String? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            node.uniqueId
        } else {
            null
        }
    }

    private fun extractStateDescription(node: AccessibilityNodeInfo): String? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            node.stateDescription?.toString()
        } else {
            null
        }
    }

    private fun extractTooltipText(node: AccessibilityNodeInfo): String? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            node.tooltipText?.toString()
        } else {
            null
        }
    }

    private fun recycleQuietly(node: AccessibilityNodeInfo) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            try {
                @Suppress("DEPRECATION")
                node.recycle()
            } catch (_: Exception) {
            }
        }
    }
}
