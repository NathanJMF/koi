package dev.koi.portal

/**
 * Screen-space rectangle in `{ x, y, width, height }` form matching `/v1/tree` & `redactionRects`.
 */
data class RectBounds(
    val x: Int,
    val y: Int,
    val width: Int,
    val height: Int
) {
    val right: Int get() = x + width
    val bottom: Int get() = y + height
    val isNonEmpty: Boolean get() = width > 0 && height > 0

    fun contains(px: Int, py: Int): Boolean {
        return px >= x && px < right && py >= y && py < bottom
    }

    companion object {
        fun fromLTRB(left: Int, top: Int, right: Int, bottom: Int): RectBounds {
            return RectBounds(
                x = left,
                y = top,
                width = (right - left).coerceAtLeast(0),
                height = (bottom - top).coerceAtLeast(0)
            )
        }
    }
}

/**
 * Immutable node identity extracted from an `AccessibilityNodeInfo` so taint tracking
 * survives `AccessibilityNodeInfo` recycling, password "eye" reveal toggles, and token reloads.
 */
data class NodeIdentity(
    val windowId: Int,
    val packageName: String,
    val className: String,
    val viewIdResourceName: String?,
    val uniqueId: String?,
    val bounds: RectBounds
)

/**
 * Snapshot representation of a single UI node returned by `GET /v1/tree`.
 */
data class UiNodeSnapshot(
    val nodeId: String,
    val windowId: Int,
    val packageName: String,
    val className: String,
    val viewIdResourceName: String?,
    val uniqueId: String?,
    val text: String,
    val contentDescription: String,
    val hintText: String,
    val stateDescription: String,
    val tooltipText: String,
    val bounds: RectBounds,
    val clickable: Boolean,
    val longClickable: Boolean,
    val editable: Boolean,
    val focusable: Boolean,
    val focused: Boolean,
    val scrollable: Boolean,
    val checkable: Boolean,
    val checked: Boolean,
    val selected: Boolean,
    val enabled: Boolean,
    val visibleToUser: Boolean,
    val isPassword: Boolean,
    val inWebView: Boolean,
    val tainted: Boolean = false
) {
    fun toIdentity(): NodeIdentity = NodeIdentity(
        windowId = windowId,
        packageName = packageName,
        className = className,
        viewIdResourceName = viewIdResourceName,
        uniqueId = uniqueId,
        bounds = bounds
    )
}

/**
 * Persistent process-lifetime registry of nodes that received a Keeper secret commit.
 *
 * Security invariants (SEC-04):
 * - NEVER cleared on session token reloads.
 * - Tracks nodes via immutable keys (`uniqueId` on API 33+, `viewIdResourceName` + `className` +
 *   `packageName`, and `windowId` + `bounds` fallback) so toggling a password "show/hide" eye
 *   icon or filling a plain-text TOTP/username field keeps the node permanently redacted.
 */
class TaintRegistry {
    companion object {
        val global: TaintRegistry = TaintRegistry()
    }

    private data class UniqueKey(
        val windowId: Int,
        val packageName: String,
        val uniqueId: String
    )

    private data class ResourceKey(
        val windowId: Int,
        val packageName: String,
        val className: String,
        val viewIdResourceName: String
    )

    private data class PackageResourceKey(
        val packageName: String,
        val className: String,
        val viewIdResourceName: String
    )

    private data class BoundsKey(
        val windowId: Int,
        val packageName: String,
        val className: String,
        val bounds: RectBounds
    )

    private val lock = Any()
    private val uniqueKeys = HashSet<UniqueKey>()
    private val resourceKeys = HashSet<ResourceKey>()
    private val packageResourceKeys = HashSet<PackageResourceKey>()
    private val boundsKeys = HashSet<BoundsKey>()

    fun markTainted(identity: NodeIdentity) = synchronized(lock) {
        var addedSpecific = false
        if (!identity.uniqueId.isNullOrEmpty()) {
            uniqueKeys.add(UniqueKey(identity.windowId, identity.packageName, identity.uniqueId))
            addedSpecific = true
        }
        if (!identity.viewIdResourceName.isNullOrEmpty()) {
            resourceKeys.add(
                ResourceKey(
                    identity.windowId,
                    identity.packageName,
                    identity.className,
                    identity.viewIdResourceName
                )
            )
            packageResourceKeys.add(
                PackageResourceKey(
                    identity.packageName,
                    identity.className,
                    identity.viewIdResourceName
                )
            )
            addedSpecific = true
        }
        if (!addedSpecific && identity.bounds.isNonEmpty) {
            boundsKeys.add(
                BoundsKey(
                    identity.windowId,
                    identity.packageName,
                    identity.className,
                    identity.bounds
                )
            )
        }
    }

    fun isTainted(identity: NodeIdentity): Boolean = synchronized(lock) {
        if (!identity.uniqueId.isNullOrEmpty()) {
            if (uniqueKeys.contains(UniqueKey(identity.windowId, identity.packageName, identity.uniqueId))) {
                return true
            }
        }
        if (!identity.viewIdResourceName.isNullOrEmpty()) {
            if (resourceKeys.contains(
                    ResourceKey(
                        identity.windowId,
                        identity.packageName,
                        identity.className,
                        identity.viewIdResourceName
                    )
                )
            ) {
                return true
            }
            if (packageResourceKeys.contains(
                    PackageResourceKey(
                        identity.packageName,
                        identity.className,
                        identity.viewIdResourceName
                    )
                )
            ) {
                return true
            }
        }
        if (identity.bounds.isNonEmpty) {
            if (boundsKeys.contains(
                    BoundsKey(
                        identity.windowId,
                        identity.packageName,
                        identity.className,
                        identity.bounds
                    )
                )
            ) {
                return true
            }
        }
        return false
    }

    fun taintedEntryCount(): Int = synchronized(lock) {
        uniqueKeys.size + resourceKeys.size + boundsKeys.size
    }

    internal fun resetForTest() = synchronized(lock) {
        uniqueKeys.clear()
        resourceKeys.clear()
        packageResourceKeys.clear()
        boundsKeys.clear()
    }
}

data class RedactedTreeResult(
    val nodes: List<UiNodeSnapshot>,
    val redactionRects: List<RectBounds>
)

/**
 * Pure-JVM in-APK tree redactor that runs BEFORE JSON serialization.
 */
object TreeRedactor {
    fun redact(nodes: List<UiNodeSnapshot>, taintRegistry: TaintRegistry): RedactedTreeResult {
        val redactedNodes = ArrayList<UiNodeSnapshot>(nodes.size)
        val rectSet = LinkedHashSet<RectBounds>()

        for (node in nodes) {
            val shouldRedact = node.isPassword || node.tainted || taintRegistry.isTainted(node.toIdentity())
            if (shouldRedact) {
                redactedNodes.add(
                    node.copy(
                        text = "",
                        contentDescription = "",
                        hintText = "",
                        stateDescription = "",
                        tooltipText = "",
                        tainted = true
                    )
                )
                if (node.visibleToUser && node.bounds.isNonEmpty) {
                    rectSet.add(node.bounds)
                }
            } else {
                redactedNodes.add(node)
            }
        }

        return RedactedTreeResult(
            nodes = redactedNodes,
            redactionRects = rectSet.toList()
        )
    }
}
