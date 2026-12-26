package dev.koi.portal

import java.io.File
import java.net.URI

/**
 * Pure-JVM input validators for package names, URLs, media scan paths, and screen coordinates.
 */
object PackageNameValidator {
    private val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")
    private const val MAX_LENGTH = 255

    fun isValid(packageName: String?): Boolean {
        if (packageName == null) return false
        if (packageName.isEmpty() || packageName.length > MAX_LENGTH) return false
        return PACKAGE_REGEX.matches(packageName)
    }
}

object UrlValidator {
    private const val MAX_LENGTH = 4096

    fun isValidHttpUrl(url: String?): Boolean {
        if (url == null || url.isEmpty() || url.length > MAX_LENGTH) return false
        for (c in url) {
            if (c.code <= 0x20 || c.code == 0x7F) return false
        }
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return false
        }
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "http" && scheme != "https") return false
        val host = uri.host ?: return false
        return host.isNotBlank()
    }
}

object MediaPathValidator {
    private val BASENAME_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
    private const val MAX_PATH_LENGTH = 1024
    const val DEFAULT_MEDIA_DIR = "/sdcard/DCIM/Koi"

    /**
     * Validates that `path`:
     * - Has no NUL/CR/LF, backslashes, or `..` traversal segments
     * - Has a basename matching `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` (no leading `.`)
     * - Resolves so BOTH `File(path).parentFile?.canonicalPath == allowedDir.canonicalPath`
     *   AND `File(path).canonicalFile.parentFile?.canonicalPath == allowedDir.canonicalPath`
     */
    fun validate(path: String?, allowedDir: File = File(DEFAULT_MEDIA_DIR)): File? {
        if (path == null || path.isEmpty() || path.length > MAX_PATH_LENGTH) return null
        for (c in path) {
            if (c == '\u0000' || c == '\r' || c == '\n' || c == '\\') return null
        }

        // Reject any explicit traversal segments before canonicalization.
        val rawSegments = path.split('/')
        if (rawSegments.any { it == ".." || it == "." }) return null

        val target = File(path)
        val basename = target.name
        if (!BASENAME_REGEX.matches(basename)) return null

        val parent = target.parentFile ?: return null
        return try {
            val expectedDirCanonical = allowedDir.canonicalPath
            val parentCanonical = parent.canonicalPath
            if (parentCanonical != expectedDirCanonical) return null

            val targetCanonical = target.canonicalFile
            val resolvedParentCanonical = targetCanonical.parentFile?.canonicalPath ?: return null
            if (resolvedParentCanonical != expectedDirCanonical) return null

            if (!BASENAME_REGEX.matches(targetCanonical.name)) return null
            targetCanonical
        } catch (_: Exception) {
            null
        }
    }
}

object CoordinateClamper {
    fun clamp(value: Int, maxExclusive: Int): Int {
        if (maxExclusive <= 0) return 0
        return value.coerceIn(0, maxExclusive - 1)
    }
}
