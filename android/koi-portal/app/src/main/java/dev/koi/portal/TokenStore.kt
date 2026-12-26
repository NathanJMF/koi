package dev.koi.portal

import java.io.File
import java.io.RandomAccessFile
import java.util.Arrays

/**
 * Pure-JVM session token store enforcing Tier 1 (filesDir) -> Tier 2 (externalFilesDir, API 30+ only),
 * fail-closed startup, strict no-op on missing/invalid reload, best-effort zero-overwrite + unlink,
 * and nonce-cache reset without EVER clearing TaintRegistry.
 */
class TokenStore(
    val nonceCache: PortalCrypto.NonceCache = PortalCrypto.NonceCache()
) {
    companion object {
        const val TOKEN_FILENAME = ".session_token"
        const val MIN_TIER2_SDK_INT = 30
        private const val MAX_TOKEN_FILE_BYTES = 256L

        val global: TokenStore = TokenStore()
    }

    private val lock = Any()
    private var activeKeys: PortalCrypto.DerivedKeys? = null

    /**
     * Returns a defensive copy of the active derived keys, or null if no valid token has ever
     * been loaded (fail closed -> HTTP 401). Caller should zeroize the returned copy in `finally`.
     */
    fun currentKeysCopy(): PortalCrypto.DerivedKeys? = synchronized(lock) {
        activeKeys?.copy()
    }

    fun isProvisioned(): Boolean = synchronized(lock) {
        activeKeys != null
    }

    /**
     * Reloads a session token from Tier 1 (`filesDir/.session_token`) first, then
     * Tier 2 (`externalFilesDir/.session_token`, STRICTLY when `sdkInt >= 30`).
     *
     * If a valid token file is found:
     * - Derives domain-separated HMAC & AES-256 keys in RAM
     * - Replaces and zeroizes any previous active keys
     * - Resets the seen-nonce cache (NEVER clears TaintRegistry!)
     * - Best-effort overwrites the token file with zeros and unlinks it
     *
     * If NO valid token file exists, this is a STRICT NO-OP (never clears an active RAM token).
     *
     * @return true if a new valid session token was loaded, false on no-op.
     */
    fun reload(filesDir: File?, externalFilesDir: File?, sdkInt: Int): Boolean {
        val candidates = mutableListOf<File>()
        if (filesDir != null) {
            candidates.add(File(filesDir, TOKEN_FILENAME))
        }
        if (sdkInt >= MIN_TIER2_SDK_INT && externalFilesDir != null) {
            candidates.add(File(externalFilesDir, TOKEN_FILENAME))
        }

        for (candidate in candidates) {
            val loaded = tryConsumeTokenFile(candidate)
            if (loaded != null) {
                synchronized(lock) {
                    val previous = activeKeys
                    activeKeys = loaded
                    previous?.zeroize()
                    nonceCache.reset()
                }
                return true
            }
        }
        return false
    }

    /**
     * Installs raw token bytes directly in RAM (used by tests). Wipes caller's array copy internally.
     */
    internal fun installTokenBytesForTest(tokenBytes: ByteArray) {
        val derived = PortalCrypto.deriveKeys(tokenBytes)
        synchronized(lock) {
            val previous = activeKeys
            activeKeys = derived
            previous?.zeroize()
            nonceCache.reset()
        }
    }

    internal fun clearForTest() = synchronized(lock) {
        activeKeys?.zeroize()
        activeKeys = null
        nonceCache.reset()
    }

    private fun tryConsumeTokenFile(file: File): PortalCrypto.DerivedKeys? {
        if (!file.exists() || !file.isFile) {
            return null
        }

        var rawBytes: ByteArray? = null
        var trimmed: ByteArray? = null
        try {
            val length = file.length()
            if (length <= 0L || length > MAX_TOKEN_FILE_BYTES) {
                return null
            }
            rawBytes = file.readBytes()
            trimmed = trimAsciiWhitespace(rawBytes)
            if (!PortalCrypto.isValidTokenBytes(trimmed)) {
                return null
            }
            return PortalCrypto.deriveKeys(trimmed)
        } catch (_: Exception) {
            return null
        } finally {
            rawBytes?.let { Arrays.fill(it, 0.toByte()) }
            trimmed?.let { Arrays.fill(it, 0.toByte()) }
            bestEffortWipeAndDelete(file)
        }
    }

    private fun trimAsciiWhitespace(bytes: ByteArray): ByteArray {
        var start = 0
        var end = bytes.size
        while (start < end && isAsciiWhitespace(bytes[start])) {
            start++
        }
        while (end > start && isAsciiWhitespace(bytes[end - 1])) {
            end--
        }
        return bytes.copyOfRange(start, end)
    }

    private fun isAsciiWhitespace(b: Byte): Boolean {
        val v = b.toInt() and 0xFF
        return v == ' '.code || v == '\n'.code || v == '\r'.code || v == '\t'.code
    }

    private fun bestEffortWipeAndDelete(file: File) {
        try {
            if (file.exists() && file.isFile) {
                val len = file.length().coerceIn(0L, MAX_TOKEN_FILE_BYTES).toInt()
                if (len > 0) {
                    RandomAccessFile(file, "rw").use { raf ->
                        raf.seek(0L)
                        raf.write(ByteArray(len))
                        raf.fd.sync()
                    }
                }
            }
        } catch (_: Exception) {
            // Best-effort overwrite; still attempt unlink below.
        }
        try {
            file.delete()
        } catch (_: Exception) {
            // Best-effort unlink.
        }
    }
}
