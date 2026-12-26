package dev.koi.portal

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs

/**
 * Pure-JVM cryptographic primitives for Koi Portal mutual authentication and
 * zero-String AES-256-GCM secret decryption.
 */
object PortalCrypto {
    private val TOKEN_PREFIX = "koi_ptk_".toByteArray(StandardCharsets.US_ASCII)
    const val TOKEN_LENGTH = 72 // 8 ("koi_ptk_") + 64 lowercase hex chars

    private val HMAC_DOMAIN = "koi-portal-hmac-v1:".toByteArray(StandardCharsets.UTF_8)
    private val AES_DOMAIN = "koi-ime-aes256gcm-v1:".toByteArray(StandardCharsets.UTF_8)

    const val MAX_SECRET_PLAINTEXT_BYTES = 4096
    const val GCM_IV_BYTES = 12
    const val GCM_TAG_BITS = 128
    const val GCM_TAG_BYTES = 16
    const val DEFAULT_NONCE_CACHE_SIZE = 2048
    const val DEFAULT_MAX_TS_SKEW_MS = 300_000L

    private val NONCE_REGEX = Regex("^[a-zA-Z0-9_-]{16,128}$")
    private val TS_REGEX = Regex("^[0-9]{1,19}$")
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    class DerivedKeys(
        val hmacKey: ByteArray,
        val aesKey: ByteArray
    ) {
        fun copy(): DerivedKeys = DerivedKeys(hmacKey.copyOf(), aesKey.copyOf())

        fun zeroize() {
            Arrays.fill(hmacKey, 0.toByte())
            Arrays.fill(aesKey, 0.toByte())
        }
    }

    class NonceCache(
        private val maxSize: Int = DEFAULT_NONCE_CACHE_SIZE,
        private val maxSkewMs: Long = DEFAULT_MAX_TS_SKEW_MS,
        private val clock: () -> Long = System::currentTimeMillis
    ) {
        private val lock = Any()
        private var clockOffsetMs: Long? = null
        private val seen = object : LinkedHashMap<String, Unit>(maxSize, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Unit>?): Boolean {
                return size > maxSize
            }
        }

        fun checkAndRecord(nonce: String, clientTsMs: Long): Boolean = synchronized(lock) {
            val offset = clockOffsetMs
            if (offset != null) {
                val adjustedNow = clock() + offset
                if (abs(clientTsMs - adjustedNow) > maxSkewMs) {
                    return false
                }
            }
            if (seen.containsKey(nonce)) {
                return false
            }
            seen[nonce] = Unit
            if (offset == null) {
                clockOffsetMs = clientTsMs - clock()
            }
            return true
        }

        fun reset() = synchronized(lock) {
            seen.clear()
            clockOffsetMs = null
        }

        fun size(): Int = synchronized(lock) { seen.size }
    }

    /**
     * Validates `^koi_ptk_[0-9a-f]{64}$` directly on raw bytes without creating a JVM String.
     */
    fun isValidTokenBytes(tokenBytes: ByteArray): Boolean {
        if (tokenBytes.size != TOKEN_LENGTH) return false
        for (i in TOKEN_PREFIX.indices) {
            if (tokenBytes[i] != TOKEN_PREFIX[i]) return false
        }
        for (i in TOKEN_PREFIX.size until TOKEN_LENGTH) {
            val b = tokenBytes[i].toInt() and 0xFF
            val isDigit = b in '0'.code..'9'.code
            val isLowerHex = b in 'a'.code..'f'.code
            if (!isDigit && !isLowerHex) return false
        }
        return true
    }

    /**
     * Derives domain-separated HMAC and AES-256 keys from raw session token bytes:
     * - hmacKey = SHA256("koi-portal-hmac-v1:" || tokenBytes)
     * - aesKey  = SHA256("koi-ime-aes256gcm-v1:" || tokenBytes)
     */
    fun deriveKeys(tokenBytes: ByteArray): DerivedKeys {
        require(isValidTokenBytes(tokenBytes)) { "Invalid session token format" }
        val hmacDigest = MessageDigest.getInstance("SHA-256")
        hmacDigest.update(HMAC_DOMAIN)
        hmacDigest.update(tokenBytes)
        val hmacKey = hmacDigest.digest()

        val aesDigest = MessageDigest.getInstance("SHA-256")
        aesDigest.update(AES_DOMAIN)
        aesDigest.update(tokenBytes)
        val aesKey = aesDigest.digest()

        return DerivedKeys(hmacKey = hmacKey, aesKey = aesKey)
    }

    fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return bytesToLowerHex(digest)
    }

    fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    fun requestCanonicalString(
        method: String,
        requestTarget: String,
        nonce: String,
        ts: String,
        body: ByteArray
    ): String {
        val bodyHash = sha256Hex(body)
        return "$method\n$requestTarget\n$nonce\n$ts\n$bodyHash"
    }

    fun signRequest(
        hmacKey: ByteArray,
        method: String,
        requestTarget: String,
        nonce: String,
        ts: String,
        body: ByteArray
    ): String {
        val canonical = requestCanonicalString(method, requestTarget, nonce, ts, body)
        return bytesToLowerHex(hmacSha256(hmacKey, canonical.toByteArray(StandardCharsets.UTF_8)))
    }

    fun responseCanonicalString(nonce: String, statusCode: Int, responseBody: ByteArray): String {
        val bodyHash = sha256Hex(responseBody)
        return "portal-resp\n$nonce\n$statusCode\n$bodyHash"
    }

    fun signResponse(
        hmacKey: ByteArray,
        nonce: String,
        statusCode: Int,
        responseBody: ByteArray
    ): String {
        val canonical = responseCanonicalString(nonce, statusCode, responseBody)
        return bytesToLowerHex(hmacSha256(hmacKey, canonical.toByteArray(StandardCharsets.UTF_8)))
    }

    fun verifyResponseHmac(
        hmacKey: ByteArray,
        nonce: String,
        statusCode: Int,
        responseBody: ByteArray,
        providedHex: String?
    ): Boolean {
        val providedBytes = decodeLowerHex32(providedHex) ?: return false
        val canonical = responseCanonicalString(nonce, statusCode, responseBody)
        val expectedBytes = hmacSha256(hmacKey, canonical.toByteArray(StandardCharsets.UTF_8))
        return MessageDigest.isEqual(expectedBytes, providedBytes)
    }

    /**
     * Verifies request HMAC in constant time BEFORE consulting/mutating the nonce cache,
     * so unauthenticated callers cannot poison the replay cache or clock anchor.
     */
    fun verifyRequest(
        hmacKey: ByteArray,
        nonceCache: NonceCache,
        method: String,
        requestTarget: String,
        nonce: String?,
        ts: String?,
        providedHmacHex: String?,
        body: ByteArray
    ): Boolean {
        if (nonce == null || !NONCE_REGEX.matches(nonce)) return false
        if (ts == null || !TS_REGEX.matches(ts)) return false
        val tsMs = ts.toLongOrNull() ?: return false
        val providedBytes = decodeLowerHex32(providedHmacHex) ?: return false

        val canonical = requestCanonicalString(method, requestTarget, nonce, ts, body)
        val expectedBytes = hmacSha256(hmacKey, canonical.toByteArray(StandardCharsets.UTF_8))
        if (!MessageDigest.isEqual(expectedBytes, providedBytes)) {
            return false
        }

        return nonceCache.checkAndRecord(nonce, tsMs)
    }

    /**
     * Decrypts an AES-256-GCM secret payload directly into a transient ByteArray and
     * decodes UTF-8 directly into a CharArray via CharsetDecoder (ZERO immutable JVM String!).
     * All sensitive buffers are unconditionally zeroized in `finally`.
     */
    @Throws(GeneralSecurityException::class, IllegalArgumentException::class, CharacterCodingException::class)
    fun <T> decryptSecretToChars(
        aesKey: ByteArray,
        expectedPackage: String,
        nonce: String,
        ivB64: String,
        ciphertextB64: String,
        consumer: (chars: CharArray, length: Int) -> T
    ): T {
        require(aesKey.size == 32) { "AES-256 key must be 32 bytes" }
        require(expectedPackage.isNotEmpty()) { "expectedPackage must not be empty" }
        require(nonce.isNotEmpty()) { "nonce must not be empty" }

        val iv = Base64.getDecoder().decode(ivB64)
        val ciphertext = Base64.getDecoder().decode(ciphertextB64)
        var plaintextBytes: ByteArray? = null
        var plaintextChars: CharArray? = null

        try {
            if (iv.size != GCM_IV_BYTES) {
                throw IllegalArgumentException("GCM IV must be 12 bytes")
            }
            if (ciphertext.size < GCM_TAG_BYTES || ciphertext.size > MAX_SECRET_PLAINTEXT_BYTES + GCM_TAG_BYTES) {
                throw IllegalArgumentException("Ciphertext size out of bounds")
            }

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(aesKey, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            val aad = "$expectedPackage\u0000$nonce".toByteArray(StandardCharsets.UTF_8)
            cipher.updateAAD(aad)

            plaintextBytes = cipher.doFinal(ciphertext)
            if (plaintextBytes.size > MAX_SECRET_PLAINTEXT_BYTES) {
                throw IllegalArgumentException("Decrypted secret exceeds maximum length")
            }

            // Valid UTF-8 decodes to at most plaintextBytes.size UTF-16 code units.
            val chars = CharArray(plaintextBytes.size)
            plaintextChars = chars

            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val inBuf = ByteBuffer.wrap(plaintextBytes)
            val outBuf = CharBuffer.wrap(chars)

            val decodeResult = decoder.decode(inBuf, outBuf, true)
            if (decodeResult.isError) {
                decodeResult.throwException()
            }
            val flushResult = decoder.flush(outBuf)
            if (flushResult.isError) {
                flushResult.throwException()
            }

            val charLen = outBuf.position()
            return consumer(chars, charLen)
        } finally {
            Arrays.fill(iv, 0.toByte())
            Arrays.fill(ciphertext, 0.toByte())
            plaintextBytes?.let { Arrays.fill(it, 0.toByte()) }
            plaintextChars?.let { Arrays.fill(it, '\u0000') }
        }
    }

    /**
     * Helper primarily for unit tests to produce AES-256-GCM test payloads matching koi-adb.
     */
    internal fun encryptSecretBytes(
        aesKey: ByteArray,
        expectedPackage: String,
        nonce: String,
        plaintext: ByteArray,
        ivOverride: ByteArray? = null
    ): Pair<String, String> {
        require(aesKey.size == 32) { "AES-256 key must be 32 bytes" }
        val iv = ivOverride?.copyOf() ?: ByteArray(GCM_IV_BYTES).also { SecureRandom().nextBytes(it) }
        require(iv.size == GCM_IV_BYTES) { "GCM IV must be 12 bytes" }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(aesKey, "AES"),
            GCMParameterSpec(GCM_TAG_BITS, iv)
        )
        val aad = "$expectedPackage\u0000$nonce".toByteArray(StandardCharsets.UTF_8)
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)

        val encoder = Base64.getEncoder()
        return Pair(encoder.encodeToString(iv), encoder.encodeToString(ciphertext))
    }

    fun bytesToLowerHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }

    fun decodeLowerHex32(hex: String?): ByteArray? {
        if (hex == null || hex.length != 64) return null
        val out = ByteArray(32)
        for (i in 0 until 32) {
            val hi = hexNibble(hex[i * 2])
            val lo = hexNibble(hex[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        else -> -1
    }
}
