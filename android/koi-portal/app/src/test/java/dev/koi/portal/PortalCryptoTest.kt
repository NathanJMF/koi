package dev.koi.portal

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest

class PortalCryptoTest {
    private val validTokenStr = "koi_ptk_" + "a1b2c3d4".repeat(8)
    private val validTokenBytes = validTokenStr.toByteArray(StandardCharsets.US_ASCII)

    @Test
    fun tokenValidationAcceptsExactFormatAndRejectsMalformed() {
        assertTrue(PortalCrypto.isValidTokenBytes(validTokenBytes))
        assertFalse(PortalCrypto.isValidTokenBytes("koi_ptk_${"A".repeat(64)}".toByteArray()))
        assertFalse(PortalCrypto.isValidTokenBytes("koi_ptk_${"a".repeat(63)}".toByteArray()))
        assertFalse(PortalCrypto.isValidTokenBytes("koi_ptk_${"a".repeat(65)}".toByteArray()))
        assertFalse(PortalCrypto.isValidTokenBytes("ftk_${"a".repeat(64)}".toByteArray()))
        assertFalse(PortalCrypto.isValidTokenBytes("koi_ptk_${"g".repeat(64)}".toByteArray()))
    }

    @Test
    fun deriveKeysProducesDistinctDomainSeparatedKeys() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        assertEquals(32, keys.hmacKey.size)
        assertEquals(32, keys.aesKey.size)
        assertFalse(keys.hmacKey.contentEquals(keys.aesKey))

        val expectedHmac = MessageDigest.getInstance("SHA-256")
            .digest(("koi-portal-hmac-v1:$validTokenStr").toByteArray(StandardCharsets.UTF_8))
        val expectedAes = MessageDigest.getInstance("SHA-256")
            .digest(("koi-ime-aes256gcm-v1:$validTokenStr").toByteArray(StandardCharsets.UTF_8))

        assertArrayEquals(expectedHmac, keys.hmacKey)
        assertArrayEquals(expectedAes, keys.aesKey)
    }

    @Test
    fun mutualHmacVerificationAndTamperRejection() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        val cache = PortalCrypto.NonceCache(clock = { 1_700_000_000_000L })
        val body = """{"x":10,"y":20}""".toByteArray(StandardCharsets.UTF_8)
        val nonce = "0123456789abcdef0123456789abcdef"
        val ts = "1700000000000"

        val sig = PortalCrypto.signRequest(keys.hmacKey, "POST", "/v1/action/tap?foo=1", nonce, ts, body)

        // Tampered method, path, query, ts, body must all fail without poisoning nonce cache
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "GET", "/v1/action/tap?foo=1", nonce, ts, sig, body))
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "POST", "/v1/action/tap?foo=2", nonce, ts, sig, body))
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "POST", "/v1/action/tap?foo=1", nonce, "1700000000001", sig, body))
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "POST", "/v1/action/tap?foo=1", nonce, ts, sig, """{"x":11,"y":20}""".toByteArray()))
        assertEquals(0, cache.size())

        // Genuine request succeeds once
        assertTrue(PortalCrypto.verifyRequest(keys.hmacKey, cache, "POST", "/v1/action/tap?foo=1", nonce, ts, sig, body))
        assertEquals(1, cache.size())

        // Replay of the exact same nonce is rejected
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "POST", "/v1/action/tap?foo=1", nonce, ts, sig, body))

        // Response HMAC verification
        val respBody = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
        val respHmac = PortalCrypto.signResponse(keys.hmacKey, nonce, 200, respBody)
        assertTrue(PortalCrypto.verifyResponseHmac(keys.hmacKey, nonce, 200, respBody, respHmac))
        assertFalse(PortalCrypto.verifyResponseHmac(keys.hmacKey, nonce, 401, respBody, respHmac))
        assertFalse(PortalCrypto.verifyResponseHmac(keys.hmacKey, "ffffffffffffffffffffffffffffffff", 200, respBody, respHmac))
        assertFalse(PortalCrypto.verifyResponseHmac(keys.hmacKey, nonce, 200, """{"ok":false}""".toByteArray(), respHmac))
    }

    @Test
    fun clockOffsetAnchorsOnFirstValidRequestAndEnforcesSkewWindow() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        var deviceNowMs = 1_700_000_000_000L
        val cache = PortalCrypto.NonceCache(maxSkewMs = 300_000L, clock = { deviceNowMs })

        // Simulate paused AVD with 2-hour clock drift between host and device
        val hostBaseMs = deviceNowMs + 7_200_000L
        val n1 = "11111111111111111111111111111111"
        val sig1 = PortalCrypto.signRequest(keys.hmacKey, "GET", "/v1/health", n1, hostBaseMs.toString(), ByteArray(0))
        assertTrue(PortalCrypto.verifyRequest(keys.hmacKey, cache, "GET", "/v1/health", n1, hostBaseMs.toString(), sig1, ByteArray(0)))

        // Request 10s later with matching offset passes
        deviceNowMs += 10_000L
        val hostT2 = hostBaseMs + 10_000L
        val n2 = "22222222222222222222222222222222"
        val sig2 = PortalCrypto.signRequest(keys.hmacKey, "GET", "/v1/health", n2, hostT2.toString(), ByteArray(0))
        assertTrue(PortalCrypto.verifyRequest(keys.hmacKey, cache, "GET", "/v1/health", n2, hostT2.toString(), sig2, ByteArray(0)))

        // Stale request > 300s behind anchored clock is rejected
        val staleTs = (hostT2 - 301_000L).toString()
        val n3 = "33333333333333333333333333333333"
        val sig3 = PortalCrypto.signRequest(keys.hmacKey, "GET", "/v1/health", n3, staleTs, ByteArray(0))
        assertFalse(PortalCrypto.verifyRequest(keys.hmacKey, cache, "GET", "/v1/health", n3, staleTs, sig3, ByteArray(0)))
    }

    @Test
    fun nonceCacheIsBoundedTo2048Entries() {
        val cache = PortalCrypto.NonceCache(maxSize = 2048, clock = { 1_700_000_000_000L })
        for (i in 0 until 2100) {
            val nonce = String.format("%032x", i)
            assertTrue(cache.checkAndRecord(nonce, 1_700_000_000_000L))
        }
        assertEquals(2048, cache.size())
    }

    @Test
    fun aesGcmDecryptsIntoCharArrayAndZeroizesInFinally() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        val expectedPkg = "com.example.bank"
        val nonce = "abcdef0123456789abcdef0123456789"
        val secretUtf8 = "P@ssw0rd-\u00e9-\u2603!".toByteArray(StandardCharsets.UTF_8)

        val (ivB64, ctB64) = PortalCrypto.encryptSecretBytes(keys.aesKey, expectedPkg, nonce, secretUtf8)

        var capturedBuffer: CharArray? = null
        var capturedLen = 0
        val observedChars = ArrayList<Char>()

        PortalCrypto.decryptSecretToChars(
            aesKey = keys.aesKey,
            expectedPackage = expectedPkg,
            nonce = nonce,
            ivB64 = ivB64,
            ciphertextB64 = ctB64
        ) { chars, len ->
            capturedBuffer = chars
            capturedLen = len
            for (i in 0 until len) {
                observedChars.add(chars[i])
            }
        }

        assertEquals("P@ssw0rd-\u00e9-\u2603!", String(observedChars.toCharArray()))
        assertTrue(capturedLen > 0)
        // Buffer MUST be completely zeroized after callback returns!
        val buf = capturedBuffer!!
        for (c in buf) {
            assertEquals('\u0000', c)
        }
    }

    @Test
    fun aesGcmZeroizesCharArrayEvenWhenConsumerThrows() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        val expectedPkg = "com.example.app"
        val nonce = "abcdef0123456789abcdef0123456789"
        val (ivB64, ctB64) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            expectedPkg,
            nonce,
            "TopSecret999".toByteArray(StandardCharsets.UTF_8)
        )

        var capturedBuffer: CharArray? = null
        try {
            PortalCrypto.decryptSecretToChars(
                aesKey = keys.aesKey,
                expectedPackage = expectedPkg,
                nonce = nonce,
                ivB64 = ivB64,
                ciphertextB64 = ctB64
            ) { chars, _ ->
                capturedBuffer = chars
                throw IllegalStateException("simulated failure")
            }
            fail("Expected exception")
        } catch (e: IllegalStateException) {
            assertEquals("simulated failure", e.message)
        }

        val buf = capturedBuffer!!
        for (c in buf) {
            assertEquals('\u0000', c)
        }
    }

    @Test
    fun aesGcmRejectsAadPackageOrNonceMismatch() {
        val keys = PortalCrypto.deriveKeys(validTokenBytes)
        val (ivB64, ctB64) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            "com.example.good",
            "11111111111111111111111111111111",
            "secret".toByteArray(StandardCharsets.UTF_8)
        )

        // Wrong expectedPackage in AAD
        try {
            PortalCrypto.decryptSecretToChars(
                aesKey = keys.aesKey,
                expectedPackage = "com.example.evil",
                nonce = "11111111111111111111111111111111",
                ivB64 = ivB64,
                ciphertextB64 = ctB64
            ) { _, _ -> }
            fail("Expected GeneralSecurityException on AAD package mismatch")
        } catch (_: GeneralSecurityException) {
            // Expected
        }

        // Wrong nonce in AAD
        try {
            PortalCrypto.decryptSecretToChars(
                aesKey = keys.aesKey,
                expectedPackage = "com.example.good",
                nonce = "22222222222222222222222222222222",
                ivB64 = ivB64,
                ciphertextB64 = ctB64
            ) { _, _ -> }
            fail("Expected GeneralSecurityException on AAD nonce mismatch")
        } catch (_: GeneralSecurityException) {
            // Expected
        }

        // Wrong key (using hmacKey instead of aesKey)
        assertNotEquals(keys.hmacKey.toList(), keys.aesKey.toList())
        try {
            PortalCrypto.decryptSecretToChars(
                aesKey = keys.hmacKey,
                expectedPackage = "com.example.good",
                nonce = "11111111111111111111111111111111",
                ivB64 = ivB64,
                ciphertextB64 = ctB64
            ) { _, _ -> }
            fail("Expected GeneralSecurityException on wrong key")
        } catch (_: GeneralSecurityException) {
            // Expected
        }
    }
}
