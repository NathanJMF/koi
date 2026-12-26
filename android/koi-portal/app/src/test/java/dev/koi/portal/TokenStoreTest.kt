package dev.koi.portal

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets

class TokenStoreTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private val token1 = "koi_ptk_" + "11".repeat(32)
    private val token2 = "koi_ptk_" + "22".repeat(32)

    @Test
    fun failsClosedWhenNoTokenLoaded() {
        val store = TokenStore()
        assertFalse(store.isProvisioned())
        assertNull(store.currentKeysCopy())
    }

    @Test
    fun tier1LoadsDerivesKeysUnlinksFileAndNoOpsOnMissingReload() {
        val filesDir = tempFolder.newFolder("files")
        val extDir = tempFolder.newFolder("ext")
        val tokenFile = File(filesDir, TokenStore.TOKEN_FILENAME)
        tokenFile.writeText("$token1\n", StandardCharsets.US_ASCII)

        val store = TokenStore()
        assertTrue(store.reload(filesDir, extDir, sdkInt = 28))
        assertTrue(store.isProvisioned())
        assertFalse(tokenFile.exists())

        val keys1 = store.currentKeysCopy()
        assertNotNull(keys1)
        val expected = PortalCrypto.deriveKeys(token1.toByteArray(StandardCharsets.US_ASCII))
        assertArrayEquals(expected.hmacKey, keys1!!.hmacKey)
        assertArrayEquals(expected.aesKey, keys1.aesKey)

        // Reload with no token file MUST be a strict no-op (never clears RAM token!)
        assertFalse(store.reload(filesDir, extDir, sdkInt = 34))
        assertTrue(store.isProvisioned())
        val keysAfterNoop = store.currentKeysCopy()
        assertNotNull(keysAfterNoop)
        assertArrayEquals(expected.hmacKey, keysAfterNoop!!.hmacKey)

        // Reload with corrupt token file MUST also be a strict no-op (active RAM token preserved)
        tokenFile.writeText("not_a_valid_token", StandardCharsets.US_ASCII)
        assertFalse(store.reload(filesDir, extDir, sdkInt = 34))
        assertFalse(tokenFile.exists())
        assertArrayEquals(expected.hmacKey, store.currentKeysCopy()!!.hmacKey)
    }

    @Test
    fun tier2RequiresSdk30OrHigher() {
        val filesDir = tempFolder.newFolder("files2")
        val extDir = tempFolder.newFolder("ext2")
        val tier2File = File(extDir, TokenStore.TOKEN_FILENAME)
        tier2File.writeText(token1, StandardCharsets.US_ASCII)

        val store = TokenStore()
        // API 29 MUST ignore Tier 2 external files directory!
        assertFalse(store.reload(filesDir, extDir, sdkInt = 29))
        assertFalse(store.isProvisioned())
        assertTrue(tier2File.exists())

        // API 30 accepts Tier 2 and unlinks it
        assertTrue(store.reload(filesDir, extDir, sdkInt = 30))
        assertTrue(store.isProvisioned())
        assertFalse(tier2File.exists())
    }

    @Test
    fun reloadResetsNonceCacheButNeverClearsTaintRegistry() {
        val filesDir = tempFolder.newFolder("files3")
        val taintRegistry = TaintRegistry()
        val identity = NodeIdentity(
            windowId = 7,
            packageName = "com.example.login",
            className = "android.widget.EditText",
            viewIdResourceName = "com.example.login:id/totp",
            uniqueId = "u-42",
            bounds = RectBounds(10, 20, 300, 60)
        )
        taintRegistry.markTainted(identity)

        val store = TokenStore()
        File(filesDir, TokenStore.TOKEN_FILENAME).writeText(token1, StandardCharsets.US_ASCII)
        assertTrue(store.reload(filesDir, null, sdkInt = 34))
        assertTrue(store.nonceCache.checkAndRecord("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1_700_000_000_000L))
        assertEquals(1, store.nonceCache.size())

        // Rotate to token2
        File(filesDir, TokenStore.TOKEN_FILENAME).writeText(token2, StandardCharsets.US_ASCII)
        assertTrue(store.reload(filesDir, null, sdkInt = 34))

        // Nonce cache was reset, keys rotated, TaintRegistry untouched
        assertEquals(0, store.nonceCache.size())
        assertArrayEquals(
            PortalCrypto.deriveKeys(token2.toByteArray(StandardCharsets.US_ASCII)).hmacKey,
            store.currentKeysCopy()!!.hmacKey
        )
        assertTrue(taintRegistry.isTainted(identity))
    }
}
