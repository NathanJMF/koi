package dev.koi.portal

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Socket
import java.nio.charset.StandardCharsets

class LoopbackServerTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private lateinit var tokenStore: TokenStore
    private lateinit var bridge: FakePortalBridge
    private lateinit var server: LoopbackServer
    private lateinit var mediaDir: File

    private val sessionToken = "koi_ptk_" + "deadbeef".repeat(8)
    private lateinit var keys: PortalCrypto.DerivedKeys
    private var nonceCounter = 1

    private class FakePortalBridge : PortalBridge {
        var editorPackage: String? = "com.example.login"
        var focusTaintSucceeds: Boolean = true
        var lastSecretCharsRef: CharArray? = null
        var lastObservedSecret: String? = null
        var lastPlainText: String? = null
        var lastLaunchedPkg: String? = null
        var lastOpenedUrl: String? = null
        var lastScannedPath: String? = null
        val taintRegistry = TaintRegistry()

        override fun health(): HealthSnapshot = HealthSnapshot(
            accessibilityReady = true,
            imeReady = true,
            sdkInt = 34
        )

        override fun tree(): TreeResult {
            val raw = listOf(
                UiNodeSnapshot(
                    nodeId = "n0",
                    windowId = 1,
                    packageName = "com.example.login",
                    className = "android.widget.EditText",
                    viewIdResourceName = "com.example.login:id/pw",
                    uniqueId = "u0",
                    text = "secret-value",
                    contentDescription = "Password",
                    hintText = "Enter password",
                    stateDescription = "",
                    tooltipText = "",
                    bounds = RectBounds(40, 300, 640, 88),
                    clickable = true,
                    longClickable = false,
                    editable = true,
                    focusable = true,
                    focused = true,
                    scrollable = false,
                    checkable = false,
                    checked = false,
                    selected = false,
                    enabled = true,
                    visibleToUser = true,
                    isPassword = true,
                    inWebView = false
                )
            )
            val redacted = TreeRedactor.redact(raw, taintRegistry)
            return TreeResult.Success(
                packageName = "com.example.login",
                activityName = "com.example.login.LoginActivity",
                screenWidth = 720,
                screenHeight = 1280,
                inWebView = false,
                nodes = redacted.nodes,
                redactionRects = redacted.redactionRects
            )
        }

        override fun tap(x: Int, y: Int): GestureOutcome =
            GestureOutcome.Dispatched(x = CoordinateClamper.clamp(x, 720), y = CoordinateClamper.clamp(y, 1280), durationMs = 50)

        override fun longPress(x: Int, y: Int, durationMs: Int): GestureOutcome =
            GestureOutcome.Dispatched(x = x, y = y, durationMs = durationMs)

        override fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Int): GestureOutcome =
            GestureOutcome.Dispatched(x = x1, y = y1, x2 = x2, y2 = y2, durationMs = durationMs)

        override fun touch(action: String, x: Int, y: Int, durationMs: Int): GestureOutcome =
            GestureOutcome.Dispatched(x = x, y = y, durationMs = durationMs, action = action)

        override fun globalAction(action: String): GlobalActionOutcome =
            GlobalActionOutcome.Performed(action = action, performed = true)

        override fun focus(nodeId: String?, x: Int?, y: Int?): FocusOutcome =
            FocusOutcome.Result(focused = true, packageName = editorPackage, inWebView = false)

        override fun launchApp(packageName: String): AppLaunchOutcome {
            lastLaunchedPkg = packageName
            return AppLaunchOutcome.Launched(packageName)
        }

        override fun openUrl(url: String): OpenUrlOutcome {
            lastOpenedUrl = url
            return OpenUrlOutcome.Opened(url)
        }

        override fun scanMedia(canonicalFile: File): MediaScanOutcome {
            lastScannedPath = canonicalFile.path
            return MediaScanOutcome.Scanned(canonicalFile.path, true, "content://media/external/video/media/1")
        }

        override fun imeStatus(): ImeStatusSnapshot = ImeStatusSnapshot(
            imeReady = true,
            inputConnectionReady = editorPackage != null,
            editorPackage = editorPackage
        )

        override fun commitPlainText(text: String, clear: Boolean, submit: Boolean): CommitOutcome {
            lastPlainText = text
            return CommitOutcome.Committed(tainted = false, packageName = editorPackage)
        }

        override fun commitSecretChars(
            expectedPackage: String,
            chars: CharArray,
            length: Int,
            clear: Boolean
        ): CommitOutcome {
            if (editorPackage != expectedPackage) {
                return CommitOutcome.Error(409, "package_mismatch", "Package mismatch")
            }
            if (!focusTaintSucceeds) {
                return CommitOutcome.Error(409, "no_focused_input", "No focused input")
            }
            lastSecretCharsRef = chars
            lastObservedSecret = String(chars, 0, length)
            return CommitOutcome.Committed(tainted = true, packageName = editorPackage)
        }
    }

    @Before
    fun setUp() {
        mediaDir = tempFolder.newFolder("DCIM", "Koi")
        tokenStore = TokenStore()
        bridge = FakePortalBridge()
        keys = PortalCrypto.deriveKeys(sessionToken.toByteArray(StandardCharsets.US_ASCII))
        server = LoopbackServer(
            tokenStore = tokenStore,
            bridge = bridge,
            port = 0,
            allowedMediaDir = mediaDir
        )
        server.start()
    }

    @After
    fun tearDown() {
        server.stop()
    }

    private fun nextNonce(): String = String.format("%032x", nonceCounter++)

    private data class RawResponse(
        val status: Int,
        val headers: Map<String, String>,
        val body: ByteArray
    )

    private fun sendRawRequest(
        method: String,
        target: String,
        headers: Map<String, String>,
        body: ByteArray = ByteArray(0),
        contentLengthOverride: Long? = null
    ): RawResponse {
        Socket("127.0.0.1", server.boundPort).use { sock ->
            sock.soTimeout = 5000
            val out = sock.getOutputStream()
            val req = StringBuilder()
            req.append("$method $target HTTP/1.1\r\n")
            req.append("Host: 127.0.0.1:${server.boundPort}\r\n")
            val cl = contentLengthOverride ?: body.size.toLong()
            if (cl > 0 || method == "POST") {
                req.append("Content-Length: $cl\r\n")
            }
            for ((k, v) in headers) {
                req.append("$k: $v\r\n")
            }
            req.append("\r\n")
            out.write(req.toString().toByteArray(StandardCharsets.ISO_8859_1))
            if (contentLengthOverride == null && body.isNotEmpty()) {
                out.write(body)
            }
            out.flush()

            val input = BufferedInputStream(sock.getInputStream())
            val headerBytes = ByteArrayOutputStream()
            var state = 0
            while (true) {
                val b = input.read()
                if (b == -1) break
                headerBytes.write(b)
                state = when (state) {
                    0 -> if (b == '\r'.code) 1 else 0
                    1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                    2 -> if (b == '\r'.code) 3 else 0
                    3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                    else -> 4
                }
                if (state == 4) break
            }

            val lines = String(headerBytes.toByteArray(), StandardCharsets.ISO_8859_1).split("\r\n")
            val statusCode = lines[0].split(' ')[1].toInt()
            val respHeaders = HashMap<String, String>()
            for (i in 1 until lines.size) {
                val line = lines[i]
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) {
                    respHeaders[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
                }
            }
            val respLen = respHeaders["content-length"]?.toInt() ?: 0
            val respBody = ByteArray(respLen)
            var off = 0
            while (off < respLen) {
                val n = input.read(respBody, off, respLen - off)
                if (n == -1) break
                off += n
            }
            return RawResponse(statusCode, respHeaders, respBody)
        }
    }

    private fun sendSigned(method: String, target: String, jsonBody: String? = null, nonce: String = nextNonce()): Pair<String, RawResponse> {
        val bodyBytes = jsonBody?.toByteArray(StandardCharsets.UTF_8) ?: ByteArray(0)
        val ts = System.currentTimeMillis().toString()
        val hmac = PortalCrypto.signRequest(keys.hmacKey, method, target, nonce, ts, bodyBytes)
        val resp = sendRawRequest(
            method = method,
            target = target,
            headers = mapOf(
                "X-Koi-Nonce" to nonce,
                "X-Koi-Ts" to ts,
                "X-Koi-Hmac" to hmac
            ),
            body = bodyBytes
        )
        return Pair(nonce, resp)
    }

    @Test
    fun unprovisionedServerFailsClosed401() {
        val resp = sendRawRequest("GET", "/v1/health", emptyMap())
        assertEquals(401, resp.status)
        assertNull(resp.headers["x-koi-server-hmac"])
        val json = JSONObject(String(resp.body, StandardCharsets.UTF_8))
        assertFalse(json.getBoolean("ok"))
        assertEquals("portal_unprovisioned", json.getString("error"))
    }

    @Test
    fun unauthenticatedAndBadHmacReturn401WithoutServerHmac() {
        tokenStore.installTokenBytesForTest(sessionToken.toByteArray(StandardCharsets.US_ASCII))

        // Missing auth headers -> 401 WITHOUT X-Koi-Server-Hmac (never act as a signing oracle).
        val unauth = sendRawRequest("GET", "/v1/health", emptyMap())
        assertEquals(401, unauth.status)
        assertNull(unauth.headers["x-koi-server-hmac"])

        // Bad HMAC -> 401 WITHOUT X-Koi-Server-Hmac.
        val nonce = nextNonce()
        val bad = sendRawRequest(
            method = "GET",
            target = "/v1/health",
            headers = mapOf(
                "X-Koi-Nonce" to nonce,
                "X-Koi-Ts" to System.currentTimeMillis().toString(),
                "X-Koi-Hmac" to "00".repeat(32)
            )
        )
        assertEquals(401, bad.status)
        assertNull(bad.headers["x-koi-server-hmac"])
    }

    @Test
    fun validHmacHealthTreeAndReplayRejection() {
        tokenStore.installTokenBytesForTest(sessionToken.toByteArray(StandardCharsets.US_ASCII))

        val (nonce, resp) = sendSigned("GET", "/v1/health")
        assertEquals(200, resp.status)
        assertTrue(PortalCrypto.verifyResponseHmac(keys.hmacKey, nonce, 200, resp.body, resp.headers["x-koi-server-hmac"]))
        val json = JSONObject(String(resp.body, StandardCharsets.UTF_8))
        assertTrue(json.getBoolean("ok"))
        assertEquals("koi-portal", json.getString("service"))
        assertTrue(json.getBoolean("accessibilityReady"))
        assertTrue(json.getBoolean("imeReady"))
        assertEquals(34, json.getInt("sdkInt"))

        // Replay of exact same nonce MUST return 401
        val (_, replay) = sendSigned("GET", "/v1/health", nonce = nonce)
        assertEquals(401, replay.status)

        // GET /v1/tree returns redacted password node and redactionRects
        val (treeNonce, treeResp) = sendSigned("GET", "/v1/tree")
        assertEquals(200, treeResp.status)
        assertTrue(PortalCrypto.verifyResponseHmac(keys.hmacKey, treeNonce, 200, treeResp.body, treeResp.headers["x-koi-server-hmac"]))
        val treeJson = JSONObject(String(treeResp.body, StandardCharsets.UTF_8))
        assertEquals("com.example.login", treeJson.getString("packageName"))
        val node0 = treeJson.getJSONArray("nodes").getJSONObject(0)
        assertEquals("", node0.getString("text"))
        assertEquals("", node0.getString("contentDescription"))
        assertEquals("", node0.getString("hintText"))
        assertTrue(node0.getBoolean("tainted"))
        assertEquals(1, treeJson.getJSONArray("redactionRects").length())
    }

    @Test
    fun oversizedBodyOver256KiBReturns413() {
        tokenStore.installTokenBytesForTest(sessionToken.toByteArray(StandardCharsets.US_ASCII))
        val nonce = nextNonce()
        val resp = sendRawRequest(
            method = "POST",
            target = "/v1/ime/commit-text",
            headers = mapOf(
                "X-Koi-Nonce" to nonce,
                "X-Koi-Ts" to System.currentTimeMillis().toString(),
                "X-Koi-Hmac" to "00".repeat(32)
            ),
            contentLengthOverride = (256 * 1024 + 1).toLong()
        )
        assertEquals(413, resp.status)
        assertNull(resp.headers["x-koi-server-hmac"])
    }

    @Test
    fun encryptedImeCommitEndToEndAndFailClosedCases() {
        tokenStore.installTokenBytesForTest(sessionToken.toByteArray(StandardCharsets.US_ASCII))

        // 1. Valid encrypted secret commit
        val nonce1 = nextNonce()
        val (iv1, ct1) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            "com.example.login",
            nonce1,
            "MyKeeperSecret!".toByteArray(StandardCharsets.UTF_8)
        )
        val payload1 = JSONObject()
            .put("expectedPackage", "com.example.login")
            .put("ivB64", iv1)
            .put("ciphertextB64", ct1)
            .put("clear", true)
            .toString()
        val (_, resp1) = sendSigned("POST", "/v1/ime/commit-text", payload1, nonce = nonce1)
        assertEquals(200, resp1.status)
        assertTrue(PortalCrypto.verifyResponseHmac(keys.hmacKey, nonce1, 200, resp1.body, resp1.headers["x-koi-server-hmac"]))
        assertEquals("MyKeeperSecret!", bridge.lastObservedSecret)
        // Verify backing CharArray was zeroized after commitSecretChars returned!
        assertNotNull(bridge.lastSecretCharsRef)
        for (c in bridge.lastSecretCharsRef!!) {
            assertEquals('\u0000', c)
        }

        // 2. Package mismatch returns 409 package_mismatch
        bridge.editorPackage = "com.other.app"
        val nonce2 = nextNonce()
        val (iv2, ct2) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            "com.example.login",
            nonce2,
            "AnotherSecret".toByteArray(StandardCharsets.UTF_8)
        )
        val payload2 = JSONObject()
            .put("expectedPackage", "com.example.login")
            .put("ivB64", iv2)
            .put("ciphertextB64", ct2)
            .toString()
        val (_, resp2) = sendSigned("POST", "/v1/ime/commit-text", payload2, nonce = nonce2)
        assertEquals(409, resp2.status)
        assertEquals("package_mismatch", JSONObject(String(resp2.body, StandardCharsets.UTF_8)).getString("error"))

        // 3. No focused input returns 409 no_focused_input
        bridge.editorPackage = "com.example.login"
        bridge.focusTaintSucceeds = false
        val nonce3 = nextNonce()
        val (iv3, ct3) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            "com.example.login",
            nonce3,
            "AnotherSecret".toByteArray(StandardCharsets.UTF_8)
        )
        val payload3 = JSONObject()
            .put("expectedPackage", "com.example.login")
            .put("ivB64", iv3)
            .put("ciphertextB64", ct3)
            .toString()
        val (_, resp3) = sendSigned("POST", "/v1/ime/commit-text", payload3, nonce = nonce3)
        assertEquals(409, resp3.status)
        assertEquals("no_focused_input", JSONObject(String(resp3.body, StandardCharsets.UTF_8)).getString("error"))

        // 4. Wrong AAD nonce returns 400 decrypt_failed
        bridge.focusTaintSucceeds = true
        val nonce4 = nextNonce()
        val (iv4, ct4) = PortalCrypto.encryptSecretBytes(
            keys.aesKey,
            "com.example.login",
            "ffffffffffffffffffffffffffffffff", // wrong nonce!
            "AnotherSecret".toByteArray(StandardCharsets.UTF_8)
        )
        val payload4 = JSONObject()
            .put("expectedPackage", "com.example.login")
            .put("ivB64", iv4)
            .put("ciphertextB64", ct4)
            .toString()
        val (_, resp4) = sendSigned("POST", "/v1/ime/commit-text", payload4, nonce = nonce4)
        assertEquals(400, resp4.status)
        assertEquals("decrypt_failed", JSONObject(String(resp4.body, StandardCharsets.UTF_8)).getString("error"))
    }

    @Test
    fun appLaunchOpenUrlAndMediaScanValidation() {
        tokenStore.installTokenBytesForTest(sessionToken.toByteArray(StandardCharsets.US_ASCII))

        // Valid app launch
        val (_, launchOk) = sendSigned("POST", "/v1/app/launch", """{"packageName":"com.example.app"}""")
        assertEquals(200, launchOk.status)
        assertEquals("com.example.app", bridge.lastLaunchedPkg)

        // Invalid app launch
        val (_, launchBad) = sendSigned("POST", "/v1/app/launch", """{"packageName":"bad;pkg"}""")
        assertEquals(400, launchBad.status)

        // Valid URL
        val (_, urlOk) = sendSigned("POST", "/v1/app/open-url", """{"url":"https://example.com/demo"}""")
        assertEquals(200, urlOk.status)
        assertEquals("https://example.com/demo", bridge.lastOpenedUrl)

        // Invalid URL scheme
        val (_, urlBad) = sendSigned("POST", "/v1/app/open-url", """{"url":"javascript:alert(1)"}""")
        assertEquals(400, urlBad.status)

        // Valid media scan
        val mediaFile = File(mediaDir, "clip_01.mp4").apply { writeText("mp4") }
        val (_, scanOk) = sendSigned(
            "POST",
            "/v1/media/scan",
            JSONObject().put("path", mediaFile.path).toString()
        )
        assertEquals(200, scanOk.status)
        assertEquals(mediaFile.canonicalPath, bridge.lastScannedPath)

        // Invalid traversal media scan
        val (_, scanBad) = sendSigned(
            "POST",
            "/v1/media/scan",
            JSONObject().put("path", "${mediaDir.path}/../escape.mp4").toString()
        )
        assertEquals(400, scanBad.status)
    }
}
