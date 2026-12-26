package dev.koi.portal

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Bounded loopback-only HTTP/1.1 server (`127.0.0.1:17499` by default) enforcing mutual
 * HMAC-SHA256 authentication on every request and response, strict header/body caps,
 * and zero secret logging.
 */
class LoopbackServer(
    private val tokenStore: TokenStore,
    private val bridge: PortalBridge,
    private val port: Int = DEFAULT_PORT,
    private val allowedMediaDir: File = File(MediaPathValidator.DEFAULT_MEDIA_DIR)
) {
    companion object {
        const val DEFAULT_PORT = 17499
        const val PORTAL_SERVICE_NAME = "koi-portal"
        const val PORTAL_VERSION = "0.1.0"

        const val MAX_WORKERS = 8
        const val MAX_QUEUED_CONNECTIONS = 16
        const val SOCKET_TIMEOUT_MS = 5000
        const val MAX_HEADER_BYTES = 8 * 1024
        const val MAX_BODY_BYTES = 256 * 1024

        const val HEADER_NONCE = "x-koi-nonce"
        const val HEADER_TS = "x-koi-ts"
        const val HEADER_HMAC = "x-koi-hmac"
        const val HEADER_SERVER_HMAC = "X-Koi-Server-Hmac"
    }

    private val running = AtomicBoolean(false)
    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var acceptThread: Thread? = null
    @Volatile
    private var executor: ThreadPoolExecutor? = null

    val boundPort: Int
        get() = serverSocket?.localPort ?: -1

    fun isRunning(): Boolean = running.get()

    @Synchronized
    fun start() {
        if (running.get()) return
        val loopback = InetAddress.getByName("127.0.0.1")
        val ss = ServerSocket(port, 32, loopback)
        serverSocket = ss

        val counter = AtomicInteger(1)
        val pool = ThreadPoolExecutor(
            MAX_WORKERS,
            MAX_WORKERS,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(MAX_QUEUED_CONNECTIONS),
            ThreadFactory { r ->
                Thread(r, "koi-portal-http-${counter.getAndIncrement()}").apply {
                    isDaemon = true
                }
            },
            ThreadPoolExecutor.AbortPolicy()
        )
        executor = pool
        running.set(true)

        val thread = Thread({ acceptLoop(ss, pool) }, "koi-portal-accept").apply {
            isDaemon = true
        }
        acceptThread = thread
        thread.start()
    }

    @Synchronized
    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try {
            serverSocket?.close()
        } catch (_: IOException) {
        }
        serverSocket = null
        executor?.shutdownNow()
        executor = null
        acceptThread?.interrupt()
        acceptThread = null
    }

    private fun acceptLoop(ss: ServerSocket, pool: ThreadPoolExecutor) {
        while (running.get()) {
            val socket = try {
                ss.accept()
            } catch (_: SocketException) {
                break
            } catch (_: IOException) {
                if (!running.get()) break
                continue
            }

            try {
                pool.execute { handleConnection(socket) }
            } catch (_: RejectedExecutionException) {
                try {
                    socket.soTimeout = 1000
                    writeHttpResponse(
                        out = socket.getOutputStream(),
                        statusCode = 503,
                        bodyBytes = errorJson("server_busy", "Too many concurrent requests"),
                        hmacKey = null,
                        nonce = null
                    )
                } catch (_: Exception) {
                } finally {
                    closeQuietly(socket)
                }
            }
        }
    }

    private data class ParsedRequest(
        val method: String,
        val target: String,
        val path: String,
        val headers: Map<String, String>,
        val body: ByteArray
    )

    private sealed class ParseOutcome {
        data class Ok(val request: ParsedRequest) : ParseOutcome()
        data class Error(
            val statusCode: Int,
            val code: String,
            val message: String,
            val nonce: String? = null
        ) : ParseOutcome()
    }

    private fun handleConnection(socket: Socket) {
        var keysCopy: PortalCrypto.DerivedKeys? = null
        try {
            socket.soTimeout = SOCKET_TIMEOUT_MS
            val input = BufferedInputStream(socket.getInputStream(), 4096)
            val output = socket.getOutputStream()

            val parsed = parseHttpRequest(input)
            keysCopy = tokenStore.currentKeysCopy()

            when (parsed) {
                is ParseOutcome.Error -> {
                    // Never sign pre-auth parse errors with X-Koi-Server-Hmac.
                    writeHttpResponse(
                        out = output,
                        statusCode = parsed.statusCode,
                        bodyBytes = errorJson(parsed.code, parsed.message),
                        hmacKey = null,
                        nonce = null
                    )
                    return
                }
                is ParseOutcome.Ok -> {
                    val req = parsed.request
                    val nonce = req.headers[HEADER_NONCE]
                    val ts = req.headers[HEADER_TS]
                    val hmac = req.headers[HEADER_HMAC]

                    if (keysCopy == null) {
                        writeHttpResponse(
                            out = output,
                            statusCode = 401,
                            bodyBytes = errorJson("portal_unprovisioned", "Session token not loaded"),
                            hmacKey = null,
                            nonce = null
                        )
                        return
                    }

                    val verified = PortalCrypto.verifyRequest(
                        hmacKey = keysCopy.hmacKey,
                        nonceCache = tokenStore.nonceCache,
                        method = req.method,
                        requestTarget = req.target,
                        nonce = nonce,
                        ts = ts,
                        providedHmacHex = hmac,
                        body = req.body
                    )
                    if (!verified) {
                        // Never sign unauthenticated 401 responses with X-Koi-Server-Hmac.
                        writeHttpResponse(
                            out = output,
                            statusCode = 401,
                            bodyBytes = errorJson("unauthorized", "Invalid or replayed request authentication"),
                            hmacKey = null,
                            nonce = null
                        )
                        return
                    }

                    val (statusCode, respBody) = dispatchRoute(req, keysCopy, nonce!!)
                    writeHttpResponse(
                        out = output,
                        statusCode = statusCode,
                        bodyBytes = respBody,
                        hmacKey = keysCopy.hmacKey,
                        nonce = nonce
                    )
                }
            }
        } catch (_: SocketTimeoutException) {
            // Timed out waiting on peer; close socket cleanly.
        } catch (_: IOException) {
            // Peer closed or network error; close socket cleanly.
        } catch (_: Exception) {
            // Never leak stack traces or request payloads.
        } finally {
            keysCopy?.zeroize()
            closeQuietly(socket)
        }
    }

    private fun parseHttpRequest(input: InputStream): ParseOutcome {
        val headerBuf = ByteArrayOutputStream(512)
        var state = 0 // 0=none, 1=\r, 2=\r\n, 3=\r\n\r, 4=\r\n\r\n
        while (true) {
            val b = input.read()
            if (b == -1) {
                return ParseOutcome.Error(400, "bad_request", "Incomplete HTTP request")
            }
            if (headerBuf.size() >= MAX_HEADER_BYTES) {
                return ParseOutcome.Error(431, "headers_too_large", "HTTP headers exceed 8 KiB limit")
            }
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 4
            }
            if (state == 4) break
        }

        val headerStr = String(headerBuf.toByteArray(), StandardCharsets.ISO_8859_1)
        val lines = headerStr.split("\r\n")
        if (lines.isEmpty() || lines[0].isEmpty()) {
            return ParseOutcome.Error(400, "bad_request", "Missing HTTP request line")
        }

        val requestLineParts = lines[0].split(' ')
        if (requestLineParts.size != 3) {
            return ParseOutcome.Error(400, "bad_request", "Malformed HTTP request line")
        }
        val method = requestLineParts[0]
        val target = requestLineParts[1]
        val version = requestLineParts[2]
        if (!version.startsWith("HTTP/1.")) {
            return ParseOutcome.Error(505, "http_version_not_supported", "Only HTTP/1.x is supported")
        }
        if (!target.startsWith("/")) {
            return ParseOutcome.Error(400, "bad_request", "Invalid request target")
        }

        val headers = HashMap<String, String>()
        var contentLength: Long? = null

        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) {
                return ParseOutcome.Error(400, "bad_request", "Malformed HTTP header")
            }
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()

            if (name == "transfer-encoding") {
                return ParseOutcome.Error(
                    411,
                    "length_required",
                    "Chunked transfer encoding is not supported",
                    nonce = headers[HEADER_NONCE]
                )
            }
            if (name == "content-length") {
                val parsedLen = value.toLongOrNull()
                if (parsedLen == null || parsedLen < 0L) {
                    return ParseOutcome.Error(
                        400,
                        "invalid_content_length",
                        "Invalid Content-Length header",
                        nonce = headers[HEADER_NONCE]
                    )
                }
                if (contentLength != null && contentLength != parsedLen) {
                    return ParseOutcome.Error(
                        400,
                        "duplicate_content_length",
                        "Conflicting Content-Length headers",
                        nonce = headers[HEADER_NONCE]
                    )
                }
                contentLength = parsedLen
            } else {
                headers[name] = value
            }
        }

        val bodyLenLong = contentLength ?: 0L
        if (bodyLenLong > MAX_BODY_BYTES.toLong()) {
            return ParseOutcome.Error(
                413,
                "payload_too_large",
                "Request body exceeds 256 KiB limit",
                nonce = headers[HEADER_NONCE]
            )
        }
        val bodyLen = bodyLenLong.toInt()

        val body = ByteArray(bodyLen)
        var offset = 0
        while (offset < bodyLen) {
            val read = input.read(body, offset, bodyLen - offset)
            if (read == -1) {
                return ParseOutcome.Error(
                    400,
                    "incomplete_body",
                    "Unexpected EOF while reading request body",
                    nonce = headers[HEADER_NONCE]
                )
            }
            offset += read
        }

        val qIdx = target.indexOf('?')
        val path = if (qIdx >= 0) target.substring(0, qIdx) else target
        return ParseOutcome.Ok(
            ParsedRequest(
                method = method,
                target = target,
                path = path,
                headers = headers,
                body = body
            )
        )
    }

    private fun dispatchRoute(
        req: ParsedRequest,
        keys: PortalCrypto.DerivedKeys,
        nonce: String
    ): Pair<Int, ByteArray> {
        return when {
            req.method == "GET" && req.path == "/v1/health" -> handleHealth()
            req.method == "GET" && req.path == "/v1/tree" -> handleTree()
            req.method == "POST" && req.path == "/v1/action/tap" -> handleTap(req.body)
            req.method == "POST" && req.path == "/v1/action/long-press" -> handleLongPress(req.body)
            req.method == "POST" && req.path == "/v1/action/swipe" -> handleSwipe(req.body)
            req.method == "POST" && req.path == "/v1/action/touch" -> handleTouch(req.body)
            req.method == "POST" && req.path == "/v1/action/global" -> handleGlobal(req.body)
            req.method == "POST" && req.path == "/v1/action/focus" -> handleFocus(req.body)
            req.method == "POST" && req.path == "/v1/app/launch" -> handleAppLaunch(req.body)
            req.method == "POST" && req.path == "/v1/app/open-url" -> handleOpenUrl(req.body)
            req.method == "POST" && req.path == "/v1/media/scan" -> handleMediaScan(req.body)
            req.method == "GET" && req.path == "/v1/ime/status" -> handleImeStatus()
            req.method == "POST" && req.path == "/v1/ime/commit-text" -> handleImeCommitText(req.body, keys, nonce)
            else -> Pair(404, errorJson("not_found", "Unknown route"))
        }
    }

    private fun handleHealth(): Pair<Int, ByteArray> {
        val h = bridge.health()
        val obj = JSONObject()
            .put("ok", true)
            .put("service", PORTAL_SERVICE_NAME)
            .put("version", PORTAL_VERSION)
            .put("accessibilityReady", h.accessibilityReady)
            .put("imeReady", h.imeReady)
            .put("sdkInt", h.sdkInt)
        return Pair(200, obj.toUtf8Bytes())
    }

    private fun handleTree(): Pair<Int, ByteArray> {
        return when (val res = bridge.tree()) {
            is TreeResult.Unavailable -> Pair(503, errorJson(res.code, res.message))
            is TreeResult.Success -> {
                val nodesArr = JSONArray()
                for (n in res.nodes) {
                    nodesArr.put(
                        JSONObject()
                            .put("nodeId", n.nodeId)
                            .put("windowId", n.windowId)
                            .put("packageName", n.packageName)
                            .put("className", n.className)
                            .put("viewIdResourceName", n.viewIdResourceName ?: JSONObject.NULL)
                            .put("uniqueId", n.uniqueId ?: JSONObject.NULL)
                            .put("text", n.text)
                            .put("contentDescription", n.contentDescription)
                            .put("hintText", n.hintText)
                            .put("stateDescription", n.stateDescription)
                            .put("tooltipText", n.tooltipText)
                            .put("bounds", rectToJson(n.bounds))
                            .put("clickable", n.clickable)
                            .put("longClickable", n.longClickable)
                            .put("editable", n.editable)
                            .put("focusable", n.focusable)
                            .put("focused", n.focused)
                            .put("scrollable", n.scrollable)
                            .put("checkable", n.checkable)
                            .put("checked", n.checked)
                            .put("selected", n.selected)
                            .put("enabled", n.enabled)
                            .put("visibleToUser", n.visibleToUser)
                            .put("isPassword", n.isPassword)
                            .put("inWebView", n.inWebView)
                            .put("tainted", n.tainted)
                    )
                }
                val rectsArr = JSONArray()
                for (r in res.redactionRects) {
                    rectsArr.put(rectToJson(r))
                }
                val obj = JSONObject()
                    .put("ok", true)
                    .put("packageName", res.packageName)
                    .put("activityName", res.activityName ?: JSONObject.NULL)
                    .put("screenWidth", res.screenWidth)
                    .put("screenHeight", res.screenHeight)
                    .put("inWebView", res.inWebView)
                    .put("nodes", nodesArr)
                    .put("redactionRects", rectsArr)
                Pair(200, obj.toUtf8Bytes())
            }
        }
    }

    private fun handleTap(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        if (!json.has("x") || !json.has("y")) {
            return Pair(400, errorJson("invalid_request", "Missing required x/y coordinates"))
        }
        val x = json.optIntStrict("x") ?: return Pair(400, errorJson("invalid_request", "Invalid x coordinate"))
        val y = json.optIntStrict("y") ?: return Pair(400, errorJson("invalid_request", "Invalid y coordinate"))
        return gestureResponse(bridge.tap(x, y))
    }

    private fun handleLongPress(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val x = json.optIntStrict("x") ?: return Pair(400, errorJson("invalid_request", "Invalid x coordinate"))
        val y = json.optIntStrict("y") ?: return Pair(400, errorJson("invalid_request", "Invalid y coordinate"))
        val durationMs = if (json.has("durationMs")) {
            json.optIntStrict("durationMs") ?: return Pair(400, errorJson("invalid_request", "Invalid durationMs"))
        } else {
            600
        }
        return gestureResponse(bridge.longPress(x, y, durationMs.coerceIn(100, 5000)))
    }

    private fun handleSwipe(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val x1 = json.optIntStrict("x1") ?: return Pair(400, errorJson("invalid_request", "Invalid x1"))
        val y1 = json.optIntStrict("y1") ?: return Pair(400, errorJson("invalid_request", "Invalid y1"))
        val x2 = json.optIntStrict("x2") ?: return Pair(400, errorJson("invalid_request", "Invalid x2"))
        val y2 = json.optIntStrict("y2") ?: return Pair(400, errorJson("invalid_request", "Invalid y2"))
        val durationMs = if (json.has("durationMs")) {
            json.optIntStrict("durationMs") ?: return Pair(400, errorJson("invalid_request", "Invalid durationMs"))
        } else {
            300
        }
        return gestureResponse(bridge.swipe(x1, y1, x2, y2, durationMs.coerceIn(50, 5000)))
    }

    private fun handleTouch(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val action = json.optStringStrict("action")?.lowercase()
            ?: return Pair(400, errorJson("invalid_request", "Missing action"))
        if (action !in setOf("down", "move", "up", "cancel", "tap")) {
            return Pair(400, errorJson("invalid_action", "Unsupported touch action"))
        }
        val x = json.optIntStrict("x") ?: return Pair(400, errorJson("invalid_request", "Invalid x"))
        val y = json.optIntStrict("y") ?: return Pair(400, errorJson("invalid_request", "Invalid y"))
        val durationMs = if (json.has("durationMs")) {
            json.optIntStrict("durationMs") ?: return Pair(400, errorJson("invalid_request", "Invalid durationMs"))
        } else {
            50
        }
        return gestureResponse(bridge.touch(action, x, y, durationMs.coerceIn(1, 5000)))
    }

    private fun handleGlobal(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val action = json.optStringStrict("action")?.lowercase()
            ?: return Pair(400, errorJson("invalid_request", "Missing action"))
        if (action !in setOf("back", "home", "recents")) {
            return Pair(400, errorJson("invalid_action", "Action must be back, home, or recents"))
        }
        return when (val res = bridge.globalAction(action)) {
            is GlobalActionOutcome.Error -> Pair(res.statusCode, errorJson(res.code, res.message))
            is GlobalActionOutcome.Performed -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("action", res.action)
                    .put("performed", res.performed)
                    .toUtf8Bytes()
            )
        }
    }

    private fun handleFocus(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val nodeId = json.optStringStrict("nodeId")?.takeIf { it.isNotEmpty() }
        val x = if (json.has("x")) json.optIntStrict("x") else null
        val y = if (json.has("y")) json.optIntStrict("y") else null
        if (nodeId == null && (x == null || y == null)) {
            return Pair(400, errorJson("invalid_request", "Provide either nodeId or both x and y"))
        }
        return when (val res = bridge.focus(nodeId, x, y)) {
            is FocusOutcome.Error -> Pair(res.statusCode, errorJson(res.code, res.message))
            is FocusOutcome.Result -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("focused", res.focused)
                    .put("packageName", res.packageName ?: JSONObject.NULL)
                    .put("inWebView", res.inWebView)
                    .toUtf8Bytes()
            )
        }
    }

    private fun handleAppLaunch(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val packageName = json.optStringStrict("packageName")
        if (!PackageNameValidator.isValid(packageName)) {
            return Pair(400, errorJson("invalid_package_name", "Invalid Android package name"))
        }
        return when (val res = bridge.launchApp(packageName!!)) {
            is AppLaunchOutcome.Error -> Pair(res.statusCode, errorJson(res.code, res.message))
            is AppLaunchOutcome.Launched -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("packageName", res.packageName)
                    .put("launched", true)
                    .toUtf8Bytes()
            )
        }
    }

    private fun handleOpenUrl(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val url = json.optStringStrict("url")
        if (!UrlValidator.isValidHttpUrl(url)) {
            return Pair(400, errorJson("invalid_url", "URL must use strict http:// or https:// scheme"))
        }
        return when (val res = bridge.openUrl(url!!)) {
            is OpenUrlOutcome.Error -> Pair(res.statusCode, errorJson(res.code, res.message))
            is OpenUrlOutcome.Opened -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("url", res.url)
                    .put("opened", true)
                    .toUtf8Bytes()
            )
        }
    }

    private fun handleMediaScan(body: ByteArray): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val path = json.optStringStrict("path")
        val validated = MediaPathValidator.validate(path, allowedMediaDir)
            ?: return Pair(400, errorJson("invalid_media_path", "Media path outside allowed Koi DCIM directory"))
        return when (val res = bridge.scanMedia(validated)) {
            is MediaScanOutcome.Error -> Pair(res.statusCode, errorJson(res.code, res.message))
            is MediaScanOutcome.Scanned -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("path", res.path)
                    .put("scanned", res.scanned)
                    .put("uri", res.uri ?: JSONObject.NULL)
                    .toUtf8Bytes()
            )
        }
    }

    private fun handleImeStatus(): Pair<Int, ByteArray> {
        val st = bridge.imeStatus()
        return Pair(
            200,
            JSONObject()
                .put("ok", true)
                .put("imeReady", st.imeReady)
                .put("inputConnectionReady", st.inputConnectionReady)
                .put("editorPackage", st.editorPackage ?: JSONObject.NULL)
                .toUtf8Bytes()
        )
    }

    private fun handleImeCommitText(
        body: ByteArray,
        keys: PortalCrypto.DerivedKeys,
        nonce: String
    ): Pair<Int, ByteArray> {
        val json = parseJsonBody(body) ?: return Pair(400, errorJson("invalid_json", "Expected JSON object"))
        val isEncryptedMode = json.has("ciphertextB64") || json.has("ivB64") || json.has("expectedPackage")

        if (isEncryptedMode) {
            val expectedPackage = json.optStringStrict("expectedPackage")
            if (!PackageNameValidator.isValid(expectedPackage)) {
                return Pair(400, errorJson("invalid_request", "Valid expectedPackage is required"))
            }
            val ivB64 = json.optStringStrict("ivB64")
            val ciphertextB64 = json.optStringStrict("ciphertextB64")
            if (ivB64.isNullOrEmpty() || ciphertextB64.isNullOrEmpty()) {
                return Pair(400, errorJson("invalid_request", "Missing ivB64 or ciphertextB64"))
            }
            val clear = json.optBoolean("clear", false)

            // Mandatory tainting in encrypted Keeper mode (ignores any client taintFocus=false).
            val outcome = try {
                PortalCrypto.decryptSecretToChars(
                    aesKey = keys.aesKey,
                    expectedPackage = expectedPackage!!,
                    nonce = nonce,
                    ivB64 = ivB64,
                    ciphertextB64 = ciphertextB64
                ) { chars, length ->
                    bridge.commitSecretChars(expectedPackage, chars, length, clear)
                }
            } catch (_: Exception) {
                return Pair(400, errorJson("decrypt_failed", "Failed to decrypt or decode secret payload"))
            }

            return when (outcome) {
                is CommitOutcome.Error -> Pair(outcome.statusCode, errorJson(outcome.code, outcome.message))
                is CommitOutcome.Committed -> Pair(
                    200,
                    JSONObject()
                        .put("ok", true)
                        .put("committed", true)
                        .put("tainted", true)
                        .put("packageName", outcome.packageName ?: JSONObject.NULL)
                        .toUtf8Bytes()
                )
            }
        }

        // Plain non-secret typing mode (phone_type).
        val text = json.optStringStrict("text")
            ?: return Pair(400, errorJson("invalid_request", "Missing text field"))
        val clear = json.optBoolean("clear", false)
        val submit = json.optBoolean("submit", false)

        return when (val outcome = bridge.commitPlainText(text, clear, submit)) {
            is CommitOutcome.Error -> Pair(outcome.statusCode, errorJson(outcome.code, outcome.message))
            is CommitOutcome.Committed -> Pair(
                200,
                JSONObject()
                    .put("ok", true)
                    .put("committed", true)
                    .put("tainted", outcome.tainted)
                    .put("packageName", outcome.packageName ?: JSONObject.NULL)
                    .toUtf8Bytes()
            )
        }
    }

    private fun gestureResponse(outcome: GestureOutcome): Pair<Int, ByteArray> {
        return when (outcome) {
            is GestureOutcome.Error -> Pair(outcome.statusCode, errorJson(outcome.code, outcome.message))
            is GestureOutcome.Dispatched -> {
                val obj = JSONObject()
                    .put("ok", true)
                    .put("dispatched", true)
                if (outcome.x2 != null && outcome.y2 != null) {
                    obj.put("x1", outcome.x)
                    obj.put("y1", outcome.y)
                    obj.put("x2", outcome.x2)
                    obj.put("y2", outcome.y2)
                } else {
                    obj.put("x", outcome.x)
                    obj.put("y", outcome.y)
                }
                if (outcome.durationMs != null) {
                    obj.put("durationMs", outcome.durationMs)
                }
                if (outcome.action != null) {
                    obj.put("action", outcome.action)
                }
                Pair(200, obj.toUtf8Bytes())
            }
        }
    }

    private fun parseJsonBody(body: ByteArray): JSONObject? {
        if (body.isEmpty()) return null
        return try {
            JSONObject(String(body, StandardCharsets.UTF_8))
        } catch (_: JSONException) {
            null
        }
    }

    private fun rectToJson(r: RectBounds): JSONObject = JSONObject()
        .put("x", r.x)
        .put("y", r.y)
        .put("width", r.width)
        .put("height", r.height)

    private fun errorJson(code: String, message: String): ByteArray = JSONObject()
        .put("ok", false)
        .put("error", code)
        .put("message", message)
        .toUtf8Bytes()

    private fun JSONObject.toUtf8Bytes(): ByteArray = this.toString().toByteArray(StandardCharsets.UTF_8)

    private fun JSONObject.optStringStrict(key: String): String? {
        if (!has(key) || isNull(key)) return null
        val v = opt(key)
        return v as? String
    }

    private fun JSONObject.optIntStrict(key: String): Int? {
        if (!has(key) || isNull(key)) return null
        val v = opt(key)
        return when (v) {
            is Int -> v
            is Long -> if (v in Int.MIN_VALUE..Int.MAX_VALUE) v.toInt() else null
            is Number -> {
                val d = v.toDouble()
                if (d.isFinite() && d == kotlin.math.floor(d) && d >= Int.MIN_VALUE && d <= Int.MAX_VALUE) {
                    d.toInt()
                } else {
                    null
                }
            }
            else -> null
        }
    }

    private fun writeHttpResponse(
        out: OutputStream,
        statusCode: Int,
        bodyBytes: ByteArray,
        hmacKey: ByteArray?,
        nonce: String?
    ) {
        val reason = httpReason(statusCode)
        val sb = StringBuilder(256)
        sb.append("HTTP/1.1 ").append(statusCode).append(' ').append(reason).append("\r\n")
        sb.append("Content-Type: application/json; charset=utf-8\r\n")
        sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
        if (hmacKey != null) {
            val serverHmac = PortalCrypto.signResponse(hmacKey, nonce ?: "", statusCode, bodyBytes)
            sb.append(HEADER_SERVER_HMAC).append(": ").append(serverHmac).append("\r\n")
        }
        sb.append("Connection: close\r\n")
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.ISO_8859_1))
        out.write(bodyBytes)
        out.flush()
    }

    private fun httpReason(code: Int): String = when (code) {
        200 -> "OK"
        400 -> "Bad Request"
        401 -> "Unauthorized"
        404 -> "Not Found"
        409 -> "Conflict"
        411 -> "Length Required"
        413 -> "Payload Too Large"
        431 -> "Request Header Fields Too Large"
        500 -> "Internal Server Error"
        503 -> "Service Unavailable"
        505 -> "HTTP Version Not Supported"
        else -> "Status"
    }

    private fun closeQuietly(socket: Socket) {
        try {
            socket.close()
        } catch (_: IOException) {
        }
    }
}
