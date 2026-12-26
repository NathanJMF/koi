package dev.koi.portal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets

class TaintRegistryAndRedactorTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private fun makeNode(
        nodeId: String = "n0",
        windowId: Int = 10,
        packageName: String = "com.example.app",
        className: String = "android.widget.EditText",
        resId: String? = "com.example.app:id/field",
        uniqueId: String? = "uniq-1",
        text: String = "SensitiveValue",
        contentDescription: String = "Field desc",
        hintText: String = "Enter secret",
        stateDescription: String = "Filled",
        tooltipText: String = "Secret tooltip",
        bounds: RectBounds = RectBounds(50, 200, 600, 80),
        visibleToUser: Boolean = true,
        isPassword: Boolean = false
    ): UiNodeSnapshot = UiNodeSnapshot(
        nodeId = nodeId,
        windowId = windowId,
        packageName = packageName,
        className = className,
        viewIdResourceName = resId,
        uniqueId = uniqueId,
        text = text,
        contentDescription = contentDescription,
        hintText = hintText,
        stateDescription = stateDescription,
        tooltipText = tooltipText,
        bounds = bounds,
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
        visibleToUser = visibleToUser,
        isPassword = isPassword,
        inWebView = false
    )

    @Test
    fun passwordNodeIsBlankedAndEmitsRedactionRect() {
        val registry = TaintRegistry()
        val pwNode = makeNode(isPassword = true, text = "hunter2")
        val labelNode = makeNode(
            nodeId = "n1",
            className = "android.widget.TextView",
            resId = "com.example.app:id/title",
            uniqueId = "uniq-title",
            text = "Sign In",
            bounds = RectBounds(50, 50, 400, 60),
            isPassword = false
        )

        val result = TreeRedactor.redact(listOf(labelNode, pwNode), registry)
        assertEquals(2, result.nodes.size)

        // Normal label preserved
        assertEquals("Sign In", result.nodes[0].text)
        assertFalse(result.nodes[0].tainted)

        // Password node blanked across ALL text-bearing fields
        val redacted = result.nodes[1]
        assertTrue(redacted.isPassword)
        assertTrue(redacted.tainted)
        assertEquals("", redacted.text)
        assertEquals("", redacted.contentDescription)
        assertEquals("", redacted.hintText)
        assertEquals("", redacted.stateDescription)
        assertEquals("", redacted.tooltipText)

        assertEquals(listOf(pwNode.bounds), result.redactionRects)
    }

    @Test
    fun eyeToggleRevealKeepsTaintedPasswordNodeRedacted() {
        val registry = TaintRegistry()
        val initialPasswordNode = makeNode(
            resId = "com.example.app:id/password_input",
            uniqueId = "pw-node-1",
            isPassword = true,
            text = "••••••••"
        )
        registry.markTainted(initialPasswordNode.toIdentity())

        // User taps the "show password" eye icon -> isPassword becomes false and plaintext appears
        val revealedNode = initialPasswordNode.copy(
            isPassword = false,
            text = "RevealedSecretPassword!",
            contentDescription = "RevealedSecretPassword!",
            hintText = "Password",
            stateDescription = "Visible",
            tooltipText = "Showing password"
        )

        val result = TreeRedactor.redact(listOf(revealedNode), registry)
        val out = result.nodes.single()
        assertFalse(out.isPassword)
        assertTrue(out.tainted)
        assertEquals("", out.text)
        assertEquals("", out.contentDescription)
        assertEquals("", out.hintText)
        assertEquals("", out.stateDescription)
        assertEquals("", out.tooltipText)
        assertEquals(listOf(revealedNode.bounds), result.redactionRects)
    }

    @Test
    fun plainTextTotpAndAnonymousBoundsFallbackRemainRedacted() {
        val registry = TaintRegistry()

        // Plain-text TOTP field (never had isPassword = true)
        val totpNode = makeNode(
            nodeId = "n0",
            resId = "com.example.auth:id/otp_code",
            uniqueId = null,
            isPassword = false,
            text = "482910",
            bounds = RectBounds(100, 300, 400, 90)
        )
        registry.markTainted(totpNode.toIdentity())

        // Anonymous Compose/custom view with neither uniqueId nor viewIdResourceName
        val anonNode = makeNode(
            nodeId = "n1",
            resId = null,
            uniqueId = null,
            isPassword = false,
            text = "my-username",
            bounds = RectBounds(100, 420, 400, 90)
        )
        registry.markTainted(anonNode.toIdentity())

        val result = TreeRedactor.redact(listOf(totpNode, anonNode), registry)
        assertEquals(2, result.nodes.size)
        for (n in result.nodes) {
            assertTrue(n.tainted)
            assertEquals("", n.text)
            assertEquals("", n.contentDescription)
            assertEquals("", n.hintText)
            assertEquals("", n.stateDescription)
            assertEquals("", n.tooltipText)
        }
        assertEquals(listOf(totpNode.bounds, anonNode.bounds), result.redactionRects)
    }

    @Test
    fun uniqueIdTaintSurvivesScrollAndTokenReload() {
        val registry = TaintRegistry()
        val original = makeNode(
            resId = null,
            uniqueId = "api33-unique-99",
            bounds = RectBounds(40, 500, 600, 80),
            text = "123456"
        )
        registry.markTainted(original.toIdentity())

        // Perform a TokenStore reload
        val dir = tempFolder.newFolder("reload")
        val token = "koi_ptk_" + "ab".repeat(32)
        File(dir, TokenStore.TOKEN_FILENAME).writeText(token, StandardCharsets.US_ASCII)
        val tokenStore = TokenStore()
        assertTrue(tokenStore.reload(dir, null, sdkInt = 34))

        // Node scrolled up by 150px -> bounds changed, uniqueId unchanged
        val scrolled = original.copy(bounds = RectBounds(40, 350, 600, 80))
        val result = TreeRedactor.redact(listOf(scrolled), registry)
        assertTrue(result.nodes.single().tainted)
        assertEquals("", result.nodes.single().text)
        assertEquals(listOf(scrolled.bounds), result.redactionRects)
    }
}
