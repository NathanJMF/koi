package dev.koi.portal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

class ValidatorsTest {
    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun mediaPathValidatorAcceptsValidKoiDcimFileAndRejectsAttacks() {
        val dcimKoi = tempFolder.newFolder("sdcard", "DCIM", "Koi")
        val validFile = File(dcimKoi, "clip_01.mp4").apply { writeText("data") }
        val hiddenFile = File(dcimKoi, ".hidden.mp4").apply { writeText("data") }
        val subDir = File(dcimKoi, "sub").apply { mkdirs() }
        val subFile = File(subDir, "clip_02.mp4").apply { writeText("data") }
        val otherDir = tempFolder.newFolder("sdcard", "Download")
        val otherFile = File(otherDir, "clip_03.mp4").apply { writeText("data") }

        // Valid file inside allowed dir
        val accepted = MediaPathValidator.validate(validFile.path, dcimKoi)
        assertNotNull(accepted)
        assertEquals(validFile.canonicalPath, accepted!!.path)

        // Leading dot rejected
        assertNull(MediaPathValidator.validate(hiddenFile.path, dcimKoi))

        // Subdirectory rejected
        assertNull(MediaPathValidator.validate(subFile.path, dcimKoi))

        // Wrong directory rejected
        assertNull(MediaPathValidator.validate(otherFile.path, dcimKoi))

        // Traversal with .. rejected
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/../Download/clip_03.mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/sub/../clip_01.mp4", dcimKoi))

        // Shell metacharacters and whitespace rejected
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip;rm.mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip\$(id).mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip name.mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip`id`.mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip\n01.mp4", dcimKoi))
        assertNull(MediaPathValidator.validate("${dcimKoi.path}/clip\u0000.mp4", dcimKoi))

        // Symlink escaping allowed dir must be rejected when OS permits creating symlinks
        val linkFile = File(dcimKoi, "escape.mp4")
        val symlinkCreated = try {
            Files.createSymbolicLink(linkFile.toPath(), otherFile.toPath())
            true
        } catch (_: Exception) {
            false
        }
        if (symlinkCreated) {
            assertNull(MediaPathValidator.validate(linkFile.path, dcimKoi))
        }
    }

    @Test
    fun packageNameValidatorMatchesAndroidRules() {
        assertTrue(PackageNameValidator.isValid("dev.koi.portal"))
        assertTrue(PackageNameValidator.isValid("com.zhiliaoapp.musically"))
        assertTrue(PackageNameValidator.isValid("com.example.app_1"))

        assertFalse(PackageNameValidator.isValid(""))
        assertFalse(PackageNameValidator.isValid("single"))
        assertFalse(PackageNameValidator.isValid("1com.example.app"))
        assertFalse(PackageNameValidator.isValid("com.example.app;id"))
        assertFalse(PackageNameValidator.isValid("com.example..app"))
        assertFalse(PackageNameValidator.isValid("com.example.app\n"))
    }

    @Test
    fun urlValidatorAllowsOnlyStrictHttpAndHttps() {
        assertTrue(UrlValidator.isValidHttpUrl("https://example.com/path?a=1"))
        assertTrue(UrlValidator.isValidHttpUrl("http://example.com:8080/hello"))

        assertFalse(UrlValidator.isValidHttpUrl("javascript:alert(1)"))
        assertFalse(UrlValidator.isValidHttpUrl("file:///etc/passwd"))
        assertFalse(UrlValidator.isValidHttpUrl("intent://scan/#Intent;end"))
        assertFalse(UrlValidator.isValidHttpUrl("content://media/external/file"))
        assertFalse(UrlValidator.isValidHttpUrl("https://example.com/a\r\nb"))
        assertFalse(UrlValidator.isValidHttpUrl("https://"))
    }

    @Test
    fun coordinateClamperClampsWithinBounds() {
        assertEquals(0, CoordinateClamper.clamp(-50, 720))
        assertEquals(0, CoordinateClamper.clamp(0, 720))
        assertEquals(360, CoordinateClamper.clamp(360, 720))
        assertEquals(719, CoordinateClamper.clamp(720, 720))
        assertEquals(719, CoordinateClamper.clamp(9999, 720))
        assertEquals(0, CoordinateClamper.clamp(100, 0))
    }
}
