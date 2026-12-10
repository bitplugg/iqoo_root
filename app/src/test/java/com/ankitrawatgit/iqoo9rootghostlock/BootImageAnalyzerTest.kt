package com.ankitrawatgit.iqoo9rootghostlock

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runs the generator against the boot image the recipe was validated on:
 * 159 961 symbols, and a `bl`-derived anchor set whose low 16 bits contain
 * the caller the device actually leaked -- exactly once, which is what makes
 * the slide unambiguous.
 */
class BootImageAnalyzerTest {

    private val bootImage = File("/tmp/opencode/ghostlock/boot-5.15.img")

    @Test
    fun `analyzes a raw ARM64 boot image`() {
        if (!bootImage.exists()) return
        val profile = bootImage.inputStream().use { BootImageAnalyzer.analyzeBootImage(it) }

        println(
            "mode=${profile.mode} symbols=${profile.symbolCount} " +
                "callees=${profile.calleeCount} anchors=${profile.anchorCount} " +
                "textBase=${profile.textBase.toString(16)} banner=${profile.banner}",
        )

        assertTrue("symbols", profile.symbolCount > 100_000)
        assertTrue("callees", profile.calleeCount >= 15)
        assertTrue("anchors", profile.anchorCount in 1..8192)
        assertEquals("text base", 0xffffffc008000000UL.toLong(), profile.textBase)
        assertTrue("banner", profile.banner?.contains("Linux version ") == true)

        // Every profile line has to be something the payload can parse.
        val anchors = profile.text.lineSequence()
            .filter { it.startsWith("anchor=0x") }
            .map { it.removePrefix("anchor=0x").toLong(16) }
            .toList()
        assertEquals("anchor lines", profile.anchorCount, anchors.size)
        assertTrue(anchors.all { it >= 0 && it < 0x100000000L })

        // The caller this device leaks (low 16 bits 0x6c90) must be covered,
        // and covered uniquely: a second match would leave two candidate
        // slides and the payload would have to reject one of them.
        val low = anchors.map { it and 0xffffL }
        assertEquals("0x6c90 coverage", 1, low.count { it == 0x6c90L })
    }

    @Test
    fun `rejects a file that is not a boot image`() {
        val error = runCatching {
            BootImageAnalyzer.analyzeBootImage("hello".byteInputStream())
        }.exceptionOrNull()
        assertTrue("expected failure, got $error", error != null)
    }
}
