package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Test

/** A malformed % in a name other people wrote must never break connecting or importing. */
class PercentDecodeTest {
    @Test
    fun `a trailing percent is kept, not thrown`() {
        assertEquals("Germany 100%", PercentDecode.decode("Germany%20100%"))
        assertEquals("100%", PercentDecode.decode("100%"))
    }

    @Test
    fun `a malformed escape is kept while valid ones still decode`() {
        assertEquals("%zz DE", PercentDecode.decode("%zz%20DE"))
        assertEquals("a%2", PercentDecode.decode("a%2"))
    }

    @Test
    fun `valid escapes decode as before`() {
        assertEquals("a b", PercentDecode.decode("a%20b"))
        assertEquals("🇩🇪", PercentDecode.decode("%F0%9F%87%A9%F0%9F%87%AA"))
    }

    @Test
    fun `plus handling is unchanged`() {
        assertEquals("a b", PercentDecode.decode("a+b"))
        assertEquals("a+b", PercentDecode.decode("a+b", plusIsSpace = false))
        assertEquals("a+b%", PercentDecode.decode("a+b%", plusIsSpace = false))
    }
}
