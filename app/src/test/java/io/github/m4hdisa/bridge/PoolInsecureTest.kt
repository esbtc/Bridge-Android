package io.github.m4hdisa.bridge

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Public configs that skip the certificate check are recognised from their link. */
class PoolInsecureTest {
    @Test
    fun insecureLinks() {
        assertTrue(PoolList.isInsecure("trojan://p@203.0.113.6:443?security=tls&allowInsecure=1#x", null))
        assertTrue(PoolList.isInsecure("vless://u@203.0.113.6:443?insecure=true&security=tls", null))
        assertFalse(PoolList.isInsecure("vless://u@203.0.113.6:443?security=tls&allowInsecure=0#allowInsecure=1", null))
        assertFalse(PoolList.isInsecure("ss://abc@203.0.113.3:8388#x", null))
    }
}
