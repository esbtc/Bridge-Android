package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FavoritesTest {
    private val pool = Favorite(
        id = "a", name = "Public exit · Germany", kind = Favorite.Kind.Pool, way = "way:pool",
        link = "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=tls&sni=example.com#%F0%9F%87%A9%F0%9F%87%AA%20DE",
        relay = "warp@", ip = "203.0.113.7", country = "DE", score = 72, savedAt = 1_767_000_000_000,
    )
    private val config = Favorite(id = "b", name = "My server", kind = Favorite.Kind.Config, way = "s1", link = "trojan://pw@198.51.100.2:443#mine", relay = "straight")
    private val way = Favorite(id = "c", name = "Geph · Lithuania", kind = Favorite.Kind.Way, way = "way:geph", place = "LT", ip = "192.0.2.9", country = "LT")
    private val chain = Favorite(id = "d", name = "WARP › Opera", kind = Favorite.Kind.Way, way = Ways.CHAIN, chain = "[{\"kind\":\"warp\",\"location\":\"\"},{\"kind\":\"opera\",\"location\":\"EU\"}]")

    @Test
    fun `round trip keeps every field`() {
        val list = listOf(pool, config, way, chain)
        val back = Favorites.fromText(Favorites.toText(list))
        assertEquals(list, back)
    }

    @Test
    fun `a score of zero survives and a missing one stays null`() {
        val zero = pool.copy(score = 0)
        assertEquals(0, Favorites.fromText(Favorites.toText(listOf(zero))).single().score)
        assertNull(Favorites.fromText(Favorites.toText(listOf(config))).single().score)
    }

    @Test
    fun `bad or empty text gives an empty list, and a broken entry is skipped`() {
        assertTrue(Favorites.fromText(null).isEmpty())
        assertTrue(Favorites.fromText("").isEmpty())
        assertTrue(Favorites.fromText("not json").isEmpty())
        val text = "[{\"kind\":\"pool\",\"name\":\"no link\"},{\"kind\":\"what\"}," + pool.toJson() + "]"
        assertEquals(listOf(pool), Favorites.fromText(text))
    }

    @Test
    fun `starring the same exit again updates it and keeps the name the user gave`() {
        val renamed = Favorites.rename(listOf(pool), "a", "  Fast Frankfurt  ")
        assertEquals("Fast Frankfurt", renamed.single().name)
        val again = pool.copy(id = "new", name = "Public exit · Germany", score = 80, savedAt = 2)
        val list = Favorites.add(renamed, again)
        assertEquals(1, list.size)
        assertEquals("a", list.single().id)
        assertEquals("Fast Frankfurt", list.single().name)
        assertEquals(80, list.single().score)
    }

    @Test
    fun `newest first, removed by id, and capped`() {
        var list = Favorites.add(emptyList(), pool)
        list = Favorites.add(list, config)
        assertEquals(listOf("b", "a"), list.map { it.id })
        assertTrue(Favorites.has(list, pool.copy(id = "other")))
        list = Favorites.remove(list, "b")
        assertFalse(Favorites.has(list, config))
        var many = emptyList<Favorite>()
        repeat(Favorites.MAX + 5) { i -> many = Favorites.add(many, config.copy(id = "x$i", link = "trojan://pw@198.51.100.$i:443")) }
        assertEquals(Favorites.MAX, many.size)
    }

    @Test
    fun `same way with other settings is another favorite`() {
        val list = Favorites.add(listOf(way), way.copy(id = "e", place = "NL"))
        assertEquals(2, list.size)
        assertTrue(pool.pinned)
        assertTrue(config.pinned)
        assertFalse(way.pinned)
    }

    @Test
    fun `a starred public exit is a config the pool can parse again`() {
        val parsed = PoolList.parse(pool.link!!) { OwnRelay.outbound(it) }
        assertEquals(1, parsed.size)
        assertEquals(pool.link, parsed.single().link)
    }

    @Test
    fun oldFavoritesAreStale() {
        val day = 24L * 60 * 60 * 1000
        val now = 100 * day
        assertFalse(Favorite("a", "A", Favorite.Kind.Pool, "pool", savedAt = now - 13 * day).isStale(now))
        assertTrue(Favorite("a", "A", Favorite.Kind.Pool, "pool", savedAt = now - 15 * day).isStale(now))
        assertFalse(Favorite("a", "A", Favorite.Kind.Pool, "pool", savedAt = 0).isStale(now))
    }
}
