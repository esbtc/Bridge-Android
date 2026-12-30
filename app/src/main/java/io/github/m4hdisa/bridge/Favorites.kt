package io.github.m4hdisa.bridge

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * An exit the user starred on Home, to connect straight to it later. What can be pinned depends on the way:
 *
 * - Pool: one config from the public exits, kept whole (`link`), with the way in it went through (`relay`).
 *   Connecting to it uses exactly that config (Store.poolPin), never a new pick from the list.
 * - Config: one of the user's own configs, kept whole (`link`), so it comes back even if its subscription
 *   dropped it or the config was deleted.
 * - Way: a free way whose exit Bulldozer can't choose (WARP, Psiphon, Tor, Geph, Browsec and the others pick
 *   their own servers): its settings are kept instead: the way (`way`), its country or place (`place`), what
 *   carries it (`relay`), and for the advanced connection its two tunnels (`chain`). The exit address may differ
 *   next time; the screen says so.
 *
 * `ip`, `country` and `score` are what Home showed when it was starred; `savedAt` is when.
 * Kept in the app's own settings as JSON (Store.favorites); a refresh of the public list never touches them.
 */
data class Favorite(
    val id: String,
    val name: String,
    val kind: Kind,
    val way: String,
    val link: String? = null,
    val place: String = "",
    val relay: String? = null,
    val chain: String? = null,
    val ip: String? = null,
    val country: String? = null,
    val score: Int? = null,
    val savedAt: Long = 0,
) {
    /** Starred more than STALE_MS ago: what it showed then (address, score) may be out of date. */
    fun isStale(now: Long): Boolean = savedAt > 0 && now - savedAt > STALE_MS

    enum class Kind(val id: String) {
        Pool("pool"),
        Config("config"),
        Way("way"),
        ;

        companion object {
            fun of(id: String?): Kind? = entries.firstOrNull { it.id == id }
        }
    }

    /** Whether connecting to it reaches the very same exit address (only when Bulldozer holds the exit's own config). */
    val pinned: Boolean get() = kind != Kind.Way

    /** What makes two favorites the same exit: starring it again updates it instead of adding a second. */
    val key: String get() = when (kind) {
        Kind.Pool, Kind.Config -> "${kind.id}|${link.orEmpty()}"
        Kind.Way -> "${kind.id}|$way|$place|${relay.orEmpty()}|${chain.orEmpty()}"
    }

    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("name", name)
        .put("kind", kind.id)
        .put("way", way)
        .put("place", place)
        .put("savedAt", savedAt)
        .also { o ->
            link?.let { o.put("link", it) }
            relay?.let { o.put("relay", it) }
            chain?.let { o.put("chain", it) }
            ip?.let { o.put("ip", it) }
            country?.let { o.put("country", it) }
            score?.let { o.put("score", it) }
        }

    companion object {
        fun fromJson(o: JSONObject): Favorite? {
            val kind = Kind.of(o.optString("kind")) ?: return null
            val link = o.optString("link").ifEmpty { null }
            if (kind != Kind.Way && link == null) return null
            return Favorite(
                id = o.optString("id").ifEmpty { UUID.randomUUID().toString() },
                name = o.optString("name"),
                kind = kind,
                way = o.optString("way"),
                link = link,
                place = o.optString("place"),
                relay = o.optString("relay").ifEmpty { null },
                chain = o.optString("chain").ifEmpty { null },
                ip = o.optString("ip").ifEmpty { null },
                country = o.optString("country").ifEmpty { null },
                score = if (o.has("score")) o.optInt("score") else null,
                savedAt = o.optLong("savedAt"),
            )
        }
    }
}

/** The favorites list's rules, without Android in them, so unit tests can check them. */
object Favorites {
    /** At most this many are kept; the oldest go first. */
    const val MAX = 100

    fun toText(list: List<Favorite>): String = JSONArray(list.map { it.toJson() }).toString()

    fun fromText(text: String?): List<Favorite> {
        if (text.isNullOrBlank()) return emptyList()
        val a = runCatching { JSONArray(text) }.getOrNull() ?: return emptyList()
        return (0 until a.length()).mapNotNull { i -> a.optJSONObject(i)?.let { runCatching { Favorite.fromJson(it) }.getOrNull() } }
    }

    /**
     * The list with `fav` in it, newest first. The same exit starred again keeps its place in the user's eyes
     * (its id and a name the user gave it) and takes the new readings.
     */
    fun add(list: List<Favorite>, fav: Favorite): List<Favorite> {
        val old = list.firstOrNull { it.key == fav.key }
        val merged = if (old == null) fav else fav.copy(id = old.id, name = old.name.ifBlank { fav.name })
        return (listOf(merged) + list.filter { it.key != fav.key }).take(MAX)
    }

    fun rename(list: List<Favorite>, id: String, name: String): List<Favorite> =
        list.map { if (it.id == id) it.copy(name = name.trim().take(80)) else it }

    fun remove(list: List<Favorite>, id: String): List<Favorite> = list.filter { it.id != id }

    /** Whether this exit is already starred. */
    fun has(list: List<Favorite>, fav: Favorite?): Boolean = fav != null && list.any { it.key == fav.key }
}

/** Fourteen days: a favorite older than this shows a hint that its address and score may have changed. */
const val STALE_MS = 14L * 24 * 60 * 60 * 1000
