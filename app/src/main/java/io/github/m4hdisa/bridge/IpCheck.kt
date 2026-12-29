package io.github.m4hdisa.bridge

import org.json.JSONArray
import org.json.JSONObject

/**
 * How clean an exit's IP address looks to the sites that judge them: whether lookup services see it as a
 * data centre (hosting), a proxy or VPN, Tor, or an abuser. Sites (banks, shops, Google's captchas, games)
 * treat such addresses worse, so a clean exit is one that looks like a home or mobile line.
 *
 * Free sources with no key, asked through the exit itself so each sees the exit's address:
 *  - ip-api.com (plain HTTP only on its free plan): proxy, hosting, mobile, org, AS, country, city
 *  - api.ipapi.is: is_datacenter, is_proxy, is_vpn, is_tor, is_abuser, company, asn
 *  - proxycheck.io (by the address): proxy yes/no and its type
 * Each has a daily allowance per address that a phone stays well within; a source that doesn't answer is left out.
 * Without Android in it, so unit tests can check the parsing and the score.
 */
object IpCheck {
    /** Plain http (no https on its free plan): only ever fetched as raw bytes over a socket through the tunnel (Net), which Android's cleartext rule doesn't cover. */
    const val IP_API = "http://ip-api.com/json/?fields=status,message,query,country,countryCode,city,isp,org,as,mobile,proxy,hosting" // raw-socket-http
    const val IPAPI_IS = "https://api.ipapi.is/"
    fun proxycheck(ip: String) = "https://proxycheck.io/v2/$ip?vpn=1&asn=1"

    enum class Risk { Low, Medium, High }

    /** What the sources said; null where none said. `sources` names the ones that answered. */
    data class Report(
        val ip: String,
        val country: String? = null,
        val city: String? = null,
        val org: String? = null,
        val asn: String? = null,
        val hosting: Boolean? = null,
        val proxy: Boolean? = null,
        val vpn: Boolean? = null,
        val tor: Boolean? = null,
        val abuser: Boolean? = null,
        val mobile: Boolean? = null,
        val sources: List<String> = emptyList(),
        val at: Long = 0,
    ) {
        /** 0 (surely flagged) to 100 (looks like a home line); null when no source answered on flags. */
        val score: Int? get() = IpCheck.score(this)
        val risk: Risk? get() = score?.let { IpCheck.riskOf(it) }

        /** Not flagged as a data centre, a proxy or a VPN by any source that answered. */
        val clean: Boolean get() = hosting != true && proxy != true && vpn != true && tor != true

        fun toJson(): JSONObject = JSONObject().put("ip", ip).put("at", at).also { o ->
            country?.let { o.put("country", it) }
            city?.let { o.put("city", it) }
            org?.let { o.put("org", it) }
            asn?.let { o.put("asn", it) }
            hosting?.let { o.put("hosting", it) }
            proxy?.let { o.put("proxy", it) }
            vpn?.let { o.put("vpn", it) }
            tor?.let { o.put("tor", it) }
            abuser?.let { o.put("abuser", it) }
            mobile?.let { o.put("mobile", it) }
            o.put("sources", JSONArray(sources))
        }

        companion object {
            fun fromJson(o: JSONObject): Report {
                fun b(k: String) = if (o.has(k)) o.optBoolean(k) else null
                fun s(k: String) = o.optString(k).takeIf { o.has(k) && it.isNotEmpty() }
                val src = o.optJSONArray("sources")
                return Report(
                    o.getString("ip"), s("country"), s("city"), s("org"), s("asn"), b("hosting"), b("proxy"), b("vpn"), b("tor"), b("abuser"), b("mobile"),
                    (0 until (src?.length() ?: 0)).map { src!!.getString(it) }, o.optLong("at"),
                )
            }
        }
    }

    fun riskOf(score: Int): Risk = when {
        score >= 75 -> Risk.Low
        score >= 45 -> Risk.Medium
        else -> Risk.High
    }

    /**
     * The score: 100, less 35 for a data centre, less 35 for a proxy or VPN (10 more when two sources agree on it),
     * 50 for Tor and 20 for a known abuser. A mobile line that is not flagged otherwise keeps its 100.
     */
    fun score(r: Report): Int? {
        if (listOf(r.hosting, r.proxy, r.vpn, r.tor, r.abuser).all { it == null }) return null
        var s = 100
        if (r.hosting == true) s -= 35
        val proxySaid = listOf(r.proxy, r.vpn).count { it == true }
        if (proxySaid > 0) s -= 35 + if (proxySaid > 1) 10 else 0
        if (r.tor == true) s -= 50
        if (r.abuser == true) s -= 20
        return s.coerceIn(0, 100)
    }

    /** ip-api.com's answer; null when it failed. */
    fun parseIpApi(text: String, now: Long = 0): Report? {
        val o = runCatching { JSONObject(text) }.getOrNull() ?: return null
        if (o.optString("status") != "success") return null
        val ip = o.optString("query").ifEmpty { return null }
        val asText = o.optString("as")
        return Report(
            ip,
            o.optString("countryCode").uppercase().takeIf { it.length == 2 },
            o.optString("city").ifEmpty { null },
            o.optString("org").ifEmpty { null } ?: o.optString("isp").ifEmpty { null },
            asText.substringBefore(' ').takeIf { it.startsWith("AS") },
            if (o.has("hosting")) o.optBoolean("hosting") else null,
            if (o.has("proxy")) o.optBoolean("proxy") else null,
            mobile = if (o.has("mobile")) o.optBoolean("mobile") else null,
            sources = listOf("ip-api.com"),
            at = now,
        )
    }

    /** api.ipapi.is's answer; null when it failed. Its flags are left out when its free allowance is spent (it then answers without them). */
    fun parseIpapiIs(text: String, now: Long = 0): Report? {
        val o = runCatching { JSONObject(text) }.getOrNull() ?: return null
        val ip = o.optString("ip").ifEmpty { return null }
        fun flag(k: String) = if (o.has(k) && !o.isNull(k)) o.optBoolean(k) else null
        val company = o.optJSONObject("company")?.optString("name") ?: o.optString("company").takeIf { o.opt("company") is String }
        val asn = o.optJSONObject("asn")?.let { a -> a.optLong("asn").takeIf { it > 0 }?.let { "AS$it" } } ?: o.optString("asn").substringBefore(' ').takeIf { it.startsWith("AS") }
        val loc = o.optJSONObject("location")
        return Report(
            ip,
            loc?.optString("country_code")?.uppercase()?.takeIf { it.length == 2 },
            loc?.optString("city")?.ifEmpty { null } ?: o.optString("city").ifEmpty { null },
            company?.ifEmpty { null },
            asn,
            flag("is_datacenter"),
            flag("is_proxy"),
            flag("is_vpn"),
            flag("is_tor"),
            flag("is_abuser"),
            flag("is_mobile"),
            listOf("ipapi.is"),
            now,
        )
    }

    /** proxycheck.io's answer for `ip`; null when it failed. Only its proxy verdict and type are used. */
    fun parseProxycheck(text: String, ip: String, now: Long = 0): Report? {
        val o = runCatching { JSONObject(text) }.getOrNull() ?: return null
        if (o.optString("status") !in setOf("ok", "warning")) return null
        val e = o.optJSONObject(ip) ?: return null
        val proxy = e.optString("proxy").takeIf { it.isNotEmpty() }?.equals("yes", ignoreCase = true)
        val type = e.optString("type").lowercase()
        return Report(
            ip,
            e.optString("isocode").uppercase().takeIf { it.length == 2 },
            e.optString("city").ifEmpty { null },
            e.optString("organisation").ifEmpty { null } ?: e.optString("provider").ifEmpty { null },
            e.optString("asn").takeIf { it.startsWith("AS") },
            hosting = if (type == "hosting") true else null,
            proxy = proxy?.takeIf { type != "vpn" },
            tor = if (type == "tor") true else null,
            vpn = if (type == "vpn") true else if (proxy == false) false else null,
            sources = listOf("proxycheck.io"),
            at = now,
        )
    }

    /**
     * What the sources said together: the first that said a place or a name gives it; a flag is set when any
     * source set it, cleared when one cleared it and none set it. Reports about another address are left out.
     */
    fun merge(reports: List<Report?>): Report? {
        val all = reports.filterNotNull()
        val ip = all.firstOrNull()?.ip ?: return null
        val same = all.filter { it.ip == ip }
        fun flag(get: (Report) -> Boolean?): Boolean? {
            val said = same.mapNotNull(get)
            return if (said.isEmpty()) null else said.any { it }
        }
        return Report(
            ip,
            same.firstNotNullOfOrNull { it.country },
            same.firstNotNullOfOrNull { it.city },
            same.firstNotNullOfOrNull { it.org },
            same.firstNotNullOfOrNull { it.asn },
            flag { it.hosting },
            flag { it.proxy },
            flag { it.vpn },
            flag { it.tor },
            flag { it.abuser },
            flag { it.mobile },
            same.flatMap { it.sources }.distinct(),
            same.maxOf { it.at },
        )
    }

    /**
     * Asks the sources through `get` (which fetches a URL through the exit and returns its body, or null) and
     * merges what they said. `full`: also ipapi.is and proxycheck.io; without, only ip-api.com (quick, for the pool).
     */
    fun check(get: (String) -> String?, full: Boolean = true, now: Long = System.currentTimeMillis()): Report? {
        val first = get(IP_API)?.let { parseIpApi(it, now) }
        if (!full) return first
        val second = get(IPAPI_IS)?.let { parseIpapiIs(it, now) }
        val ip = first?.ip ?: second?.ip ?: return null
        val third = get(proxycheck(ip))?.let { parseProxycheck(it, ip, now) }
        return merge(listOf(first, second, third))
    }
}
