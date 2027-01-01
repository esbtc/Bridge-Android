package io.github.m4hdisa.bridge

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * How clean an exit's IP address looks to the sites that judge them, scored the way ipcheck.ing's "IP Quality"
 * explains its own score: four dimensions (network type, anonymity, reputation, the ASN's neighbourhood) plus
 * whether the network is registered where the address is placed (ASN-geo match). ipcheck.ing computes its score
 * on its own server behind a sign-in, so this is Bulldozer's own reimplementation of that method from what its
 * score details say (no code of ipcheck.ing's/MyIP's is used), fed by sources that need no key or sign-in:
 *
 *  - ip-api.com (plain HTTP only on its free plan): place, ISP/org/AS names, proxy, hosting, mobile
 *  - proxycheck.io (by the address, 100 a day keyless): proxy yes/no, its type (VPN, HTTP, Hosting, Residential...) and risk
 *  - api.ip2location.io (by the address, 1,000 a day keyless): is_proxy
 *  - StopForumSpam (by the address): reported spam/abuse
 *  - DNS blocklists asked over DNS-over-HTTPS (dns.google): DroneBL (open proxies, abuse), s5h, UCEPROTECT-1,
 *    SpamCop, blocklist.de, and dan.me.uk's Tor exit list
 *  - RIPEstat (by the AS number): the country the AS is registered in, for the ASN-geo match
 *  - PeeringDB (by the AS number): what kind of network it is (Cable/DSL/ISP, Content, NSP...)
 *  - the names themselves (ISP, org, AS): proxy, vpn, hosting, server, cloud, datacenter, LIR/leasing...
 *
 * Optional keys the user brings (free tiers): ipapi.is, IPQualityScore, Scamalytics ("user:key"), IP2Location.io.
 * Every request goes through the exit itself; a source that doesn't answer is left out.
 * Without Android in it, so unit tests can check the parsing and the score.
 */
object IpCheck {
    /** Plain http (no https on its free plan): only ever fetched as raw bytes over a socket through the tunnel (Net), which Android's cleartext rule doesn't cover. */
    const val IP_API = "http://ip-api.com/json/?fields=status,message,query,country,countryCode,city,isp,org,as,mobile,proxy,hosting" // raw-socket-http
    fun proxycheck(ip: String) = "https://proxycheck.io/v2/$ip?vpn=1&asn=1&risk=1"
    fun ip2location(ip: String) = "https://api.ip2location.io/?ip=$ip"
    fun stopForumSpam(ip: String) = "https://api.stopforumspam.org/api?ip=$ip&json"
    fun asnCountry(asn: String) = "https://stat.ripe.net/data/rir-stats-country/data.json?resource=${asn.removePrefix("AS")}&sourceapp=bulldozer"
    fun peeringDb(asn: String) = "https://www.peeringdb.com/api/net?asn=${asn.removePrefix("AS")}"
    fun ipapiIs(ip: String) = "https://api.ipapi.is/?q=$ip"
    fun ipqs(ip: String) = "https://ipqualityscore.com/api/json/ip?ip=$ip&strictness=1&allow_public_access_points=true"

    /**
     * The user's keys go in headers, never in the address (which servers and proxies log): IPQualityScore's IPQS-KEY,
     * IP2Location.io's and ipapi.is's Bearer token. Scamalytics takes its key only in the address; that request is
     * over https too.
     */
    fun ipqsHeaders(key: String) = mapOf("IPQS-KEY" to key)
    fun bearer(key: String) = mapOf("Authorization" to "Bearer $key")
    fun scamalytics(ip: String, userKey: String): String? {
        val user = userKey.substringBefore(':').trim()
        val key = userKey.substringAfter(':', "").trim()
        if (user.isEmpty() || key.isEmpty()) return null
        // Percent-encoded: a user or key holding /, ?, & or # must not reshape the address
        // (it could otherwise point the request, key and all, somewhere else).
        return "https://api11.scamalytics.com/v3/${percent(user)}/?key=${percent(key)}&ip=${percent(ip)}"
    }

    /** RFC 3986 percent-encoding for one address part (space as %20, never +). */
    private fun percent(s: String): String = buildString {
        for (b in s.toByteArray(Charsets.UTF_8)) {
            val c = b.toInt().toChar()
            if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '.' || c == '_' || c == '~') append(c)
            else append('%').append("%02X".format(b.toInt() and 0xff))
        }
    }

    /** The DNS blocklists asked, with what a listing means. */
    enum class Dnsbl(val zone: String) {
        DroneBl("dnsbl.dronebl.org"), S5h("all.s5h.net"), Uceprotect("dnsbl-1.uceprotect.net"), SpamCop("bl.spamcop.net"), BlocklistDe("bl.blocklist.de"), TorExit("torexit.dan.me.uk"),
    }
    fun doh(name: String) = "https://dns.google/resolve?name=$name&type=A"
    fun dnsblName(ip: String, list: Dnsbl): String? {
        val parts = ip.split('.')
        if (parts.size != 4 || parts.any { p -> p.toIntOrNull()?.let { it in 0..255 } != true }) return null
        return parts.reversed().joinToString(".") + "." + list.zone
    }

    /** Free keys the user brought; empty = not used. */
    data class Keys(val ipapiIs: String = "", val ipqs: String = "", val scamalytics: String = "", val ip2location: String = "") {
        val any: Boolean get() = listOf(ipapiIs, ipqs, scamalytics, ip2location).any { it.isNotBlank() }
    }

    enum class Risk { Low, Medium, High }

    /** Abuse evidence, as ipcheck.ing words it: none, occasional, moderate, frequent. */
    enum class Abuse { None, Low, Medium, High }

    /**
     * What the sources said; null where none said. The *Votes count the sources that said so (two that agree weigh
     * more, like ipcheck.ing's "multiple independent sources"). `sources` names the ones that answered.
     */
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
        val isp: String? = null,
        val asName: String? = null,
        /** The country the AS is registered in (RIPEstat). */
        val asnCountry: String? = null,
        /** Positive evidence of a home (or business broadband) line. */
        val residential: Boolean? = null,
        val residentialProxy: Boolean? = null,
        val hostingVotes: Int = 0,
        val anonVotes: Int = 0,
        val abuseVotes: Int = 0,
        /** How much proxy/VPN/abuse activity its network (ASN) shows: 0 typical to 3 very high. */
        val asnLevel: Int? = null,
        /** The sources' own scores, shown under their names, never the score itself: name to "value/max". */
        val metrics: Map<String, String> = emptyMap(),
    ) {
        /** 0 (surely flagged) to 100 (looks like a home line); null when no source answered on flags. */
        val score: Int? get() = IpCheck.score(this)
        val risk: Risk? get() = score?.let { IpCheck.riskOf(it) }

        /** Not flagged as a data centre, a proxy or a VPN by any source that answered. */
        val clean: Boolean get() = hosting != true && proxy != true && vpn != true && tor != true

        /** ASN-geo match: the AS is registered in the country the address is placed in; null when either isn't known. */
        val native: Boolean? get() = if (asnCountry != null && country != null) asnCountry.equals(country, ignoreCase = true) else null

        val abuse: Abuse? get() = when {
            abuseVotes >= 3 -> Abuse.High
            abuseVotes == 2 -> Abuse.Medium
            abuseVotes == 1 || abuser == true -> Abuse.Low
            abuser == false || sources.any { it in REPUTATION_SOURCES } -> Abuse.None
            else -> null
        }

        fun toJson(): JSONObject = JSONObject().put("ip", ip).put("at", at).also { o ->
            fun s(k: String, v: String?) { v?.let { o.put(k, it) } }
            fun b(k: String, v: Boolean?) { v?.let { o.put(k, it) } }
            s("country", country); s("city", city); s("org", org); s("asn", asn); s("isp", isp); s("asName", asName); s("asnCountry", asnCountry)
            b("hosting", hosting); b("proxy", proxy); b("vpn", vpn); b("tor", tor); b("abuser", abuser); b("mobile", mobile); b("residential", residential); b("residentialProxy", residentialProxy)
            o.put("hostingVotes", hostingVotes).put("anonVotes", anonVotes).put("abuseVotes", abuseVotes)
            asnLevel?.let { o.put("asnLevel", it) }
            if (metrics.isNotEmpty()) o.put("metrics", JSONObject(metrics))
            o.put("sources", JSONArray(sources))
        }

        companion object {
            fun fromJson(o: JSONObject): Report {
                fun b(k: String) = if (o.has(k)) o.optBoolean(k) else null
                fun s(k: String) = o.optString(k).takeIf { o.has(k) && it.isNotEmpty() }
                val src = o.optJSONArray("sources")
                val m = o.optJSONObject("metrics")
                return Report(
                    o.getString("ip"), s("country"), s("city"), s("org"), s("asn"), b("hosting"), b("proxy"), b("vpn"), b("tor"), b("abuser"), b("mobile"),
                    (0 until (src?.length() ?: 0)).map { src!!.getString(it) }, o.optLong("at"),
                    s("isp"), s("asName"), s("asnCountry"), b("residential"), b("residentialProxy"),
                    o.optInt("hostingVotes"), o.optInt("anonVotes"), o.optInt("abuseVotes"),
                    if (o.has("asnLevel")) o.optInt("asnLevel") else null,
                    m?.keys()?.asSequence()?.associateWith { m.getString(it) } ?: emptyMap(),
                )
            }
        }
    }

    /** Sources that say something about abuse, so their silence means none was found. */
    private val REPUTATION_SOURCES = setOf("StopForumSpam", "DNSBL", "ipapi.is", "IPQS", "Scamalytics")

    /** ipcheck.ing's tiers: 80 and up low risk, 50 and up moderate, below high. */
    fun riskOf(score: Int): Risk = when {
        score >= 80 -> Risk.Low
        score >= 50 -> Risk.Medium
        else -> Risk.High
    }

    // ---------- the score ----------

    /** What each dimension takes off 100 (calibrated against ipcheck.ing's scores, see IpCheckTest). */
    const val DATACENTER = 22
    const val NO_LINE_EVIDENCE = 5
    const val ANON_SINGLE = 12
    const val ANON_MULTI = 20
    const val TOR = 45
    const val RESIDENTIAL_PROXY = 10
    val ABUSE = mapOf(Abuse.None to 0, Abuse.Low to 6, Abuse.Medium to 12, Abuse.High to 20)
    val ASN = listOf(0, 3, 6, 10)
    const val NOT_NATIVE = 5

    /**
     * The score: 100, less for each dimension. Network: a data centre 22; no positive sign of a home or mobile
     * line 5 (so 100 needs that sign). Anonymity: Tor 45, else a proxy/VPN by one source 12, by two or more 20,
     * a residential proxy 10. Reputation: occasional 6, moderate 12, frequent 20. ASN neighbourhood: 3, 6 or 10.
     * ASN-geo mismatch: 5.
     */
    fun score(r: Report): Int? {
        if (listOf(r.hosting, r.proxy, r.vpn, r.tor, r.abuser, r.mobile, r.residential).all { it == null } && r.abuseVotes == 0) return null
        var s = 100
        val dc = r.hosting == true || r.hostingVotes > 0
        s -= when {
            dc -> DATACENTER
            r.mobile == true || r.residential == true -> 0
            else -> NO_LINE_EVIDENCE
        }
        val anon = maxOf(r.anonVotes, if (r.proxy == true || r.vpn == true) 1 else 0)
        s -= when {
            r.tor == true -> TOR
            anon >= 2 -> ANON_MULTI
            anon == 1 -> ANON_SINGLE
            else -> 0
        }
        if (r.residentialProxy == true && r.tor != true) s -= RESIDENTIAL_PROXY
        s -= ABUSE[r.abuse ?: Abuse.None] ?: 0
        s -= ASN[(r.asnLevel ?: 0).coerceIn(0, 3)]
        if (r.native == false) s -= NOT_NATIVE
        return s.coerceIn(0, 100)
    }

    // ---------- names ----------

    private val PROXY_WORDS = Regex("""(proxy|proxies|\bsocks|packetstream|luminati|bright ?data|oxylabs|iproyal|\bsoax|netnut)""", RegexOption.IGNORE_CASE)
    private val VPN_WORDS = Regex("""(vpn|nordvpn|expressvpn|surfshark|mullvad|private internet access|proton ?ag|windscribe|hide\.me|ipvanish|cyberghost)""", RegexOption.IGNORE_CASE)
    private val HOSTING_WORDS = Regex("""(hosting|\bhost\b|hoster|server|\bcloud|data ?cent(er|re)|datacenter|\bdc\b|\bvps\b|vds|dedicated|colo(cation)?\b|\bidc\b|amazon|\baws\b|google llc|microsoft|azure|digitalocean|linode|akamai|ovh|hetzner|contabo|vultr|choopa|leaseweb|m247|gthost|datacamp|cdn77|scaleway|oracle|alibaba|tencent|g-core|gcore|stark industries|aeza|pq hosting|frantech|buyvm|ionos|selectel|timeweb)""", RegexOption.IGNORE_CASE)
    private val LEASING_WORDS = Regex("""(\blir\b|interlir|ipxo|ip ?leasing|\blease\b|ipv4 ?(broker|market))""", RegexOption.IGNORE_CASE)

    /** What the names (ISP, org, AS) give away. */
    data class Hints(val proxy: Boolean, val vpn: Boolean, val hosting: Boolean, val leasing: Boolean)

    fun hints(vararg names: String?): Hints {
        val text = names.filterNotNull().joinToString(" | ")
        return Hints(
            PROXY_WORDS.containsMatchIn(text),
            VPN_WORDS.containsMatchIn(text),
            HOSTING_WORDS.containsMatchIn(text),
            LEASING_WORDS.containsMatchIn(text),
        )
    }

    /** The names' report: leased address space counts as a data centre (it is rented out to hosts and proxy sellers). */
    fun fromNames(ip: String, isp: String?, org: String?, asName: String?): Report? {
        val h = hints(isp, org, asName)
        if (!h.proxy && !h.vpn && !h.hosting && !h.leasing) return null
        return Report(
            ip,
            hosting = if (h.hosting || h.leasing) true else null,
            proxy = if (h.proxy) true else null,
            vpn = if (h.vpn) true else null,
            hostingVotes = if (h.hosting || h.leasing) 1 else 0,
            anonVotes = if (h.proxy || h.vpn) 1 else 0,
            asnLevel = when {
                h.proxy || h.vpn || h.leasing -> 3
                h.hosting -> 2
                else -> 0
            },
            sources = listOf("names"),
        )
    }

    // ---------- the sources ----------

    private fun json(text: String): JSONObject? = runCatching { JSONObject(text) }.getOrNull()
    private fun JSONObject.bool(k: String): Boolean? = if (has(k) && !isNull(k)) opt(k).let { v -> v as? Boolean ?: (v as? String)?.lowercase()?.let { it == "true" || it == "yes" } ?: (v as? Number)?.let { it.toInt() != 0 } } else null
    private fun JSONObject.text(k: String): String? = optString(k).takeIf { has(k) && !isNull(k) && it.isNotEmpty() }
    private fun cc(s: String?): String? = s?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }

    /** ip-api.com's answer; null when it failed. */
    fun parseIpApi(text: String, now: Long = 0): Report? {
        val o = json(text) ?: return null
        if (o.optString("status") != "success") return null
        val ip = o.optString("query").ifEmpty { return null }
        val asText = o.optString("as")
        val hosting = o.bool("hosting")
        val proxy = o.bool("proxy")
        val mobile = o.bool("mobile")
        return Report(
            ip,
            cc(o.optString("countryCode")),
            o.text("city"),
            o.text("org") ?: o.text("isp"),
            asText.substringBefore(' ').takeIf { it.startsWith("AS") },
            hosting,
            proxy,
            mobile = mobile,
            sources = listOf("ip-api.com"),
            at = now,
            isp = o.text("isp"),
            asName = asText.substringAfter(' ', "").ifEmpty { null },
            hostingVotes = if (hosting == true) 1 else 0,
            anonVotes = if (proxy == true) 1 else 0,
        )
    }

    /** proxycheck.io's answer for `ip`; null when it failed. Its type says the network (Hosting, Residential, Wireless, Business) or the kind of proxy (VPN, HTTP, SOCKS, TOR...). */
    fun parseProxycheck(text: String, ip: String, now: Long = 0): Report? {
        val o = json(text) ?: return null
        if (o.optString("status") !in setOf("ok", "warning")) return null
        val e = o.optJSONObject(ip) ?: return null
        val proxy = e.optString("proxy").takeIf { it.isNotEmpty() }?.equals("yes", ignoreCase = true)
        val type = e.optString("type").lowercase()
        val vpn = type == "vpn"
        val tor = type == "tor"
        val hosting = type == "hosting"
        val home = type == "residential" || type == "wireless"
        val risk = if (e.has("risk")) e.optInt("risk", -1) else -1
        return Report(
            ip,
            cc(e.optString("isocode")),
            e.text("city"),
            e.text("organisation") ?: e.text("provider"),
            e.optString("asn").takeIf { it.startsWith("AS") },
            hosting = if (hosting) true else null,
            proxy = if (proxy == true && !vpn && !tor) true else if (proxy == false) false else null,
            vpn = if (proxy == true && vpn) true else if (proxy == false) false else null,
            tor = if (tor) true else null,
            mobile = if (type == "wireless") true else null,
            residential = if (home && proxy != true) true else null,
            residentialProxy = if (home && proxy == true) true else null,
            sources = listOf("proxycheck.io"),
            at = now,
            hostingVotes = if (hosting) 1 else 0,
            anonVotes = if (proxy == true && !tor) 1 else 0,
            metrics = if (risk >= 0) mapOf("proxycheck.io risk" to "$risk/100") else emptyMap(),
        )
    }

    /** api.ip2location.io's answer (keyless: is_proxy only; with a key also proxy kinds where the plan has them). */
    fun parseIp2Location(text: String, now: Long = 0): Report? {
        val o = json(text) ?: return null
        val ip = o.optString("ip").ifEmpty { return null }
        val p = o.optJSONObject("proxy")
        val isProxy = o.bool("is_proxy")
        val vpn = p?.bool("is_vpn")
        val tor = p?.bool("is_tor")
        val dc = p?.bool("is_data_center")
        val resProxy = p?.bool("is_residential_proxy")
        val usage = o.optString("usage_type").uppercase()
        return Report(
            ip,
            cc(o.optString("country_code")),
            o.text("city_name"),
            asn = o.optString("asn").takeIf { it.isNotEmpty() && it.all { c -> c.isDigit() } }?.let { "AS$it" },
            hosting = dc ?: if (usage.contains("DCH") || usage.contains("CDN")) true else null,
            proxy = isProxy?.let { it && vpn != true && tor != true },
            vpn = vpn,
            tor = tor,
            mobile = if (usage.contains("MOB")) true else null,
            residential = if (usage.contains("ISP") && !usage.contains("DCH")) true else null,
            residentialProxy = resProxy,
            sources = listOf("ip2location.io"),
            at = now,
            asName = o.text("as"),
            hostingVotes = if (dc == true || usage.contains("DCH")) 1 else 0,
            anonVotes = if (isProxy == true && tor != true) 1 else 0,
        )
    }

    /** StopForumSpam's answer: reported at all counts as abuse evidence. */
    fun parseStopForumSpam(text: String, ip: String): Report? {
        val o = json(text) ?: return null
        if (o.optInt("success") != 1) return null
        val e = o.optJSONObject("ip") ?: return null
        val appears = e.optInt("appears") > 0
        return Report(ip, abuser = appears, abuseVotes = if (appears) 1 else 0, sources = listOf("StopForumSpam"))
    }

    /** A DNS-over-HTTPS answer for a blocklist name: the 127.0.0.x codes it returned (empty = not listed); null when it failed. */
    fun parseDoh(text: String): List<Int>? {
        val o = json(text) ?: return null
        val status = o.optInt("Status", -1)
        if (status == 3) return emptyList()
        if (status != 0) return null
        val a = o.optJSONArray("Answer") ?: return emptyList()
        return (0 until a.length()).mapNotNull { i -> a.optJSONObject(i)?.takeIf { it.optInt("type") == 1 }?.optString("data") }
            .filter { it.startsWith("127.") }.mapNotNull { it.substringAfterLast('.').toIntOrNull() }
    }

    /** DroneBL codes for open proxies and abused VPNs. */
    private val DRONEBL_PROXY = setOf(8, 9, 10, 11, 14, 19)

    /** What the blocklists said together: each list that has the address is one piece of abuse evidence. */
    fun fromDnsbl(ip: String, answers: Map<Dnsbl, List<Int>>): Report? {
        if (answers.isEmpty()) return null
        val abuse = answers.filterKeys { it != Dnsbl.TorExit }.count { it.value.isNotEmpty() }
        val proxy = answers[Dnsbl.DroneBl]?.any { it in DRONEBL_PROXY } == true
        val tor = answers[Dnsbl.TorExit]?.let { it.isNotEmpty() }
        return Report(
            ip,
            proxy = if (proxy) true else null,
            tor = tor,
            abuser = abuse > 0,
            abuseVotes = abuse,
            anonVotes = if (proxy) 1 else 0,
            sources = listOf("DNSBL"),
        )
    }

    /** RIPEstat rir-stats-country for an AS: the country it is registered in. */
    fun parseAsnCountry(text: String): String? {
        val o = json(text) ?: return null
        val list = o.optJSONObject("data")?.optJSONArray("located_resources") ?: return null
        return (0 until list.length()).firstNotNullOfOrNull { cc(list.optJSONObject(it)?.optString("location")) }
    }

    /** PeeringDB's kind of network for an AS ("Cable/DSL/ISP", "Content", "NSP", ...); null when not listed. */
    fun parsePeeringDb(text: String): String? {
        val o = json(text) ?: return null
        val d = o.optJSONArray("data")?.optJSONObject(0) ?: return null
        return d.text("info_type") ?: d.optJSONArray("info_types")?.optString(0)?.ifEmpty { null }
    }

    /** The network kind's report: an access ISP is a home line, a content network is a host. */
    fun fromNetworkKind(ip: String, kind: String?): Report? = when (kind?.lowercase()) {
        null -> null
        "cable/dsl/isp" -> Report(ip, residential = true, sources = listOf("PeeringDB"))
        "content" -> Report(ip, hosting = true, hostingVotes = 1, asnLevel = 1, sources = listOf("PeeringDB"))
        else -> Report(ip, sources = listOf("PeeringDB"))
    }

    /** api.ipapi.is with the user's key: its flags, company/ASN kinds and abuser scores. */
    fun parseIpapiIs(text: String, now: Long = 0): Report? {
        val o = json(text) ?: return null
        val ip = o.optString("ip").ifEmpty { return null }
        // Without a key it answers without flags; nothing to score then.
        if (!o.has("is_datacenter") && !o.has("is_vpn")) return null
        val company = o.optJSONObject("company")
        val asnO = o.optJSONObject("asn")
        val loc = o.optJSONObject("location")
        val dc = o.bool("is_datacenter")
        val proxy = o.bool("is_proxy")
        val vpn = o.bool("is_vpn")
        val tor = o.bool("is_tor")
        val abuser = o.bool("is_abuser")
        val mobile = o.bool("is_mobile")
        val kind = company?.optString("type")?.lowercase()
        fun abuserScore(j: JSONObject?): Double? = j?.optString("abuser_score")?.substringBefore(' ')?.toDoubleOrNull()
        val asnScore = abuserScore(asnO) ?: abuserScore(company)
        val metrics = buildMap<String, String> {
            abuserScore(company)?.let { put("ipapi.is abuser score", it.toString()) }
        }
        return Report(
            ip,
            cc(loc?.optString("country_code")),
            loc?.text("city"),
            company?.text("name"),
            asnO?.optLong("asn")?.takeIf { it > 0 }?.let { "AS$it" },
            dc, proxy, vpn, tor, abuser, mobile,
            listOf("ipapi.is"), now,
            asName = asnO?.text("org"),
            asnCountry = cc(asnO?.optString("country")),
            residential = if (kind == "isp" && dc != true) true else null,
            hostingVotes = if (dc == true) 1 else 0,
            anonVotes = listOf(proxy, vpn).count { it == true },
            abuseVotes = if (abuser == true) 1 else 0,
            asnLevel = asnScore?.let { s -> when { s >= 0.1 -> 3; s >= 0.01 -> 2; s >= 0.002 -> 1; else -> 0 } },
            metrics = metrics,
        )
    }

    /** IPQualityScore with the user's key. */
    fun parseIpqs(text: String, ip: String): Report? {
        val o = json(text) ?: return null
        if (o.bool("success") != true) return null
        val kind = o.optString("connection_type").lowercase()
        val proxy = o.bool("proxy")
        val vpn = o.bool("vpn") == true || o.bool("active_vpn") == true
        val tor = o.bool("tor") == true || o.bool("active_tor") == true
        val abuse = o.bool("recent_abuse")
        val fraud = if (o.has("fraud_score")) o.optInt("fraud_score") else null
        return Report(
            ip,
            cc(o.optString("country_code")),
            o.text("city"),
            o.text("organization") ?: o.text("ISP"),
            o.optLong("ASN").takeIf { it > 0 }?.let { "AS$it" },
            hosting = if (kind == "data center") true else null,
            proxy = proxy?.let { it && !vpn && !tor },
            vpn = vpn,
            tor = tor,
            abuser = abuse,
            mobile = if (kind == "mobile") true else null,
            sources = listOf("IPQS"),
            residential = if (kind == "residential" && proxy != true) true else null,
            hostingVotes = if (kind == "data center") 1 else 0,
            anonVotes = if (proxy == true || vpn) 1 else 0,
            abuseVotes = (if (abuse == true) 1 else 0) + (if ((fraud ?: 0) >= 85) 1 else 0),
            metrics = fraud?.let { mapOf("IPQS fraud score" to "$it/100") } ?: emptyMap(),
        )
    }

    /** Scamalytics v3 with the user's account and key. */
    fun parseScamalytics(text: String, ip: String): Report? {
        val root = json(text) ?: return null
        val o = root.optJSONObject("scamalytics") ?: root
        if (o.optString("status").let { it.isNotEmpty() && it != "ok" }) return null
        val px = o.optJSONObject("scamalytics_proxy")
        val score = if (o.has("scamalytics_score")) o.optInt("scamalytics_score") else null
        val dc = px?.bool("is_datacenter")
        val vpn = px?.bool("is_vpn")
        val proxy = listOfNotNull(px?.bool("is_proxy"), px?.bool("is_amazon_aws"), px?.bool("is_google")).takeIf { it.isNotEmpty() }?.any { it }
        val risk = o.optString("scamalytics_risk").lowercase()
        if (score == null && px == null) return null
        return Report(
            ip,
            hosting = dc,
            proxy = proxy,
            vpn = vpn,
            sources = listOf("Scamalytics"),
            hostingVotes = if (dc == true) 1 else 0,
            anonVotes = if (vpn == true || proxy == true) 1 else 0,
            abuseVotes = if (risk == "high" || risk == "very high") 1 else 0,
            metrics = score?.let { mapOf("Scamalytics fraud score" to "$it/100") } ?: emptyMap(),
        )
    }

    // ---------- together ----------

    /**
     * What the sources said together: the first that said a place or a name gives it (ip-api first); a flag is set
     * when any source set it, cleared when one cleared it and none set it; votes add up; the ASN level is the highest
     * said. Reports about another address are left out.
     */
    fun merge(reports: List<Report?>): Report? {
        val all = reports.filterNotNull()
        val ip = all.firstOrNull()?.ip ?: return null
        val same = all.filter { it.ip == ip }
        fun flag(get: (Report) -> Boolean?): Boolean? {
            val said = same.mapNotNull(get)
            return if (said.isEmpty()) null else said.any { it }
        }
        val hosting = flag { it.hosting }
        return Report(
            ip,
            same.firstNotNullOfOrNull { it.country },
            same.firstNotNullOfOrNull { it.city },
            same.firstNotNullOfOrNull { it.org },
            same.firstNotNullOfOrNull { it.asn },
            hosting,
            flag { it.proxy },
            flag { it.vpn },
            flag { it.tor },
            flag { it.abuser },
            flag { it.mobile },
            same.flatMap { it.sources }.distinct(),
            same.maxOf { it.at },
            same.firstNotNullOfOrNull { it.isp },
            same.firstNotNullOfOrNull { it.asName },
            same.firstNotNullOfOrNull { it.asnCountry },
            // A home line is only a home line when no one sees a data centre.
            flag { it.residential }?.takeIf { hosting != true },
            flag { it.residentialProxy },
            same.sumOf { it.hostingVotes },
            same.sumOf { it.anonVotes },
            same.sumOf { it.abuseVotes },
            same.mapNotNull { it.asnLevel }.maxOrNull(),
            same.fold(emptyMap<String, String>()) { m, r -> m + r.metrics },
        )
    }

    /**
     * Asks the sources through `get` (which fetches a URL through the exit and returns its body, or null) and
     * merges what they said. `full`: every source (several at once); without, only ip-api.com and the names
     * (quick, for ranking the public exits).
     */
    fun check(
        get: (String) -> String?,
        full: Boolean = true,
        keys: Keys = Keys(),
        now: Long = System.currentTimeMillis(),
        getWith: (String, Map<String, String>) -> String? = { url, _ -> get(url) },
    ): Report? {
        val first = get(IP_API)?.let { parseIpApi(it, now) }
        if (!full) return first?.let { f -> merge(listOf(f, fromNames(f.ip, f.isp, f.org, f.asName))) }
        // Without ip-api, the address comes from the first keyed or by-address source that names it.
        val ip = first?.ip ?: get(ip2location(""))?.let { parseIp2Location(it, now) }?.ip ?: return null
        val pool = Executors.newFixedThreadPool(6)
        try {
            val asn = first?.asn
            val jobs = buildList<Callable<Report?>> {
                add(Callable { get(proxycheck(ip))?.let { parseProxycheck(it, ip, now) } })
                add(Callable { (if (keys.ip2location.isNotBlank()) getWith(ip2location(ip), bearer(keys.ip2location.trim())) else get(ip2location(ip)))?.let { parseIp2Location(it, now) } })
                add(Callable { get(stopForumSpam(ip))?.let { parseStopForumSpam(it, ip) } })
                add(Callable {
                    val answers = Dnsbl.entries.mapNotNull { list -> dnsblName(ip, list)?.let { name -> get(doh(name))?.let { parseDoh(it) }?.let { list to it } } }.toMap()
                    fromDnsbl(ip, answers)
                })
                if (asn != null) add(Callable {
                    val country = get(asnCountry(asn))?.let { parseAsnCountry(it) }
                    val kind = get(peeringDb(asn))?.let { parsePeeringDb(it) }
                    merge(listOf(Report(ip, asnCountry = country, sources = if (country != null) listOf("RIPEstat") else emptyList()), fromNetworkKind(ip, kind)))
                })
                if (keys.ipapiIs.isNotBlank()) add(Callable { getWith(ipapiIs(ip), bearer(keys.ipapiIs.trim()))?.let { parseIpapiIs(it, now) } })
                if (keys.ipqs.isNotBlank()) add(Callable { getWith(ipqs(ip), ipqsHeaders(keys.ipqs.trim()))?.let { parseIpqs(it, ip) } })
                scamalytics(ip, keys.scamalytics)?.let { url -> add(Callable { get(url)?.let { parseScamalytics(it, ip) } }) }
            }
            val found = jobs.map { pool.submit(it) }.map { f -> runCatching { f.get(45, TimeUnit.SECONDS) }.getOrNull() }
            val head = first ?: found.firstNotNullOfOrNull { it?.takeIf { r -> r.country != null } }?.copy(at = now) ?: Report(ip, at = now)
            val names = fromNames(ip, head.isp, head.org, head.asName ?: found.firstNotNullOfOrNull { it?.asName })
            return merge(listOf(head) + found + names)
        } finally {
            pool.shutdownNow()
        }
    }
}
