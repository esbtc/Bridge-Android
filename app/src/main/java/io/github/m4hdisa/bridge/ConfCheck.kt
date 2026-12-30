package io.github.m4hdisa.bridge

/**
 * Strict checks for everything that ends up in a WireGuard or AmneziaWG .conf, whether it came from the user's own
 * file or was built from the fields of a vpn:// key. A .conf is line-based, so one field with a line break in it
 * could add lines of its own (another [Peer] with its own AllowedIPs, say): every field is checked against what it
 * may be, and a whole .conf is checked line by line, with exactly one [Peer].
 *
 * Without Android in it, so unit tests can check it.
 */
object ConfCheck {
    class Bad(message: String) : LinkException(message)

    /** The AmneziaWG settings and what each may be. */
    private val NUMBERS = mapOf(
        "jc" to 0L..128L, "jmin" to 0L..1280L, "jmax" to 0L..1280L,
        "s1" to 0L..1500L, "s2" to 0L..1500L, "s3" to 0L..1500L, "s4" to 0L..1500L,
        "contentpaddingaddition" to 0L..65535L,
        "rekeyaftertime" to 0L..1_000_000L, "rekeytimeout" to 0L..1_000_000L, "rejectaftertime" to 0L..1_000_000L,
        "keepalivetimeout" to 0L..1_000_000L, "maxhandshakeattempts" to 0L..100_000L,
    )
    private val HEADERS = setOf("h1", "h2", "h3", "h4")
    private val CHAINS = setOf("i1", "i2", "i3", "i4", "i5")
    private val SWITCHES = setOf("randomtrailers", "disablecookies")
    private const val U32 = 4_294_967_295L

    /** An I1..I5 tag chain, as AmneziaWG writes them: "<b 0x…><r 16><c><t>". */
    private val CHAIN = Regex("""^(?:\s*<[a-z]{1,3}(?:\s+[0-9A-Za-z]+)?>)+\s*$""")
    private const val CHAIN_MAX = 16_384

    private val KEY = Regex("""^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=?$""")
    private val LABEL = Regex("""^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$""")
    private val NAME = Regex("""^[A-Za-z0-9._-]{1,253}$""")

    /** Any character below a space, and DEL: no field of a .conf has one. */
    fun hasControl(s: String) = s.any { it < ' ' || it == '\u007f' }

    private fun field(what: String, v: String): String {
        if (hasControl(v)) throw Bad("$what has a line break or another control character in it")
        return v.trim()
    }

    /** A WireGuard key: base64 of 32 bytes. */
    fun key(what: String, v: String): String {
        val t = field(what, v)
        if (!KEY.matches(t)) throw Bad("$what isn't a WireGuard key")
        return t
    }

    fun isIpv4(s: String): Boolean {
        val parts = s.split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255 && (p.length == 1 || p[0] != '0') }
    }

    fun isIpv6(s: String): Boolean {
        if (s.isEmpty() || s.length > 45 || ':' !in s) return false
        var t = s
        // An IPv4 tail ("::ffff:1.2.3.4") counts as two groups.
        val lastColon = t.lastIndexOf(':')
        if ('.' in t.substring(lastColon + 1)) {
            if (!isIpv4(t.substring(lastColon + 1))) return false
            t = t.substring(0, lastColon + 1) + "0:0"
        }
        val double = t.indexOf("::")
        if (double >= 0 && t.indexOf("::", double + 1) >= 0) return false
        if (t.startsWith(":") && !t.startsWith("::")) return false
        if (t.endsWith(":") && !t.endsWith("::")) return false
        val groups = t.split(':')
        val filled = groups.filter { it.isNotEmpty() }
        if (filled.any { g -> g.length > 4 || !g.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' } }) return false
        return if (double >= 0) filled.size <= 7 else groups.size == 8 && filled.size == 8
    }

    fun isIp(s: String) = isIpv4(s) || isIpv6(s)

    /** A host name (letters, digits, hyphens; dots between labels) or an IP address. */
    fun isHost(s: String): Boolean {
        if (isIp(s)) return true
        val t = s.removeSuffix(".")
        if (!NAME.matches(t) || t.isEmpty()) return false
        val labels = t.split('.')
        // All digits and dots, but no IPv4 address: a mistake, not a name.
        if (labels.all { l -> l.all { it.isDigit() } }) return false
        return labels.all { LABEL.matches(it) }
    }

    /** An address with or without a prefix length ("10.8.0.2/32", "fd00::2"). */
    fun isCidr(s: String): Boolean {
        val ip = s.substringBefore('/')
        val bits = if ('/' in s) s.substringAfter('/').takeIf { b -> b.isNotEmpty() && b.length <= 3 && b.all { it.isDigit() } }?.toInt() ?: return false else null
        return when {
            isIpv4(ip) -> bits == null || bits in 0..32
            isIpv6(ip) -> bits == null || bits in 0..128
            else -> false
        }
    }

    fun cidrList(what: String, v: String): List<String> {
        val items = field(what, v).split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (items.isEmpty()) throw Bad("$what is empty")
        for (i in items) if (!isCidr(i)) throw Bad("$what has \"${i.take(60)}\", which isn't an address or range")
        return items
    }

    fun host(what: String, v: String): String {
        val t = field(what, v).removePrefix("[").removeSuffix("]")
        if (!isHost(t)) throw Bad("$what \"${t.take(60)}\" isn't a host name or IP address")
        return t
    }

    fun port(what: String, v: String): Int = field(what, v).toIntOrNull()?.takeIf { it in 1..65535 } ?: throw Bad("$what isn't a port (1-65535)")

    private fun number(what: String, v: String, range: LongRange): Long {
        val n = v.trim().takeIf { t -> t.isNotEmpty() && t.length <= 10 && t.all { it.isDigit() } }?.toLong() ?: throw Bad("$what \"${v.take(30)}\" isn't a number")
        if (n !in range) throw Bad("$what $n is out of range (${range.first}-${range.last})")
        return n
    }

    /** A number, or a range of them "a-b" with a <= b. */
    private fun numberOrRange(what: String, v: String, range: LongRange) {
        val t = v.replace(" ", "")
        if ('-' in t) {
            val a = number(what, t.substringBefore('-'), range)
            val b = number(what, t.substringAfter('-'), range)
            if (b < a) throw Bad("$what \"$t\" is a range that ends before it starts")
        } else {
            number(what, t, range)
        }
    }

    /** One of AmneziaWG's own settings, by its name in lower case. Unknown names are refused. */
    fun awg(name: String, v: String): String {
        val k = name.lowercase()
        val t = field(name, v)
        when {
            // Jc, Jmin, Jmax and S1-S4 are single numbers; AWG 3's own settings may be ranges ("0-32").
            k in NUMBERS -> if (k.length <= 4) number(name, t, NUMBERS.getValue(k)) else numberOrRange(name, t, NUMBERS.getValue(k))
            k in HEADERS -> numberOrRange(name, t, 0L..U32)
            k in CHAINS -> if (t.length > CHAIN_MAX || !CHAIN.matches(t)) throw Bad("$name isn't an AmneziaWG tag chain")
            k in SWITCHES -> if (t.lowercase() !in setOf("true", "false", "1", "0", "t", "f")) throw Bad("$name isn't true or false")
            k == "headerprotectionkey" -> key(name, t)
            else -> throw Bad("$name isn't an AmneziaWG setting")
        }
        return t
    }

    fun isAwgSetting(name: String) = name.lowercase().let { it in NUMBERS || it in HEADERS || it in CHAINS || it in SWITCHES || it == "headerprotectionkey" }

    fun keepalive(v: String): String {
        val t = field("PersistentKeepalive", v)
        if (t.equals("off", ignoreCase = true)) return t
        numberOrRange("PersistentKeepalive", t, 0L..65535L)
        return t
    }

    fun mtu(v: String): Int = number("MTU", field("MTU", v), 576L..9000L).toInt()

    /** A DNS line: addresses, and maybe search domains. */
    fun dns(v: String): List<String> {
        val items = field("DNS", v).split(',').map { it.trim() }.filter { it.isNotEmpty() }
        for (i in items) if (!isIp(i) && !isHost(i)) throw Bad("DNS has \"${i.take(60)}\", which isn't an address or a domain")
        return items
    }

    /** What a checked .conf says, for the user to see before it is used. */
    data class Summary(val amnezia: Boolean, val host: String, val port: Int, val addresses: List<String>, val allowedIps: List<String>)

    /**
     * Checks a whole .conf: [Interface] and exactly one [Peer], each line a known setting with a valid value
     * (settings only wg-quick uses, such as PostUp or Table, are allowed and never run). Returns what it says.
     */
    fun conf(text: String): Summary {
        if (text.any { (it < ' ' && it != '\n' && it != '\r' && it != '\t') || it == '\u007f' }) throw Bad("This config has control characters in it")
        if (text.length > 256 * 1024) throw Bad("This config is too large")
        var section = ""
        var interfaces = 0
        var peers = 0
        val iface = HashMap<String, String>()
        val peer = HashMap<String, String>()
        for (raw in text.lines()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty() || line.startsWith(";")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.drop(1).dropLast(1).trim().lowercase()
                when (section) {
                    "interface" -> if (++interfaces > 1) throw Bad("This config has more than one [Interface]")
                    "peer" -> if (++peers > 1) throw Bad("This config has more than one [Peer]; only one server per config is supported")
                    else -> throw Bad("This config has an unknown section [${section.take(30)}]")
                }
                continue
            }
            if ('=' !in line) throw Bad("This config has a line that isn't a setting: \"${line.take(60)}\"")
            val key = line.substringBefore('=').trim().lowercase()
            val value = line.substringAfter('=').trim()
            if (key.isEmpty()) throw Bad("This config has a setting without a name")
            val into = when (section) {
                "interface" -> iface
                "peer" -> peer
                else -> throw Bad("This config has settings before [Interface]")
            }
            // wg-quick takes several Address, DNS and AllowedIPs lines; any other setting is given once.
            if (key in into) {
                if (key !in setOf("address", "dns", "allowedips")) throw Bad("This config sets $key twice")
                into[key] = into.getValue(key) + ", " + value
            } else {
                into[key] = value
            }
        }
        if (interfaces != 1) throw Bad("This config has no [Interface]")
        if (peers != 1) throw Bad("This config has no [Peer]")
        key("PrivateKey", iface["privatekey"] ?: throw Bad("This WireGuard config has no PrivateKey or Address"))
        val addresses = cidrList("Address", iface["address"] ?: throw Bad("This WireGuard config has no PrivateKey or Address"))
        iface["dns"]?.let { dns(it) }
        iface["mtu"]?.let { mtu(it) }
        var amnezia = false
        for ((k, v) in iface) {
            if (isAwgSetting(k)) {
                if (v.isNotEmpty()) awg(k, v)
                if (v.isNotEmpty() && v != "0" && v.lowercase() != "false") amnezia = true
            }
        }
        val jmin = iface["jmin"]?.toLongOrNull()
        val jmax = iface["jmax"]?.toLongOrNull()
        if (jmin != null && jmax != null && jmax != 0L && jmin > jmax) throw Bad("Jmin is larger than Jmax")
        key("PublicKey", peer["publickey"] ?: throw Bad("This WireGuard config has no [Peer] PublicKey"))
        peer["presharedkey"]?.let { key("PresharedKey", it) }
        val endpoint = peer["endpoint"]?.takeIf { it.isNotEmpty() } ?: throw Bad("This WireGuard config has no Endpoint")
        val hostText = endpoint.substringBeforeLast(':', "")
        if (hostText.isEmpty()) throw Bad("This WireGuard config's Endpoint has no port")
        val port = endpoint.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65535 } ?: throw Bad("This WireGuard config's Endpoint has no port")
        // An IPv6 address needs its brackets, else its own colons would be read as the port.
        if (':' in hostText && !(hostText.startsWith("[") && hostText.endsWith("]"))) throw Bad("This WireGuard config's Endpoint needs [ ] around an IPv6 address")
        val host = host("Endpoint", hostText)
        val allowed = peer["allowedips"]?.let { cidrList("AllowedIPs", it) } ?: listOf("0.0.0.0/0", "::/0")
        peer["persistentkeepalive"]?.let { keepalive(it) }
        return Summary(amnezia, host, port, addresses, allowed)
    }
}
