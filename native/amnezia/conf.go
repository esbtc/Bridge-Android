package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Config is one AmneziaWG (or plain WireGuard) .conf: a plain WireGuard file is AmneziaWG with no
// obfuscation settings.
type Config struct {
	PrivateKey []byte
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	// Obfuscation are AmneziaWG's settings (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5 and AWG 3's own),
	// as amneziawg-go's UAPI names them, in the order of obfuscationKeys.
	Obfuscation [][2]string
	Peers       []Peer
}

type Peer struct {
	PublicKey    []byte
	PresharedKey []byte
	Endpoint     string // host:port; the host may be a name
	AllowedIPs   []netip.Prefix
	// Keepalive is seconds, or a range of them ("25-35") as AWG 3 takes; "" is off.
	Keepalive string
}

// obfuscationKeys are the settings amneziawg-go takes, by their .conf name in lower case, in the
// order it is given them. H1-H4 may be ranges ("123-456"); I1-I5 are tag chains ("<b 0x..><r 16>").
var obfuscationKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
	// AWG 3 and 3.1 (amneziawg-go v3)
	"headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime",
	"keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies"}

// uapiNames are the UAPI's names for the AWG 3 settings; the older ones are the same in both.
var uapiNames = map[string]string{
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

// rangeText checks a number or a range of them, "a" or "a-b" with a <= b.
func rangeText(what, v string) (string, error) {
	lo, hi, isRange := strings.Cut(strings.ReplaceAll(v, " ", ""), "-")
	a, err := strconv.ParseUint(lo, 10, 32)
	if err != nil {
		return "", fmt.Errorf("%s %q isn't a number or a range", what, v)
	}
	if !isRange {
		return lo, nil
	}
	b, err := strconv.ParseUint(hi, 10, 32)
	if err != nil || b < a {
		return "", fmt.Errorf("%s %q isn't a number or a range", what, v)
	}
	return lo + "-" + hi, nil
}

// IsAmnezia: whether any of AmneziaWG's own settings is on (else it is plain WireGuard).
func (c *Config) IsAmnezia() bool { return len(c.Obfuscation) > 0 }

func parseKey(what, v string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s isn't a WireGuard key", what)
	}
	return b, nil
}

func parsePrefix(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		return p, err
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func list(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ParseConfig reads a .conf as wg-quick and the AmneziaVPN app write it. Settings only wg-quick
// uses (ListenPort, Table, PostUp, SaveConfig...) are left out.
func ParseConfig(text string) (*Config, error) {
	c := &Config{MTU: 1280}
	obf := map[string]string{}
	section := ""
	var peer *Peer
	s := bufio.NewScanner(strings.NewReader(text))
	s.Buffer(make([]byte, 64*1024), 1<<20)
	for s.Scan() {
		line := s.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("can't read the line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		var err error
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				c.PrivateKey, err = parseKey("PrivateKey", value)
			case "address":
				for _, a := range list(value) {
					p, perr := parsePrefix(a)
					if perr != nil {
						return nil, fmt.Errorf("Address %q isn't an address", a)
					}
					c.Addresses = append(c.Addresses, p)
				}
			case "dns":
				for _, d := range list(value) {
					// Search domains may be listed too; only addresses are servers.
					if a, derr := netip.ParseAddr(d); derr == nil {
						c.DNS = append(c.DNS, a)
					}
				}
			case "mtu":
				c.MTU, err = strconv.Atoi(value)
				if err == nil && (c.MTU < 576 || c.MTU > 9000) {
					err = errors.New("MTU is out of range")
				}
			default:
				for _, k := range obfuscationKeys {
					if key == k && value != "" {
						obf[k] = value
					}
				}
				switch key {
				case "h1", "h2", "h3", "h4":
					// AWG 2: each header may be a range.
					if value != "" {
						obf[key], err = rangeText(strings.ToUpper(key), value)
					}
				case "headerprotectionkey":
					// The .conf has it in base64, as `awg genkey` makes it; the UAPI takes hex.
					var b []byte
					if b, err = parseKey("HeaderProtectionKey", value); err == nil {
						obf[key] = hex.EncodeToString(b)
					}
				case "randomtrailers", "disablecookies":
					var on bool
					if on, err = strconv.ParseBool(strings.ToLower(value)); err == nil {
						obf[key] = strconv.FormatBool(on)
					}
				}
			}
		case "peer":
			switch key {
			case "publickey":
				peer.PublicKey, err = parseKey("PublicKey", value)
			case "presharedkey":
				peer.PresharedKey, err = parseKey("PresharedKey", value)
			case "endpoint":
				if _, _, serr := net.SplitHostPort(value); serr != nil {
					err = fmt.Errorf("Endpoint %q has no port", value)
				}
				peer.Endpoint = value
			case "allowedips":
				for _, a := range list(value) {
					p, perr := parsePrefix(a)
					if perr != nil {
						return nil, fmt.Errorf("AllowedIPs %q isn't a range", a)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p)
				}
			case "persistentkeepalive":
				if value != "off" && value != "" {
					peer.Keepalive, err = rangeText("PersistentKeepalive", value)
					if peer.Keepalive == "0" {
						peer.Keepalive = ""
					}
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if c.PrivateKey == nil {
		return nil, errors.New("the config has no [Interface] PrivateKey")
	}
	if len(c.Addresses) == 0 {
		return nil, errors.New("the config has no [Interface] Address")
	}
	if len(c.Peers) == 0 {
		return nil, errors.New("the config has no [Peer]")
	}
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.PublicKey == nil || p.Endpoint == "" {
			return nil, errors.New("a [Peer] needs PublicKey and Endpoint")
		}
		if len(p.AllowedIPs) == 0 {
			p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		}
	}
	for _, k := range obfuscationKeys {
		v, ok := obf[k]
		// amneziawg-go refuses zero junk settings: zero means off, as in plain WireGuard. So are
		// AWG 3's switches when they are off.
		if !ok || ((k == "jc" || k == "jmin" || k == "jmax" || (len(k) == 2 && k[0] == 's')) && v == "0") || v == "false" {
			continue
		}
		name := k
		if n, ok := uapiNames[k]; ok {
			name = n
		}
		c.Obfuscation = append(c.Obfuscation, [2]string{name, v})
	}
	if len(c.DNS) == 0 {
		c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return c, nil
}

// UAPI is the config in amneziawg-go's own form; `endpoints` are the peers' addresses with each
// name already looked up (the UAPI takes addresses only).
func (c *Config) UAPI(endpoints []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(c.PrivateKey))
	for _, kv := range c.Obfuscation {
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(p.PublicKey))
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey))
		}
		fmt.Fprintf(&b, "endpoint=%s\n", endpoints[i])
		if p.Keepalive != "" {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.Keepalive)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a.String())
		}
	}
	return b.String()
}
