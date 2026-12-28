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
	// Obfuscation are AmneziaWG's settings (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5), as amneziawg-go's
	// UAPI names them (lower case), in the order of obfuscationKeys.
	Obfuscation [][2]string
	Peers       []Peer
}

type Peer struct {
	PublicKey    []byte
	PresharedKey []byte
	Endpoint     string // host:port; the host may be a name
	AllowedIPs   []netip.Prefix
	Keepalive    int
}

// obfuscationKeys are the settings amneziawg-go takes, in the order it is given them.
var obfuscationKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}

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
				if value != "off" {
					peer.Keepalive, err = strconv.Atoi(value)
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
		// amneziawg-go refuses zero junk settings: zero means off, as in plain WireGuard.
		if !ok || ((k == "jc" || k == "jmin" || k == "jmax" || k[0] == 's') && v == "0") {
			continue
		}
		c.Obfuscation = append(c.Obfuscation, [2]string{k, v})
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
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a.String())
		}
	}
	return b.String()
}
