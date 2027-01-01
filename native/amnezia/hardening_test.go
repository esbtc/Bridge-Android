package main

import (
	"net/http"
	"strings"
	"testing"
)

// The helper checks AWG 3's bounds itself, like the app does at import (backported from the
// Windows helper), and refuses a config past the size cap.
func TestAwg3BoundsInHelper(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 10.8.1.2/32\n"
	peer := "\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\n"
	for _, bad := range []string{
		"ContentPaddingAddition = 65536\n",
		"ContentPaddingAddition = 40-20\n",
		"RekeyAfterTime = 1000001\n",
		"RekeyTimeout = 1000001\n",
		"RejectAfterTime = 1000001\n",
		"KeepaliveTimeout = 1000001\n",
		"MaxHandshakeAttempts = 100001\n",
		"Jc = 1-2\n",
	} {
		if _, err := ParseConfig(base + bad + peer); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, good := range []string{
		"ContentPaddingAddition = 0-65535\n",
		"RekeyTimeout = 5\n",
		"HeaderProtectionKey =\nRandomTrailers =\nDisableCookies = false\n",
	} {
		if _, err := ParseConfig(base + good + peer); err != nil {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
	if _, err := ParseConfig(base + strings.Repeat("# padding\n", 40_000) + peer); err == nil {
		t.Error("a config past 256 KB was accepted")
	}
}

func TestDuplicateAndOffAndUnpadded(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 10.8.1.2/32\nMTU = 1280\nMTU = 1400\n\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\n"
	if _, err := ParseConfig(conf); err == nil {
		t.Error("a setting given twice was accepted")
	}
	// PersistentKeepalive = Off, and a key without its padding, as a hand-written config may have.
	unpadded := testPrivate[:len(testPrivate)-1]
	conf = "[Interface]\nPrivateKey = " + unpadded + "\nAddress = 10.8.1.2/32\n\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = Off\n"
	if _, err := ParseConfig(conf); err != nil {
		t.Errorf("Off / unpadded key refused: %v", err)
	}
	// Address, DNS and AllowedIPs may repeat and add up.
	conf = "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 10.8.1.2/32\nAddress = 10.8.1.3/32\nDNS = 1.1.1.1\nDNS = 8.8.8.8\n\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\n"
	if _, err := ParseConfig(conf); err != nil {
		t.Errorf("repeated Address/DNS/AllowedIPs refused: %v", err)
	}
}

// Gateway proxies: https only, no userinfo, no localhost or private host.
func TestProxyURLUsable(t *testing.T) {
	for _, u := range []string{
		"https://proxy.example.com/",
		"https://8.8.8.8:8443/",
	} {
		if !proxyURLUsable(u) {
			t.Errorf("%s refused", u)
		}
	}
	for _, u := range []string{
		"http://proxy.example.com/",
		"https://user:pass@proxy.example.com/",
		"https://localhost/",
		"https://x.localhost/",
		"https://printer.local/",
		"https://127.0.0.1/",
		"https://192.168.1.1/",
		"https://10.0.0.5/",
		"https://[::1]/",
		"https://127.1/",
		"https://2130706433/",
		"https://0x7f000001/",
		"not a url",
		"",
	} {
		if proxyURLUsable(u) {
			t.Errorf("%s accepted", u)
		}
	}
}

// The gateway client's redirects never go to plain http (another host), this phone or its
// local network; https to a public host, and the gateway's own http host staying itself, pass.
func TestGatewayRedirect(t *testing.T) {
	req := func(u string) *http.Request {
		r, err := http.NewRequest("POST", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	https := []*http.Request{req("https://proxy.example.com/v1/config")}
	for _, u := range []string{
		"https://other.example.com/v1/config",
		"https://8.8.8.8/v1/config",
	} {
		if err := checkGatewayRedirect(req(u), https); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://other.example.com/v1/config",
		"http://proxy.example.com/v1/config",
		"https://127.0.0.1/v1/config",
		"https://192.168.1.1/v1/config",
		"https://[::1]/v1/config",
		"https://localhost/v1/config",
		"https://router.local/v1/config",
		"https://router/v1/config",
		"https://127.1/v1/config",
		"https://2130706433/v1/config",
		"https://user:pass@other.example.com/v1/config",
		"ftp://other.example.com/v1/config",
	} {
		if err := checkGatewayRedirect(req(u), https); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	// The gateway itself is asked over http with a sealed body: staying on its host is fine,
	// going anywhere else over http, or to a private address, is not.
	gw := []*http.Request{req("http://gw.amnezia.org:80/v1/config")}
	if err := checkGatewayRedirect(req("http://gw.amnezia.org/v1/config"), gw); err != nil {
		t.Errorf("the gateway staying on its own host was refused: %v", err)
	}
	if err := checkGatewayRedirect(req("https://gw.amnezia.org/v1/config"), gw); err != nil {
		t.Errorf("the gateway upgrading to https was refused: %v", err)
	}
	for _, u := range []string{"http://other.example.com/", "http://127.0.0.1/", "https://10.0.0.5/"} {
		if err := checkGatewayRedirect(req(u), gw); err == nil {
			t.Errorf("%s accepted from the gateway", u)
		}
	}
}
