package main

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Keys made up for the test, not anyone's.
var (
	testPrivate = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	testPublic  = base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	testShared  = base64.StdEncoding.EncodeToString([]byte("sharedsharedsharedsharedshared!!"))
)

func sample() string {
	return `# exported by the AmneziaVPN app
[Interface]
PrivateKey = ` + testPrivate + `
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1376
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 0
H1 = 1528357821
H2 = 1847591234
H3 = 975318642
H4 = 1262735122
I1 = <b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc4b52471b2d459ddcc9a508dffddc97e4d40d811>
ListenPort = 51820

[Peer]
PublicKey = ` + testPublic + `
PresharedKey = ` + testShared + `
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25 # keeps the NAT open
`
}

func TestParseAmneziaConfig(t *testing.T) {
	c, err := ParseConfig(sample())
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsAmnezia() || c.MTU != 1376 || len(c.Addresses) != 2 || c.Addresses[0].String() != "10.8.1.2/32" || len(c.DNS) != 2 {
		t.Fatalf("read wrongly: %+v", c)
	}
	p := c.Peers[0]
	if p.Endpoint != "vpn.example.com:51820" || p.Keepalive != 25 || len(p.AllowedIPs) != 2 || p.PresharedKey == nil {
		t.Fatalf("peer read wrongly: %+v", p)
	}
	u := c.UAPI([]string{"192.0.2.7:51820"})
	for _, want := range []string{
		"private_key=" + hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef")) + "\n",
		"jc=4\njmin=40\njmax=70\ns1=52\nh1=1528357821\nh2=1847591234\nh3=975318642\nh4=1262735122\ni1=<b 0xc6",
		"public_key=" + hex.EncodeToString([]byte("fedcba9876543210fedcba9876543210")) + "\n",
		"preshared_key=",
		"endpoint=192.0.2.7:51820\n",
		"persistent_keepalive_interval=25\n",
		"allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("UAPI lacks %q:\n%s", want, u)
		}
	}
	// S2 = 0 is off, and ListenPort is wg-quick's own.
	if strings.Contains(u, "s2=") || strings.Contains(u, "listen") {
		t.Errorf("UAPI has what it shouldn't:\n%s", u)
	}
	// amneziawg-go takes the keys before the first peer.
	if strings.Index(u, "h4=") > strings.Index(u, "public_key=") {
		t.Errorf("obfuscation after the peer:\n%s", u)
	}
}

func TestParsePlainWireGuard(t *testing.T) {
	text := "[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2\nJc = 0\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=203.0.113.1:443\n"
	c, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsAmnezia() || c.MTU != 1280 || c.DNS[0].String() != "1.1.1.1" || c.Addresses[0].String() != "10.0.0.2/32" || len(c.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("read wrongly: %+v", c)
	}
}

func TestParseRefusesBrokenConfig(t *testing.T) {
	for _, text := range []string{
		"[Interface]\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4:1\n",
		"[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n",
		"[Interface]\nPrivateKey=short\nAddress=10.0.0.2/32\n",
		"[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4\n",
	} {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestHandshakeDone(t *testing.T) {
	if handshakeDone("public_key=ab\nlast_handshake_time_sec=0\n") || !handshakeDone("last_handshake_time_sec=1735300000\n") {
		t.Fatal("handshake read wrongly")
	}
}
