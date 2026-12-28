package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
	"golang.org/x/crypto/curve25519"
)

func keyPair(seed byte) (private, public []byte) {
	private = make([]byte, 32)
	for i := range private {
		private[i] = seed + byte(i)
	}
	private[0] &= 248
	private[31] = private[31]&127 | 64
	public, _ = curve25519.X25519(private, curve25519.Basepoint)
	return
}

// TestTunnelOnThisMachine connects the client to an AmneziaWG server of the test's own, on
// 127.0.0.1, with the same obfuscation settings, and fetches a reply from a TCP port inside it.
func TestTunnelOnThisMachine(t *testing.T) {
	serverPrivate, serverPublic := keyPair(1)
	clientPrivate, clientPublic := keyPair(77)
	obfuscation := "jc=4\njmin=40\njmax=70\ns1=52\ns2=60\nh1=1528357821\nh2=1847591234\nh3=975318642\nh4=1262735122\n"

	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=51999\n%spublic_key=%s\nallowed_ip=10.9.0.2/32\n", hex.EncodeToString(serverPrivate), obfuscation, hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	l, err := snet.ListenTCP(&net.TCPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello through AmneziaWG"))
			c.Close()
		}
	}()

	c, err := ParseConfig(`[Interface]
PrivateKey = ` + base64.StdEncoding.EncodeToString(clientPrivate) + `
Address = 10.9.0.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 60
H1 = 1528357821
H2 = 1847591234
H3 = 975318642
H4 = 1262735122
I1 = <b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc4b52471b2d459ddcc9a508dffddc97e4d40d811><r 16>
[Peer]
PublicKey = ` + base64.StdEncoding.EncodeToString(serverPublic) + `
Endpoint = 127.0.0.1:51999
AllowedIPs = 10.9.0.0/24
PersistentKeepalive = 5
`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tn, err := open(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.dev.Close()
	up, err := tn.net.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	got, _ := io.ReadAll(up)
	if string(got) != "hello through AmneziaWG" {
		t.Fatalf("got %q", got)
	}
	state, _ := tn.dev.IpcGet()
	if !handshakeDone(state) {
		t.Fatal("no handshake in the state")
	}
}
