package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A tunnel whose server never answered must not hold every connection for the netstack's
// ~20 s dial timeout before the SOCKS refusal: once silence is declared, refusals are
// immediate, and even before that a dial is capped well under 20 s.
func TestDialWait(t *testing.T) {
	if wait, refuse := dialWait(true, false); !refuse || wait != 0 {
		t.Fatalf("silent, no handshake: want immediate refusal, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(true, true); refuse || wait != 8*time.Second {
		t.Fatalf("handshake done after silence: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(false, false); refuse || wait != 8*time.Second {
		t.Fatalf("still waiting for the handshake: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(false, true); refuse || wait != 8*time.Second {
		t.Fatalf("healthy tunnel: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
}

// Only a 200 answer from DNS over HTTPS is read: an error page holding JSON that looks like
// an answer must not be taken for one.
func TestDohOnlyReads200(t *testing.T) {
	answer := `{"Answer":[{"type":1,"data":"203.0.113.7"}]}`
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(answer))
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(answer))
	}))
	defer good.Close()
	old := dohServers
	defer func() { dohServers = old }()

	dohServers = []string{bad.URL + "/?name=%s&type=A"}
	if ips, err := doh(context.Background(), http.DefaultClient, "vpn.example.com"); err == nil || len(ips) != 0 {
		t.Fatalf("a 502 answer was read: ips=%v err=%v", ips, err)
	}
	dohServers = []string{bad.URL + "/?name=%s&type=A", good.URL + "/?name=%s&type=A"}
	ips, err := doh(context.Background(), http.DefaultClient, "vpn.example.com")
	if err != nil || len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("the 200 answer after a 502 wasn't read: ips=%v err=%v", ips, err)
	}
}
