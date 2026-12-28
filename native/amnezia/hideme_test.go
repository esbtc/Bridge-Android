package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// An answer to connect in the shape hide.me's servers send (the Linux client's rest/connectResponse.go:
// Go's net.UDPAddr for the endpoint, the keepalive as a time.Duration in nanoseconds, plain IPs);
// the keys and addresses are made up.
var hidemeConnectFixture = `{
	"publicKey": "` + testPublic + `",
	"endpoint": {"IP": "203.0.113.20", "Port": 432, "Zone": ""},
	"presharedKey": "` + testShared + `",
	"persistentKeepalive": 20000000000,
	"allowedIps": ["10.130.12.7", "fd00:6968:6465:6d65::c07"],
	"DNS": ["10.130.0.1", "fd00:6968:6465:6d65::1"],
	"gateway": ["10.130.0.1", "fd00:6968:6465:6d65::1"],
	"staleAccessToken": false,
	"sessionToken": "c2Vzc2lvbi10b2tlbi1mb3ItdGVzdHM="
}`

func TestHidemePeerConf(t *testing.T) {
	p, err := parsePeer([]byte(hidemeConnectFixture))
	if err != nil {
		t.Fatal(err)
	}
	if string(p.SessionToken) != "session-token-for-tests" || p.StaleAccessToken {
		t.Fatalf("session %q stale %v", p.SessionToken, p.StaleAccessToken)
	}
	text := p.conf(testPrivate, "198.51.100.1")
	for _, want := range []string{
		"PrivateKey = " + testPrivate,
		"Address = 10.130.12.7/32, fd00:6968:6465:6d65::c07/128",
		"DNS = 10.130.0.1, fd00:6968:6465:6d65::1",
		"PublicKey = " + testPublic,
		"PresharedKey = " + testShared,
		"AllowedIPs = 0.0.0.0/0, ::/0",
		// The endpoint's own address, not the one the API answered on.
		"Endpoint = 203.0.113.20:432",
		"PersistentKeepalive = 20",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("the config lacks %q:\n%s", want, text)
		}
	}
	c, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsAmnezia() || len(c.Addresses) != 2 || c.Peers[0].Keepalive != "20" {
		t.Fatalf("parsed as %+v", c)
	}
	if !strings.Contains(c.UAPI([]string{"203.0.113.20:432"}), "endpoint=203.0.113.20:432") {
		t.Fatal("the UAPI lacks the endpoint")
	}
}

func TestHidemePeerWithoutEndpointAddress(t *testing.T) {
	var m map[string]any
	_ = json.Unmarshal([]byte(hidemeConnectFixture), &m)
	m["endpoint"] = map[string]any{"IP": "", "Port": 432}
	delete(m, "persistentKeepalive")
	delete(m, "presharedKey")
	b, _ := json.Marshal(m)
	p, err := parsePeer(b)
	if err != nil {
		t.Fatal(err)
	}
	text := p.conf(testPrivate, "198.51.100.1")
	if !strings.Contains(text, "Endpoint = 198.51.100.1:432") || !strings.Contains(text, "PersistentKeepalive = 25") || strings.Contains(text, "PresharedKey") {
		t.Fatalf("got:\n%s", text)
	}
}

func TestHidemePeerRefusesBadAnswers(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"publicKey":"` + testPublic + `","endpoint":{"IP":"203.0.113.20","Port":432}}`,
		`{"publicKey":"` + testPublic + `","allowedIps":["10.0.0.2"],"endpoint":{"IP":"203.0.113.20","Port":0}}`,
		`{"publicKey":"c2hvcnQ=","allowedIps":["10.0.0.2"],"endpoint":{"IP":"203.0.113.20","Port":432}}`,
		`not json`,
	} {
		if _, err := parsePeer([]byte(bad)); err == nil {
			t.Fatalf("%s should be refused", bad)
		}
	}
}

func TestHidemeToken(t *testing.T) {
	tok, err := parseToken([]byte(`"dG9rZW4tYnl0ZXM="` + "\n"))
	if err != nil || string(tok) != "token-bytes" {
		t.Fatalf("got %q, %v", tok, err)
	}
	for _, bad := range []string{``, `""`, `{"token":"x"}`, `"not base64!"`} {
		if _, err := parseToken([]byte(bad)); err == nil {
			t.Fatalf("%q should be refused", bad)
		}
	}
}

func TestHidemeHosts(t *testing.T) {
	if got := strings.Join(hostList(" free-NL-v4.hideservers.net , free-de-v4,,bad/host"), ","); got != "free-nl-v4,free-de-v4" {
		t.Fatalf("got %s", got)
	}
	// The free plan has one server only, for the sign-in and for connect.
	if got := hostList(""); len(got) != 1 || got[0] != "free-unlimited" {
		t.Fatalf("got %v", got)
	}
}

func TestHidemePins(t *testing.T) {
	block, _ := pem.Decode(hidemeRootPEM)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if root.Subject.CommonName != "Hide.Me Root CA" {
		t.Fatalf("the embedded root is %q", root.Subject.CommonName)
	}
	if err := verifyHidemePins(nil, [][]*x509.Certificate{{root}}); err != nil {
		t.Fatalf("hide.me's own root should pass: %v", err)
	}
	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	ca := other.Certificate()
	ca.IsCA = true
	if err := verifyHidemePins(nil, [][]*x509.Certificate{{ca}}); err == nil {
		t.Fatal("another CA should fail")
	}
	if err := verifyHidemePins(nil, nil); err == nil {
		t.Fatal("no chain should fail")
	}
}

// The requests as hide.me's API takes them (rest/accessTokenRequest.go, connectRequest.go,
// disconnectRequest.go and scripts/*.ash): JSON with base64 bytes, POSTed to /v1.0.0/<method>.
func TestHidemeRequests(t *testing.T) {
	var seen []map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["path"] = r.URL.Path
		seen = append(seen, m)
		switch r.URL.Path {
		case "/v1.0.0/accessToken":
			if m["password"] == "wrong" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `"`+base64.StdEncoding.EncodeToString([]byte("new-token"))+`"`)
		case "/v1.0.0/connect":
			_, _ = io.WriteString(w, hidemeConnectFixture)
		case "/v1.0.0/disconnect":
			_, _ = io.WriteString(w, `true`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, err := newHidemeClient("")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	ctx := context.Background()

	tok, err := c.token(ctx, "free-unlimited", "someone", "secret", nil)
	if err != nil || string(tok) != "new-token" {
		t.Fatalf("token %q, %v", tok, err)
	}
	if _, err := c.token(ctx, "free-unlimited", "someone", "wrong", nil); err == nil || !strings.Contains(err.Error(), "401") || unreachableErr(err) {
		t.Fatalf("a wrong password should be hide.me's 401, got %v", err)
	}
	renewed, err := c.token(ctx, "free-unlimited", "", "", []byte("old-token"))
	if err != nil || string(renewed) != "new-token" {
		t.Fatalf("renewing: %q, %v", renewed, err)
	}
	peer, err := c.connect(ctx, "free-unlimited", tok, testPublic)
	if err != nil || string(peer.SessionToken) != "session-token-for-tests" {
		t.Fatalf("connect: %+v, %v", peer, err)
	}
	if err := c.disconnect(ctx, "free-unlimited", peer.SessionToken); err != nil {
		t.Fatal(err)
	}

	b64 := base64.StdEncoding.EncodeToString
	want := []map[string]any{
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-unlimited", "username": "someone", "password": "secret"},
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-unlimited", "username": "someone", "password": "wrong"},
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-unlimited", "accessToken": b64([]byte("old-token"))},
		{"path": "/v1.0.0/connect", "domain": "hide.me", "host": "free-unlimited", "accessToken": b64([]byte("new-token")), "publicKey": testPublic},
		{"path": "/v1.0.0/disconnect", "domain": "hide.me", "host": "free-unlimited", "sessionToken": b64([]byte("session-token-for-tests"))},
	}
	if len(seen) != len(want) {
		t.Fatalf("%d requests, want %d: %v", len(seen), len(want), seen)
	}
	for i := range want {
		if len(seen[i]) != len(want[i]) {
			t.Fatalf("request %d has %v, want %v", i, seen[i], want[i])
		}
		for k, v := range want[i] {
			if seen[i][k] != v {
				t.Fatalf("request %d: %s is %v, want %v", i, k, seen[i][k], v)
			}
		}
	}
}

func TestHidemeSaved(t *testing.T) {
	dir := t.TempDir()
	if _, err := readSaved(dir); err == nil {
		t.Fatal("nothing saved yet")
	}
	if err := writeSaved(dir, &hidemeSaved{User: "someone", Token: []byte("tok"), Host: hidemeFreeHost, Fresh: true}); err != nil {
		t.Fatal(err)
	}
	s, err := readSaved(dir)
	if err != nil || s.User != "someone" || string(s.Token) != "tok" || !s.Fresh {
		t.Fatalf("got %+v, %v", s, err)
	}
	if info, _ := os.Stat(dir + "/" + hidemeTokenFile); info.Mode().Perm() != 0o600 {
		t.Fatalf("the token is readable by others: %v", info.Mode())
	}
}

// A token an older Bulldozer saved (from a country server, with no host) is dropped, so the app
// asks for a fresh sign-in on free-unlimited.
func TestHidemeOldTokenDropped(t *testing.T) {
	for _, old := range []string{`{"user":"someone","token":"dG9r"}`, `{"user":"someone","token":"dG9r","host":"free-uk-v4"}`} {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/"+hidemeTokenFile, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readSaved(dir); err != errNotSignedIn {
			t.Fatalf("%s: %v", old, err)
		}
		if _, err := os.Stat(dir + "/" + hidemeTokenFile); !os.IsNotExist(err) {
			t.Fatalf("%s is still kept", old)
		}
	}
}

// A test hide.me: a TLS server whose handlers are given, reached by the client whatever the host.
func testHidemeClient(t *testing.T, h http.HandlerFunc) *hidemeClient {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	c, err := newHidemeClient("")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	return c
}

// Errors say which step hide.me refused at, and what it said when it said anything.
func TestHidemeStepErrors(t *testing.T) {
	c := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0.0/accessToken":
			w.WriteHeader(http.StatusUnauthorized)
		case "/v1.0.0/connect":
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, "  session\nlimit\x00 reached ")
		}
	})
	ctx := context.Background()
	_, err := c.token(ctx, "free-unlimited", "someone", "wrong", nil)
	if err == nil || err.Error() != "sign-in on free-unlimited: hide.me didn't accept the user name or password (401)" {
		t.Fatalf("sign-in: %v", err)
	}
	if needsSignIn(err) || unreachableErr(err) {
		t.Fatal("a wrong password is the sign-in's own answer, not a call to sign in again")
	}
	_, err = c.token(ctx, "free-unlimited", "", "", []byte("old"))
	if err == nil || !strings.HasPrefix(err.Error(), "sign-in renewal on free-unlimited: ") || !needsSignIn(err) {
		t.Fatalf("renewal: %v", err)
	}
	_, err = c.connect(ctx, "free-unlimited", []byte("tok"), testPublic)
	if err == nil || err.Error() != "connect on free-unlimited: hide.me answered (418): session limit reached" {
		t.Fatalf("connect: %v", err)
	}
	if s := statusOf(err); s == nil || s.Step != stepConnect || s.Host != "free-unlimited" || s.Code != 418 {
		t.Fatalf("status %+v", s)
	}
	if got := bodyText([]byte(strings.Repeat("é", 300))); len([]rune(got)) != 201 {
		t.Fatalf("a long answer comes as %d characters", len([]rune(got)))
	}
}

// A 401 at connect renews the token from the old one, keeps it and connects once more.
func TestHidemeConnectRenews(t *testing.T) {
	var paths []string
	c := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		paths = append(paths, r.URL.Path+" "+fmt.Sprint(m["accessToken"]))
		b64 := base64.StdEncoding.EncodeToString
		switch r.URL.Path {
		case "/v1.0.0/accessToken":
			if m["accessToken"] != b64([]byte("old")) || m["username"] != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `"`+b64([]byte("fresh"))+`"`)
		case "/v1.0.0/connect":
			if m["accessToken"] != b64([]byte("fresh")) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, hidemeConnectFixture)
		}
	})
	dir := t.TempDir()
	saved := &hidemeSaved{User: "someone", Token: []byte("old"), Host: hidemeFreeHost}
	peer, err := c.connectRenewing(context.Background(), 5*time.Second, dir, "free-unlimited", saved, testPublic)
	if err != nil || string(peer.SessionToken) != "session-token-for-tests" {
		t.Fatalf("got %+v, %v", peer, err)
	}
	if len(paths) != 3 || !strings.HasPrefix(paths[0], "/v1.0.0/connect") || !strings.HasPrefix(paths[1], "/v1.0.0/accessToken") || !strings.HasPrefix(paths[2], "/v1.0.0/connect") {
		t.Fatalf("requests %v", paths)
	}
	kept, err := readSaved(dir)
	if err != nil || string(kept.Token) != "fresh" || kept.User != "someone" {
		t.Fatalf("kept %+v, %v", kept, err)
	}
}

// A token that connected before and is now refused at connect and renewal: sign in again. A
// connect that works first time asks for no renewal, and marks the sign-in as having connected.
func TestHidemeConnectRenewRefused(t *testing.T) {
	var n int
	c := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusUnauthorized)
	})
	dir := t.TempDir()
	_, err := c.connectRenewing(context.Background(), 5*time.Second, dir, "free-unlimited", &hidemeSaved{Token: []byte("old"), Host: hidemeFreeHost}, testPublic)
	if !needsSignIn(err) || noClient(err) || statusOf(err).Step != stepRenew || statusOf(err).Host != "free-unlimited" || n != 2 {
		t.Fatalf("after %d requests: %v", n, err)
	}
	if _, err := readSaved(dir); err == nil {
		t.Fatal("nothing should be saved when the renewal is refused")
	}

	n = 0
	ok := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		_, _ = io.WriteString(w, hidemeConnectFixture)
	})
	saved := &hidemeSaved{User: "someone", Token: []byte("tok"), Host: hidemeFreeHost, Fresh: true}
	if _, err := ok.connectRenewing(context.Background(), 5*time.Second, dir, "free-unlimited", saved, testPublic); err != nil || n != 1 {
		t.Fatalf("after %d requests: %v", n, err)
	}
	if kept, err := readSaved(dir); err != nil || kept.Fresh {
		t.Fatalf("after connecting, kept %+v, %v", kept, err)
	}
}

// A 401 that persists with a fresh sign-in is not about the token: the free plan may not take this
// client, and signing in again wouldn't help.
func TestHidemeFreshSignInRefused(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	// A sign-in with the password that never connected, refused at connect and at renewal.
	var n int
	c := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusUnauthorized)
	})
	_, err := c.connectRenewing(context.Background(), 5*time.Second, t.TempDir(), "free-unlimited", &hidemeSaved{Token: []byte("new"), Host: hidemeFreeHost, Fresh: true}, testPublic)
	if !noClient(err) || n != 2 || !strings.Contains(err.Error(), "third-party clients") || !strings.Contains(err.Error(), "free-unlimited") {
		t.Fatalf("after %d requests: %v", n, err)
	}

	// A renewal that works, then connect refuses the renewed token too.
	n = 0
	r := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.Path == "/v1.0.0/accessToken" {
			_, _ = io.WriteString(w, `"`+b64([]byte("renewed"))+`"`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	_, err = r.connectRenewing(context.Background(), 5*time.Second, t.TempDir(), "free-unlimited", &hidemeSaved{Token: []byte("old"), Host: hidemeFreeHost}, testPublic)
	if !noClient(err) || n != 3 || statusOf(err).Step != stepConnect {
		t.Fatalf("after %d requests: %v", n, err)
	}
}

func TestHidemeHostWait(t *testing.T) {
	if hostWait("") != 12*time.Second || hostWait("127.0.0.1:1080") != 30*time.Second {
		t.Fatalf("direct %v, relayed %v", hostWait(""), hostWait("127.0.0.1:1080"))
	}
}

// Through a way in, the SOCKS5 request carries hide.me's name, not an address this phone looked up.
func TestHidemeRelayGetsName(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(conn, buf[:buf[1]])
		_, _ = conn.Write([]byte{5, 0})
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return
		}
		if buf[3] != 3 { // not a name
			got <- fmt.Sprintf("address type %d", buf[3])
			return
		}
		_, _ = io.ReadFull(conn, buf[:1])
		name := make([]byte, buf[0])
		_, _ = io.ReadFull(conn, name)
		got <- string(name)
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // refused
	}()
	c, err := newHidemeClient(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = c.connect(ctx, "free-unlimited", []byte("tok"), testPublic)
	if err == nil || !strings.HasPrefix(err.Error(), "connect on free-unlimited: ") || !unreachableErr(err) {
		t.Fatalf("a refused way in: %v", err)
	}
	if name := <-got; name != "free-unlimited.hideservers.net" {
		t.Fatalf("the way in got %q", name)
	}
}
