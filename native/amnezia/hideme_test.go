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

func TestHidemeFreePlaces(t *testing.T) {
	b, err := os.ReadFile("testdata/hideme-free-list.json")
	if err != nil {
		t.Fatal(err)
	}
	places, err := parseFreePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	var hosts, codes []string
	for _, p := range places {
		hosts = append(hosts, p.Host)
		codes = append(codes, p.Code)
	}
	// The paid ones (Albania, Australia and its cities) are left out; "no-best" ones (Finland, the UK) go last.
	if got, want := strings.Join(hosts, ","), "free-fr-v4,free-de-v4,free-nl-v4,free-ch-v4,free-us-v4,free-fi-v4,free-uk-v4"; got != want {
		t.Fatalf("hosts %s, want %s", got, want)
	}
	if got, want := strings.Join(codes, ","), "FR,DE,NL,CH,US,FI,GB"; got != want {
		t.Fatalf("codes %s, want %s", got, want)
	}
	if places[2].Name != "Netherlands" || places[2].City != "Amsterdam" {
		t.Fatalf("Netherlands came as %+v", places[2])
	}
}

func TestHidemeFreePlacesInCities(t *testing.T) {
	list := `[{"hostname":"us-v4.hideservers.net","flag":"us","displayName":"United States","tags":["upgrade"],"geo":{"countryCode":"US"},
		"children":[{"hostname":"free-nyc-v4.hideservers.net","flag":"us","displayName":"New York - Free","tags":["free"],"geo":{"cityName":"New York","countryCode":"US"}}]},
		{"hostname":"free-uk-v4.hideservers.net","flag":"gb","displayName":"United Kingdom - Free","tags":["free"],"geo":{}}]`
	places, err := parseFreePlaces([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	if len(places) != 2 || places[0].Host != "free-nyc-v4" || places[0].Name != "New York" || places[1].Code != "GB" {
		t.Fatalf("got %+v", places)
	}
	if _, err := parseFreePlaces([]byte(`[{"hostname":"al-v4.hideservers.net","tags":["upgrade"]}]`)); err == nil {
		t.Fatal("a list with no free location should be an error")
	}
	if _, err := parseFreePlaces([]byte(`<html>`)); err == nil {
		t.Fatal("a page that isn't the list should be an error")
	}
}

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
	if got := hostList(""); len(got) != len(hidemeFreeDefault) || got[0] != "free-nl-v4" {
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

	tok, err := c.token(ctx, "free-nl-v4", "someone", "secret", nil)
	if err != nil || string(tok) != "new-token" {
		t.Fatalf("token %q, %v", tok, err)
	}
	if _, err := c.token(ctx, "free-nl-v4", "someone", "wrong", nil); err == nil || !strings.Contains(err.Error(), "401") || unreachableErr(err) {
		t.Fatalf("a wrong password should be hide.me's 401, got %v", err)
	}
	renewed, err := c.token(ctx, "free-nl-v4", "", "", []byte("old-token"))
	if err != nil || string(renewed) != "new-token" {
		t.Fatalf("renewing: %q, %v", renewed, err)
	}
	peer, err := c.connect(ctx, "free-nl-v4", tok, testPublic)
	if err != nil || string(peer.SessionToken) != "session-token-for-tests" {
		t.Fatalf("connect: %+v, %v", peer, err)
	}
	if err := c.disconnect(ctx, "free-nl-v4", peer.SessionToken); err != nil {
		t.Fatal(err)
	}

	b64 := base64.StdEncoding.EncodeToString
	want := []map[string]any{
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-nl-v4", "username": "someone", "password": "secret"},
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-nl-v4", "username": "someone", "password": "wrong"},
		{"path": "/v1.0.0/accessToken", "domain": "hide.me", "host": "free-nl-v4", "accessToken": b64([]byte("old-token"))},
		{"path": "/v1.0.0/connect", "domain": "hide.me", "host": "free-nl-v4", "accessToken": b64([]byte("new-token")), "publicKey": testPublic},
		{"path": "/v1.0.0/disconnect", "domain": "hide.me", "host": "free-nl-v4", "sessionToken": b64([]byte("session-token-for-tests"))},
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
	if err := writeSaved(dir, &hidemeSaved{User: "someone", Token: []byte("tok")}); err != nil {
		t.Fatal(err)
	}
	s, err := readSaved(dir)
	if err != nil || s.User != "someone" || string(s.Token) != "tok" {
		t.Fatalf("got %+v, %v", s, err)
	}
	if info, _ := os.Stat(dir + "/" + hidemeTokenFile); info.Mode().Perm() != 0o600 {
		t.Fatalf("the token is readable by others: %v", info.Mode())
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
	_, err := c.token(ctx, "free-nl-v4", "someone", "wrong", nil)
	if err == nil || err.Error() != "sign-in: hide.me didn't accept the user name or password (401)" {
		t.Fatalf("sign-in: %v", err)
	}
	if needsSignIn(err) || unreachableErr(err) {
		t.Fatal("a wrong password is the sign-in's own answer, not a call to sign in again")
	}
	_, err = c.token(ctx, "free-nl-v4", "", "", []byte("old"))
	if err == nil || !strings.HasPrefix(err.Error(), "sign-in renewal: ") || !needsSignIn(err) {
		t.Fatalf("renewal: %v", err)
	}
	_, err = c.connect(ctx, "free-nl-v4", []byte("tok"), testPublic)
	if err == nil || err.Error() != "connect: hide.me answered (418): session limit reached" {
		t.Fatalf("connect: %v", err)
	}
	if s := statusOf(err); s == nil || s.Step != stepConnect || s.Code != 418 {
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
	saved := &hidemeSaved{User: "someone", Token: []byte("old")}
	peer, err := c.connectRenewing(context.Background(), 5*time.Second, dir, "free-uk-v4", saved, testPublic)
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

// Only when the renewal is refused too does the user need to sign in again; a connect that works
// first time asks for no renewal.
func TestHidemeConnectRenewRefused(t *testing.T) {
	var n int
	c := testHidemeClient(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusUnauthorized)
	})
	dir := t.TempDir()
	_, err := c.connectRenewing(context.Background(), 5*time.Second, dir, "free-uk-v4", &hidemeSaved{Token: []byte("old")}, testPublic)
	if !needsSignIn(err) || statusOf(err).Step != stepRenew || n != 2 {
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
	if _, err := ok.connectRenewing(context.Background(), 5*time.Second, dir, "free-uk-v4", &hidemeSaved{Token: []byte("tok")}, testPublic); err != nil || n != 1 {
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
	_, err = c.connect(ctx, "free-uk-v4", []byte("tok"), testPublic)
	if err == nil || !strings.HasPrefix(err.Error(), "connect: ") || !unreachableErr(err) {
		t.Fatalf("a refused way in: %v", err)
	}
	if name := <-got; name != "free-uk-v4.hideservers.net" {
		t.Fatalf("the way in got %q", name)
	}
}
