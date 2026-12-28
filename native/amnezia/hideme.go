// hide.me with the user's own hide.me account (the free plan is enough): this phone makes its own
// WireGuard key, hide.me's key-exchange API on the VPN server itself (port 432, TLS 1.3 under
// eVenture's own CA) gives back the peer, and the tunnel runs here as for any WireGuard config.
// Written for Bulldozer from the protocol as hide.me documents it in its open-source Linux client
// (github.com/eventure/hide.client.linux: README, rest/*.go and scripts/*.ash); none of its code is
// used. hide.me is a trademark of eVenture Ltd.; Bulldozer is not made, sponsored or endorsed by it.
//
//	libamnezia.so hideme-login  --data DIR --hosts H1,H2 [--via HOST:PORT]
//	    reads the user name and the password from its input, one line each, and keeps only the
//	    Access-Token hide.me gives for them (DIR/token.json); prints OK {"user": …}
//	libamnezia.so hideme-places [--via HOST:PORT]
//	    hide.me's free locations, from its public server list; prints PLACES [{code, host, name, city}]
//	libamnezia.so hideme --data DIR --hosts H1,H2 --port P [--via HOST:PORT] [--relay HOST:PORT]
//	    connects to the first of the hosts that answers and offers the tunnel as a local SOCKS5 port;
//	    tells hide.me the session ended when it is stopped
//
// --via is a local SOCKS5 port of another way that hide.me's API is reached through; --relay is one
// that carries UDP, which the WireGuard packets (and the API) then go inside.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
)

// hide.me's root certificate, as its servers chain up to it and as its Linux client ships it (CA.pem).
//
//go:embed hideme-root-ca.pem
var hidemeRootPEM []byte

// The public-key pins (SHA-256 of the SubjectPublicKeyInfo, base64) of hide.me's root and server CAs;
// checked against the chain its servers sent on 2026-12-28.
var hidemePins = map[string]string{
	"Hide.Me Root CA":      "AdKh8rXi68jeqv5kEzF4wJ9M2R89gFuMILRQ1uwADQI=",
	"Hide.Me Server CA #1": "CsEyDelMHMPh9qLGgeQn8sJwdUwvc+fCMhOU9Ne5PbU=",
}

const (
	hidemeDomain    = "hide.me"
	hidemeSuffix    = ".hideservers.net"
	hidemeAPIPort   = "432"
	hidemeAPI       = "v1.0.0"
	hidemeTLSName   = "hideservers.net"
	hidemeListURL   = "https://api.hide.me/v1/network/free/en"
	hidemeAgent     = "Bulldozer (Android)"
	hidemeTokenFile = "token.json"
)

// How long one server gets to answer before the next is tried: a filtered one gives no answer at all.
// Through another way (a relay or a way in) the TCP and TLS handshakes cross that way's own servers
// first, which on a filtered network takes far longer.
const (
	hidemeHostWait        = 12 * time.Second
	hidemeHostWaitRelayed = 30 * time.Second
)

// hostWait is the time one hide.me server gets, `via` being the way the API is reached through, if any.
func hostWait(via string) time.Duration {
	if via != "" {
		return hidemeHostWaitRelayed
	}
	return hidemeHostWait
}

// The free locations as hide.me listed them on 2026-12-28, for when its list can't be fetched.
var hidemeFreeDefault = []hidemePlace{
	{"NL", "free-nl-v4", "Netherlands", "Amsterdam"},
	{"DE", "free-de-v4", "Germany", "Frankfurt"},
	{"FR", "free-fr-v4", "France", "Paris"},
	{"CH", "free-ch-v4", "Switzerland", ""},
	{"FI", "free-fi-v4", "Finland", "Helsinki"},
	{"GB", "free-uk-v4", "United Kingdom", ""},
	{"US", "free-us-v4", "United States", ""},
}

// ---------- the API's messages ----------

type hidemeTokenRequest struct {
	Host        string `json:"host,omitempty"`
	Domain      string `json:"domain"`
	AccessToken []byte `json:"accessToken,omitempty"` // base64 in JSON; renews a token instead of the name and password
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
}

type hidemeConnectRequest struct {
	Host        string `json:"host"`
	Domain      string `json:"domain"`
	AccessToken []byte `json:"accessToken"`
	PublicKey   []byte `json:"publicKey"`
}

type hidemeDisconnectRequest struct {
	Host         string `json:"host"`
	Domain       string `json:"domain"`
	SessionToken []byte `json:"sessionToken"`
}

// hidemePeer is the answer to connect: Go's net.UDPAddr for the endpoint ({"IP", "Port", "Zone"}),
// the keepalive in nanoseconds (a time.Duration), and plain IPs for the addresses.
type hidemePeer struct {
	PublicKey []byte `json:"publicKey"`
	Endpoint  struct {
		IP   string `json:"IP"`
		Port int    `json:"Port"`
	} `json:"endpoint"`
	PresharedKey     []byte   `json:"presharedKey"`
	Keepalive        int64    `json:"persistentKeepalive"`
	AllowedIps       []string `json:"allowedIps"`
	DNS              []string `json:"DNS"`
	Gateway          []string `json:"gateway"`
	StaleAccessToken bool     `json:"staleAccessToken"`
	SessionToken     []byte   `json:"sessionToken"`
}

// parsePeer reads connect's answer and checks it has what a tunnel needs.
func parsePeer(b []byte) (*hidemePeer, error) {
	var p hidemePeer
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("hide.me's answer can't be read: %v", err)
	}
	if len(p.PublicKey) != 32 {
		return nil, errors.New("hide.me's answer has no server key")
	}
	if len(p.AllowedIps) == 0 {
		return nil, errors.New("hide.me's answer has no address for this phone")
	}
	if p.Endpoint.Port <= 0 || p.Endpoint.Port > 65535 {
		return nil, errors.New("hide.me's answer has no server port")
	}
	return &p, nil
}

// parseToken reads accessToken's answer: the token as a JSON string of base64.
func parseToken(b []byte) ([]byte, error) {
	var s string
	if err := json.Unmarshal(bytes.TrimSpace(b), &s); err != nil {
		return nil, fmt.Errorf("hide.me's token can't be read: %v", err)
	}
	t, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(t) == 0 {
		return nil, errors.New("hide.me's token can't be read")
	}
	return t, nil
}

// conf makes the WireGuard config for this answer; `server` is the address the API answered on,
// used when the answer gives no endpoint address of its own.
func (p *hidemePeer) conf(private, server string) string {
	var addrs, dns []string
	for _, a := range p.AllowedIps {
		ip := net.ParseIP(strings.TrimSpace(a))
		switch {
		case ip == nil:
		case ip.To4() != nil:
			addrs = append(addrs, ip.String()+"/32")
		default:
			addrs = append(addrs, ip.String()+"/128")
		}
	}
	for _, d := range p.DNS {
		if ip := net.ParseIP(strings.TrimSpace(d)); ip != nil {
			dns = append(dns, ip.String())
		}
	}
	host := server
	if ip := net.ParseIP(p.Endpoint.IP); ip != nil && !ip.IsUnspecified() {
		host = ip.String()
	}
	keep := p.Keepalive / int64(time.Second)
	if keep <= 0 {
		keep = 25
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", private)
	fmt.Fprintf(&b, "Address = %s\n", strings.Join(addrs, ", "))
	if len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", base64.StdEncoding.EncodeToString(p.PublicKey))
	if len(p.PresharedKey) == 32 {
		fmt.Fprintf(&b, "PresharedKey = %s\n", base64.StdEncoding.EncodeToString(p.PresharedKey))
	}
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	fmt.Fprintf(&b, "Endpoint = %s\n", net.JoinHostPort(host, fmt.Sprint(p.Endpoint.Port)))
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keep)
	return b.String()
}

// ---------- the server list ----------

type hidemePlace struct {
	Code string `json:"code"` // the country, ISO 3166 (GB, not hide.me's "uk")
	Host string `json:"host"` // the host's short name, as the API takes it: free-nl-v4
	Name string `json:"name"`
	City string `json:"city,omitempty"`
}

type hidemeLocation struct {
	Hostname    string   `json:"hostname"`
	Flag        string   `json:"flag"`
	DisplayName string   `json:"displayName"`
	Tags        []string `json:"tags"`
	Geo         struct {
		CityName    string `json:"cityName"`
		CountryCode string `json:"countryCode"`
	} `json:"geo"`
	Children []hidemeLocation `json:"children"`
}

// parseFreePlaces picks the locations tagged "free" out of hide.me's server list (a tree: a country
// may hold cities), the ones it keeps out of its own "best location" ("no-best") last.
func parseFreePlaces(b []byte) ([]hidemePlace, error) {
	var all []hidemeLocation
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("hide.me's server list can't be read: %v", err)
	}
	var best, rest []hidemePlace
	var walk func([]hidemeLocation)
	walk = func(ls []hidemeLocation) {
		for _, l := range ls {
			free, noBest := false, false
			for _, t := range l.Tags {
				free = free || t == "free"
				noBest = noBest || t == "no-best"
			}
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(l.Hostname)), hidemeSuffix)
			if free && host != "" && !strings.ContainsAny(host, "/:") {
				code := strings.ToUpper(l.Geo.CountryCode)
				if code == "" {
					code = strings.ToUpper(l.Flag)
				}
				if code == "UK" {
					code = "GB"
				}
				name := strings.TrimSpace(strings.TrimSuffix(l.DisplayName, " - Free"))
				p := hidemePlace{Code: code, Host: host, Name: name, City: l.Geo.CityName}
				if noBest {
					rest = append(rest, p)
				} else {
					best = append(best, p)
				}
			}
			walk(l.Children)
		}
	}
	walk(all)
	out := append(best, rest...)
	if len(out) == 0 {
		return nil, errors.New("hide.me's server list has no free location")
	}
	return out, nil
}

// ---------- talking to the API ----------

type hidemeClient struct {
	via  string // a local SOCKS5 port, or ""
	http *http.Client
	// addr is the address the last host was reached on: hide.me's names point at several servers,
	// and a session belongs to the one that made it.
	addr string
}

func newHidemeClient(via string) (*hidemeClient, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(hidemeRootPEM) {
		return nil, errors.New("hide.me's root certificate can't be read")
	}
	c := &hidemeClient{via: via}
	t := &http.Transport{
		DialContext:           c.dial,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSClientConfig: &tls.Config{
			ServerName:            hidemeTLSName,
			RootCAs:               roots,
			MinVersion:            tls.VersionTLS13,
			VerifyPeerCertificate: verifyHidemePins,
		},
	}
	c.http = &http.Client{Transport: t, Timeout: 45 * time.Second}
	return c, nil
}

// verifyHidemePins: every CA in the verified chain must be one of hide.me's, by name and key.
func verifyHidemePins(_ [][]byte, chains [][]*x509.Certificate) error {
	if len(chains) == 0 {
		return errors.New("hide.me's certificate wasn't verified")
	}
	for _, chain := range chains {
		for _, cert := range chain {
			if !cert.IsCA {
				continue
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if hidemePins[cert.Subject.CommonName] != base64.StdEncoding.EncodeToString(sum[:]) {
				return fmt.Errorf("hide.me's certificate authority %q isn't the one expected", cert.Subject.CommonName)
			}
		}
	}
	return nil
}

func (c *hidemeClient) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if c.via != "" {
		// The way in gets the name, not this phone's lookup of it: on a filtered network this
		// phone's DNS answers can be false, and the way in's own lookup is the one that counts.
		d, err := proxy.SOCKS5("tcp", c.via, nil, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, err
		}
		return d.(proxy.ContextDialer).DialContext(ctx, network, net.JoinHostPort(host, port))
	}
	ips, lerr := lookup(ctx, host)
	if lerr != nil || len(ips) == 0 {
		return nil, fmt.Errorf("couldn't find %s: %v", host, lerr)
	}
	var d net.Dialer
	var last error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			c.addr = ip
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// The steps of hide.me's API, as errors name them.
const (
	stepSignIn     = "sign-in"
	stepRenew      = "sign-in renewal"
	stepConnect    = "connect"
	stepDisconnect = "disconnect"
)

// stepOf names the step of an API method.
func stepOf(method string) string {
	switch method {
	case "accessToken":
		return stepSignIn
	case "connect":
		return stepConnect
	case "disconnect":
		return stepDisconnect
	}
	return method
}

// errHidemeStatus is an HTTP status other than 200 from hide.me, with the step it came at and
// what hide.me said, if it said anything (it usually sends an empty body).
type errHidemeStatus struct {
	Step string
	Code int
	Body string
}

func (e *errHidemeStatus) Error() string {
	var why string
	switch {
	case e.Code == http.StatusUnauthorized && e.Step == stepSignIn:
		why = "hide.me didn't accept the user name or password"
	case e.Code == http.StatusUnauthorized && e.Step == stepRenew:
		why = "hide.me didn't renew the saved sign-in"
	case e.Code == http.StatusUnauthorized && e.Step == stepConnect:
		why = "hide.me refused the saved sign-in"
	case e.Code == http.StatusUnauthorized:
		why = "hide.me refused"
	case e.Code == http.StatusForbidden:
		why = "hide.me asks for an app update"
	default:
		why = "hide.me answered"
	}
	text := fmt.Sprintf("%s: %s (%d)", e.Step, why, e.Code)
	if e.Body != "" {
		text += ": " + e.Body
	}
	return text
}

// statusOf: hide.me's status in err, or nil when the error is not one.
func statusOf(err error) *errHidemeStatus {
	var s *errHidemeStatus
	if errors.As(err, &s) {
		return s
	}
	return nil
}

// isStatus: whether err is hide.me answering `code`.
func isStatus(err error, code int) bool {
	s := statusOf(err)
	return s != nil && s.Code == code
}

// bodyText makes hide.me's answer fit for one line of the app: printable, at most 200 characters.
func bodyText(b []byte) string {
	text := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, string(b))
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200]) + "…"
	}
	return text
}

func (c *hidemeClient) post(ctx context.Context, host, method string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	u := "https://" + net.JoinHostPort(host+hidemeSuffix, hidemeAPIPort) + "/" + hidemeAPI + "/" + method
	req, err := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", hidemeAgent)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", stepOf(method), err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return nil, &errHidemeStatus{Step: stepOf(method), Code: res.StatusCode, Body: bodyText(out)}
	}
	return out, nil
}

func (c *hidemeClient) token(ctx context.Context, host, user, password string, old []byte) ([]byte, error) {
	req := hidemeTokenRequest{Host: host, Domain: hidemeDomain, AccessToken: old}
	if old == nil {
		req.Username, req.Password = user, password
	}
	b, err := c.post(ctx, host, "accessToken", req)
	if err != nil {
		if s := statusOf(err); s != nil && old != nil {
			s.Step = stepRenew
		}
		return nil, err
	}
	return parseToken(b)
}

// connectRenewing connects with the saved sign-in; when hide.me refuses it (an empty 401, which is
// all hide.me says about a token it no longer takes, even when the account itself is fine), it
// renews the token from the old one on the same server, saves it and connects once more, as
// hide.me's own router scripts do. Only when the renewal itself is refused does the user need to
// sign in again.
// Each request gets `wait` of its own.
func (c *hidemeClient) connectRenewing(ctx context.Context, wait time.Duration, dir, host string, saved *hidemeSaved, public string) (*hidemePeer, error) {
	connect := func() (*hidemePeer, error) {
		cctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return c.connect(cctx, host, saved.Token, public)
	}
	peer, err := connect()
	if !isStatus(err, http.StatusUnauthorized) {
		return peer, err
	}
	say("NOTE %s refused the saved sign-in at connect; renewing it", host)
	tctx, tcancel := context.WithTimeout(ctx, wait)
	t, rerr := c.token(tctx, host, "", "", saved.Token)
	tcancel()
	if rerr != nil {
		if isStatus(rerr, http.StatusUnauthorized) {
			return nil, rerr
		}
		return nil, fmt.Errorf("%v; then %v", err, rerr)
	}
	saved.Token = t
	if werr := writeSaved(dir, saved); werr != nil {
		say("NOTE couldn't keep the renewed sign-in: %v", werr)
	}
	say("NOTE the sign-in was renewed")
	return connect()
}

func (c *hidemeClient) connect(ctx context.Context, host string, token []byte, public string) (*hidemePeer, error) {
	key, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		return nil, err
	}
	b, err := c.post(ctx, host, "connect", hidemeConnectRequest{Host: host, Domain: hidemeDomain, AccessToken: token, PublicKey: key})
	if err != nil {
		return nil, err
	}
	return parsePeer(b)
}

func (c *hidemeClient) disconnect(ctx context.Context, host string, session []byte) error {
	_, err := c.post(ctx, host, "disconnect", hidemeDisconnectRequest{Host: host, Domain: hidemeDomain, SessionToken: session})
	return err
}

// ---------- the saved sign-in ----------

type hidemeSaved struct {
	User  string `json:"user"`
	Token []byte `json:"token"`
}

func readSaved(dir string) (*hidemeSaved, error) {
	b, err := os.ReadFile(filepath.Join(dir, hidemeTokenFile))
	if err != nil {
		return nil, errors.New("not signed in to hide.me")
	}
	var s hidemeSaved
	if json.Unmarshal(b, &s) != nil || len(s.Token) == 0 {
		return nil, errors.New("not signed in to hide.me")
	}
	return &s, nil
}

func writeSaved(dir string, s *hidemeSaved) error {
	b, _ := json.Marshal(s)
	tmp := filepath.Join(dir, hidemeTokenFile+".new")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, hidemeTokenFile))
}

// hostList: the hosts given, else hide.me's free ones; short names only.
func hostList(text string) []string {
	var out []string
	for _, h := range strings.Split(text, ",") {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), hidemeSuffix)
		if h != "" && !strings.ContainsAny(h, "/:@") {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		for _, p := range hidemeFreeDefault {
			out = append(out, p.Host)
		}
	}
	return out
}

// unreachableErr: whether nothing answered, as opposed to hide.me refusing.
func unreachableErr(err error) bool {
	return err != nil && statusOf(err) == nil
}

// needsSignIn: whether only signing in again with the password can help.
func needsSignIn(err error) bool {
	s := statusOf(err)
	return s != nil && s.Code == http.StatusUnauthorized && s.Step != stepSignIn
}

// ---------- the commands ----------

func runHideme(cmd, dir, hosts, via, relay string, port int) {
	switch cmd {
	case "hideme-places":
		hidemePlaces(via)
	case "hideme-login":
		hidemeLogin(dir, hosts, via)
	case "hideme":
		if err := hidemeConnect(dir, hosts, via, relay, port); err != nil {
			fail(err)
		}
	default:
		fail(fmt.Errorf("unknown command %q", cmd))
	}
}

func hidemePlaces(via string) {
	c, err := newHidemeClient(via)
	if err != nil {
		fail(err)
	}
	// The list is on hide.me's public site, under the system's own certificate authorities.
	c.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", hidemeListURL, nil)
	req.Header.Set("User-Agent", hidemeAgent)
	res, err := c.http.Do(req)
	if err != nil {
		say("UNREACHABLE %s", strings.ReplaceAll(err.Error(), "\n", " "))
		os.Exit(2)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode != http.StatusOK {
		fail(&errHidemeStatus{Step: "server list", Code: res.StatusCode, Body: bodyText(b)})
	}
	places, err := parseFreePlaces(b)
	if err != nil {
		fail(err)
	}
	say("PLACES %s", jsonText(places))
}

func hidemeLogin(dir, hosts, via string) {
	in := bufio.NewReader(os.Stdin)
	user, _ := in.ReadString('\n')
	password, _ := in.ReadString('\n')
	user = strings.TrimSpace(user)
	password = strings.TrimRight(password, "\r\n")
	if user == "" || password == "" {
		fail(errors.New("a user name and a password are needed"))
	}
	if len(user) > 64 || len(password) > 64 {
		fail(errors.New("hide.me takes at most 64 characters for the user name and the password"))
	}
	c, err := newHidemeClient(via)
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// A token from any of hide.me's servers works on the others.
	var last error
	for _, h := range hostList(hosts) {
		hctx, hcancel := context.WithTimeout(ctx, hostWait(via))
		t, err := c.token(hctx, h, user, password, nil)
		hcancel()
		if err == nil {
			if err := writeSaved(dir, &hidemeSaved{User: user, Token: t}); err != nil {
				fail(err)
			}
			say("OK %s", jsonText(map[string]any{"user": user}))
			return
		}
		last = err
		if !unreachableErr(err) || ctx.Err() != nil {
			break
		}
		say("NOTE %s didn't answer: %v", h, err)
	}
	if unreachableErr(last) {
		say("UNREACHABLE %s", strings.ReplaceAll(last.Error(), "\n", " "))
		os.Exit(2)
	}
	fail(last)
}

func hidemeConnect(dir, hosts, via, relay string, port int) error {
	if port == 0 {
		return errors.New("--port is needed")
	}
	saved, err := readSaved(dir)
	if err != nil {
		return err
	}
	if relay != "" {
		s, err := dialAssociate(relay)
		if err != nil {
			return fmt.Errorf("%s can't carry the tunnel's UDP: %v", relay, err)
		}
		s.close()
		say("NOTE the tunnel goes through %s", relay)
		if via == "" {
			via = relay
		}
	}
	c, err := newHidemeClient(via)
	if err != nil {
		return err
	}
	private, public, err := newKeyPair()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var peer *hidemePeer
	var host, server string
	var last error
	for _, h := range hostList(hosts) {
		c.addr = ""
		peer, last = c.connectRenewing(ctx, hostWait(via), dir, h, saved, public)
		if last == nil {
			host, server = h, c.addr
			break
		}
		if !unreachableErr(last) || ctx.Err() != nil {
			break
		}
		say("NOTE %s didn't answer: %v", h, last)
	}
	if peer == nil {
		if needsSignIn(last) {
			return fmt.Errorf("SIGNIN %v", last)
		}
		if unreachableErr(last) {
			return fmt.Errorf("hide.me didn't answer: %v", last)
		}
		return last
	}
	if server == "" {
		server = host + hidemeSuffix
	}
	say("SERVER %s", jsonText(map[string]any{"host": host, "address": server}))
	// When the session ends, hide.me is told, so it doesn't count against the account's one device.
	defer func() {
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.addr = ""
		if err := c.disconnect(dctx, host, peer.SessionToken); err != nil {
			say("NOTE couldn't tell hide.me the session ended: %v", err)
		}
	}()
	if peer.StaleAccessToken {
		// hide.me asks for a new token: it comes from the old one, no password needed.
		go func() {
			tctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			defer cancel()
			if t, err := c.token(tctx, host, "", "", saved.Token); err == nil {
				_ = writeSaved(dir, &hidemeSaved{User: saved.User, Token: t})
				say("NOTE the sign-in was renewed")
			} else {
				say("NOTE couldn't renew the sign-in: %v", err)
			}
		}()
	}
	conf, err := ParseConfig(peer.conf(private, server))
	if err != nil {
		return fmt.Errorf("hide.me's answer makes no config: %v", err)
	}
	t, err := open(ctx, conf, relay)
	if err != nil {
		return err
	}
	go t.watchHandshake(ctx, relay != "")
	return t.serve(ctx, port)
}
