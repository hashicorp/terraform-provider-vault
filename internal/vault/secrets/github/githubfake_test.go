// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fakeAppID          int64 = 4242
	fakeInstallationID int64 = 7
	fakeAppSlug              = "tfvp-fake"

	routeApp    = "GET /app"
	routeMint   = "POST mint"
	routeRevoke = "DELETE token"
)

var (
	fakeMintPath   = regexp.MustCompile(`^/app/installations/(\d+)/access_tokens$`)
	fakeTokenChars = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
)

// fakeGitHub is a provider-local GitHub API double: the App endpoint,
// installation token minting and token revocation, served over TLS with a
// runtime CA. It follows only what the engine's slices define.
type fakeGitHub struct {
	t        *testing.T
	server   *httptest.Server
	baseURL  string
	caPEM    string
	repoIDs  map[string]int64
	mu       sync.Mutex
	appKey   *rsa.PublicKey
	appPEM   string
	calls    map[string]int
	mints    [][]byte
	issued   []string
	revoked  map[string]bool
	override int
	rateHdrs bool
}

// newFakeGitHub starts the fake. An empty addr listens on a free loopback
// port; "host:port" listens on that port on all interfaces, so a containerised
// Vault can connect, and advertises https://host:port.
func newFakeGitHub(t *testing.T, addr string) *fakeGitHub {
	t.Helper()

	host, listenAddr := "127.0.0.1", "127.0.0.1:0"
	if addr != "" {
		h, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("invalid fake GitHub address %q: %s", addr, err)
		}
		host, listenAddr = h, ":"+port
	}

	f := &fakeGitHub{
		t:        t,
		repoIDs:  map[string]int64{},
		calls:    map[string]int{},
		revoked:  map[string]bool{},
		rateHdrs: true,
	}
	f.SetAppKeyPEM(f.NewKeyPEM())

	cert, caPEM := newFakeCertificate(t, host)
	f.caPEM = caPEM

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("listening on %s: %s", listenAddr, err)
	}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serveHTTP))
	f.server.Listener = ln
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	f.baseURL = "https://" + net.JoinHostPort(host, port)
	return f
}

// newFakeCertificate returns a server certificate for host and the PEM of the
// CA that signed it. Vault trusts only its system roots, so a CA Vault trusts
// can be supplied through TF_ACC_GITHUB_FAKE_CA_CERT_FILE and
// TF_ACC_GITHUB_FAKE_CA_KEY_FILE; otherwise a throwaway CA is generated and
// only clients given its PEM trust the fake.
func newFakeCertificate(t *testing.T, host string) (tls.Certificate, string) {
	t.Helper()

	caCert, caKey, caDER := loadFakeCA(t)
	if caCert == nil {
		var err error
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caKey = ecKey
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "tfvp fake github CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		caDER, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		caCert, err = x509.ParseCertificate(caDER)
		if err != nil {
			t.Fatal(err)
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "fake github"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	if ip := net.ParseIP(host); ip != nil {
		leafTmpl.IPAddresses = append(leafTmpl.IPAddresses, ip)
	} else {
		leafTmpl.DNSNames = append(leafTmpl.DNSNames, host)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func (f *fakeGitHub) URL() string           { return f.baseURL }
func (f *fakeGitHub) CACertPEM() string     { return f.caPEM }
func (f *fakeGitHub) AppID() int64          { return fakeAppID }
func (f *fakeGitHub) InstallationID() int64 { return fakeInstallationID }

// AppKeyPEM returns the PKCS#1 PEM of the App key the fake currently accepts.
func (f *fakeGitHub) AppKeyPEM() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.appPEM
}

// NewKeyPEM returns a fresh RSA key that the fake does not accept until it is
// passed to SetAppKeyPEM.
func (f *fakeGitHub) NewKeyPEM() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

// SetAppKeyPEM replaces the App key the fake accepts.
func (f *fakeGitHub) SetAppKeyPEM(keyPEM string) {
	key, err := parseRSAKey(keyPEM)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appKey, f.appPEM = &key.PublicKey, keyPEM
}

// SetRevokeStatus makes every token revocation return code; 0 turns it off.
func (f *fakeGitHub) SetRevokeStatus(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.override = code
}

func (f *fakeGitHub) SetRateLimitHeaders(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rateHdrs = on
}

func (f *fakeGitHub) Calls(route string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[route]
}

// MintRequests returns the raw body of every mint request, in order.
func (f *fakeGitHub) MintRequests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.mints))
	for i, b := range f.mints {
		out[i] = string(b)
	}
	return out
}

func (f *fakeGitHub) IssuedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.issued...)
}

func (f *fakeGitHub) RevokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, tok := range f.issued {
		if f.revoked[tok] {
			out = append(out, tok)
		}
	}
	return out
}

func (f *fakeGitHub) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")

	switch {
	case r.Method == http.MethodGet && path == "/app":
		f.record(routeApp)
		if !f.validJWT(r.Header.Get("Authorization")) {
			fakeError(w, http.StatusUnauthorized, "A JSON web token could not be decoded")
			return
		}
		fakeJSON(w, http.StatusOK, map[string]any{"id": fakeAppID, "slug": fakeAppSlug, "name": fakeAppSlug})
	case r.Method == http.MethodPost && fakeMintPath.MatchString(path):
		f.record(routeMint)
		if !f.validJWT(r.Header.Get("Authorization")) {
			fakeError(w, http.StatusUnauthorized, "A JSON web token could not be decoded")
			return
		}
		id, _ := strconv.ParseInt(fakeMintPath.FindStringSubmatch(path)[1], 10, 64)
		if id != fakeInstallationID {
			fakeError(w, http.StatusNotFound, "Not Found")
			return
		}
		f.serveMint(w, body)
	case r.Method == http.MethodDelete && path == "/installation/token":
		f.record(routeRevoke)
		f.serveRevoke(w, r)
	default:
		fakeError(w, http.StatusNotFound, "Not Found")
	}
}

func (f *fakeGitHub) record(route string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[route]++
}

func (f *fakeGitHub) validJWT(header string) bool {
	raw, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	f.mu.Lock()
	pub := f.appKey
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Iss json.Number `json:"iss"`
		Exp int64       `json:"exp"`
	}
	// The engine's iss encoding is not fixed: json.Number accepts both a JSON
	// number and a quoted numeral.
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	iss, err := claims.Iss.Int64()
	return err == nil && iss == fakeAppID && claims.Exp > time.Now().Unix()
}

func (f *fakeGitHub) serveMint(w http.ResponseWriter, body []byte) {
	var req struct {
		Repositories  []string          `json:"repositories"`
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			fakeError(w, http.StatusBadRequest, "Problems parsing JSON")
			return
		}
	}

	token := "ghs_"
	for range 36 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(fakeTokenChars))))
		if err != nil {
			fakeError(w, http.StatusInternalServerError, "token generation failed")
			return
		}
		token += string(fakeTokenChars[n.Int64()])
	}

	type repo struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	repos := []repo{}
	f.mu.Lock()
	for _, name := range req.Repositories {
		id, ok := f.repoIDs[name]
		if !ok {
			id = 1000 + int64(len(f.repoIDs))
			f.repoIDs[name] = id
		}
		repos = append(repos, repo{ID: id, Name: name})
	}
	for _, id := range req.RepositoryIDs {
		repos = append(repos, repo{ID: id, Name: fmt.Sprintf("repo-%d", id)})
	}
	f.mints = append(f.mints, body)
	f.issued = append(f.issued, token)
	rate := f.rateHdrs
	f.mu.Unlock()

	if req.Permissions == nil {
		req.Permissions = map[string]string{}
	}
	if rate {
		w.Header().Set("x-ratelimit-remaining", "4999")
		w.Header().Set("x-ratelimit-reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
	}
	fakeJSON(w, http.StatusCreated, map[string]any{
		"token":                token,
		"expires_at":           time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"permissions":          req.Permissions,
		"repository_selection": "selected",
		"repositories":         repos,
	})
}

func (f *fakeGitHub) serveRevoke(w http.ResponseWriter, r *http.Request) {
	_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")

	f.mu.Lock()
	override := f.override
	live := false
	for _, tok := range f.issued {
		if tok == token && !f.revoked[tok] {
			live = true
		}
	}
	if override == 0 && live {
		f.revoked[token] = true
	}
	f.mu.Unlock()

	switch {
	case override != 0:
		fakeError(w, override, "")
	case live:
		w.WriteHeader(http.StatusNoContent)
	default:
		fakeError(w, http.StatusUnauthorized, "Bad credentials")
	}
}

func fakeError(w http.ResponseWriter, status int, message string) {
	if message == "" {
		message = http.StatusText(status)
	}
	fakeJSON(w, status, map[string]any{"message": message, "documentation_url": "https://docs.github.com/rest"})
}

func fakeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func parseRSAKey(keyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("no PEM block in key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// signAppJWT signs an RS256 App JWT the way the engine does: iss is the App
// ID, iat is 60s in the past and exp is 9 minutes ahead.
func signAppJWT(t *testing.T, keyPEM string, appID int64) string {
	t.Helper()

	key, err := parseRSAKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": strconv.FormatInt(appID, 10),
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signingInput := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + enc.EncodeToString(sig)
}

func fakeClient(t *testing.T, f *fakeGitHub) *http.Client {
	t.Helper()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(f.CACertPEM())) {
		t.Fatal("fake CA PEM did not parse")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

// fakeDo issues a request and returns the status, the response headers and
// the decoded JSON body (nil when the body is empty).
func fakeDo(t *testing.T, c *http.Client, method, url string, hdr map[string]string, body string) (int, http.Header, map[string]any) {
	t.Helper()

	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decoding %q: %s", raw, err)
		}
	}
	return resp.StatusCode, resp.Header, out
}

func TestFakeGitHub_App(t *testing.T) {
	f := newFakeGitHub(t, "")
	c := fakeClient(t, f)
	bearer := func(key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + signAppJWT(t, key, f.AppID())}
	}

	code, _, body := fakeDo(t, c, http.MethodGet, f.URL()+"/app", bearer(f.AppKeyPEM()), "")
	if code != http.StatusOK || body["slug"] != fakeAppSlug || int64(body["id"].(float64)) != fakeAppID {
		t.Fatalf("valid JWT: got %d %v", code, body)
	}
	if code, _, _ = fakeDo(t, c, http.MethodGet, f.URL()+"/app", bearer(f.NewKeyPEM()), ""); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: got %d, want 401", code)
	}
	if code, _, _ = fakeDo(t, c, http.MethodGet, f.URL()+"/app", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("no header: got %d, want 401", code)
	}
	if code, _, _ = fakeDo(t, c, http.MethodGet, f.URL()+"/api/v3/app", bearer(f.AppKeyPEM()), ""); code != http.StatusOK {
		t.Fatalf("/api/v3 prefix: got %d, want 200", code)
	}
	if got := f.Calls(routeApp); got != 4 {
		t.Fatalf("GET /app calls: got %d, want 4", got)
	}
}

func TestFakeGitHub_MintAndRevoke(t *testing.T) {
	f := newFakeGitHub(t, "")
	c := fakeClient(t, f)
	auth := map[string]string{"Authorization": "Bearer " + signAppJWT(t, f.AppKeyPEM(), f.AppID())}
	mintURL := fmt.Sprintf("%s/app/installations/%d/access_tokens", f.URL(), f.InstallationID())

	code, hdr, body := fakeDo(t, c, http.MethodPost, mintURL, auth,
		`{"repositories":["repo-a"],"repository_ids":[12345],"permissions":{"contents":"read"}}`)
	if code != http.StatusCreated {
		t.Fatalf("mint: got %d %v", code, body)
	}
	token, _ := body["token"].(string)
	if !regexp.MustCompile(`^ghs_[A-Za-z0-9]{36}$`).MatchString(token) {
		t.Fatalf("token has the wrong shape")
	}
	if perms, _ := body["permissions"].(map[string]any); perms["contents"] != "read" || len(perms) != 1 {
		t.Fatalf("permissions not echoed: %v", body["permissions"])
	}
	repos, _ := body["repositories"].([]any)
	if len(repos) != 2 {
		t.Fatalf("repositories: got %v", repos)
	}
	byName, byID := repos[0].(map[string]any), repos[1].(map[string]any)
	if byName["name"] != "repo-a" || int64(byID["id"].(float64)) != 12345 || byID["name"] != "repo-12345" {
		t.Fatalf("repositories: got %v", repos)
	}
	if hdr.Get("x-ratelimit-remaining") != "4999" || hdr.Get("x-ratelimit-reset") == "" {
		t.Fatalf("rate-limit headers missing: %v", hdr)
	}
	if _, err := time.Parse(time.RFC3339, body["expires_at"].(string)); err != nil {
		t.Fatalf("expires_at: %s", err)
	}

	wrong := fmt.Sprintf("%s/app/installations/%d/access_tokens", f.URL(), f.InstallationID()+1)
	if code, _, _ = fakeDo(t, c, http.MethodPost, wrong, auth, `{}`); code != http.StatusNotFound {
		t.Fatalf("wrong installation: got %d, want 404", code)
	}

	revoke := func(tok string) int {
		code, _, _ := fakeDo(t, c, http.MethodDelete, f.URL()+"/installation/token",
			map[string]string{"Authorization": "token " + tok}, "")
		return code
	}
	if got := revoke(token); got != http.StatusNoContent {
		t.Fatalf("revoke issued token: got %d, want 204", got)
	}
	if got := revoke(token); got != http.StatusUnauthorized {
		t.Fatalf("revoke again: got %d, want 401", got)
	}
	if got := revoke("ghs_unknown"); got != http.StatusUnauthorized {
		t.Fatalf("revoke unknown token: got %d, want 401", got)
	}
	if issued := f.IssuedTokens(); len(issued) != 1 || issued[0] != token {
		t.Fatalf("IssuedTokens: %v", issued)
	}
	if revoked := f.RevokedTokens(); len(revoked) != 1 || revoked[0] != token {
		t.Fatalf("RevokedTokens: %v", revoked)
	}
	if reqs := f.MintRequests(); len(reqs) != 1 || !strings.Contains(reqs[0], `"repository_ids":[12345]`) {
		t.Fatalf("MintRequests: %v", reqs)
	}
}

func TestFakeGitHub_RevokeOverride(t *testing.T) {
	f := newFakeGitHub(t, "")
	c := fakeClient(t, f)
	auth := map[string]string{"Authorization": "Bearer " + signAppJWT(t, f.AppKeyPEM(), f.AppID())}
	mintURL := fmt.Sprintf("%s/app/installations/%d/access_tokens", f.URL(), f.InstallationID())

	_, _, body := fakeDo(t, c, http.MethodPost, mintURL, auth, `{}`)
	token := body["token"].(string)

	f.SetRevokeStatus(http.StatusInternalServerError)
	code, _, _ := fakeDo(t, c, http.MethodDelete, f.URL()+"/installation/token",
		map[string]string{"Authorization": "token " + token}, "")
	if code != http.StatusInternalServerError {
		t.Fatalf("override: got %d, want 500", code)
	}
	if revoked := f.RevokedTokens(); len(revoked) != 0 {
		t.Fatalf("token marked revoked despite the override: %v", revoked)
	}
}

func TestFakeGitHub_RotateKey(t *testing.T) {
	f := newFakeGitHub(t, "")
	c := fakeClient(t, f)
	oldKey, newKey := f.AppKeyPEM(), f.NewKeyPEM()
	status := func(key string) int {
		code, _, _ := fakeDo(t, c, http.MethodGet, f.URL()+"/app",
			map[string]string{"Authorization": "Bearer " + signAppJWT(t, key, f.AppID())}, "")
		return code
	}

	if got := status(newKey); got != http.StatusUnauthorized {
		t.Fatalf("unregistered key: got %d, want 401", got)
	}
	f.SetAppKeyPEM(newKey)
	if got := status(oldKey); got != http.StatusUnauthorized {
		t.Fatalf("old key after rotation: got %d, want 401", got)
	}
	if got := status(newKey); got != http.StatusOK {
		t.Fatalf("new key after rotation: got %d, want 200", got)
	}
}

func TestFakeGitHub_RateLimitHeadersOff(t *testing.T) {
	f := newFakeGitHub(t, "")
	f.SetRateLimitHeaders(false)
	c := fakeClient(t, f)
	auth := map[string]string{"Authorization": "Bearer " + signAppJWT(t, f.AppKeyPEM(), f.AppID())}

	code, hdr, _ := fakeDo(t, c, http.MethodPost,
		fmt.Sprintf("%s/app/installations/%d/access_tokens", f.URL(), f.InstallationID()), auth, `{}`)
	if code != http.StatusCreated {
		t.Fatalf("mint: got %d", code)
	}
	for k := range hdr {
		if strings.HasPrefix(strings.ToLower(k), "x-ratelimit-") {
			t.Fatalf("unexpected rate-limit header %q", k)
		}
	}
}

const (
	envVarFakeCACertFile = "TF_ACC_GITHUB_FAKE_CA_CERT_FILE"
	envVarFakeCAKeyFile  = "TF_ACC_GITHUB_FAKE_CA_KEY_FILE"
)

// loadFakeCA reads the CA named by the environment. It returns nil when
// neither variable is set.
func loadFakeCA(t *testing.T) (*x509.Certificate, crypto.Signer, []byte) {
	t.Helper()

	certFile, keyFile := os.Getenv(envVarFakeCACertFile), os.Getenv(envVarFakeCAKeyFile)
	if certFile == "" && keyFile == "" {
		return nil, nil, nil
	}
	if certFile == "" || keyFile == "" {
		t.Fatalf("set both %s and %s, or neither", envVarFakeCACertFile, envVarFakeCAKeyFile)
	}

	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("loading the fake CA: %s", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parsing the fake CA: %s", err)
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatalf("the fake CA key in %s cannot sign", keyFile)
	}
	return cert, key, pair.Certificate[0]
}
