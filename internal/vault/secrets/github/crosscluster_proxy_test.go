// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// proxyUpstream is a Vault cluster behind the switching proxy. The proxy sends
// token as the request's Vault token, because a service token belongs to one
// cluster.
type proxyUpstream struct {
	name   string
	target *url.URL
	token  string
}

// proxyRecord is one proxied request. Bodies and headers are never recorded.
type proxyRecord struct {
	Method, Path, Upstream string
}

// switchingProxy stands in for a global Vault endpoint whose requests land on
// different clusters. It forwards to the issuing upstream until it has proxied
// a successful read of <mount>/creds/<role>, then to the other upstream until
// the lease revoke that ends the same Close, and then back. Terraform opens
// and closes an ephemeral resource in the plan and again in the apply, so the
// cycle repeats.
type switchingProxy struct {
	srv         *httptest.Server
	issuing     proxyUpstream
	other       proxyUpstream
	credsPrefix string

	mu      sync.Mutex
	toOther bool
	records []proxyRecord
}

// newSwitchingProxy starts the proxy on a free local port for the creds of
// mount. It is closed when the test ends.
func newSwitchingProxy(t *testing.T, issuing, other proxyUpstream, mount string, transport http.RoundTripper) *switchingProxy {
	t.Helper()
	p := &switchingProxy{
		issuing:     issuing,
		other:       other,
		credsPrefix: "/v1/" + strings.Trim(mount, "/") + "/creds/",
	}
	p.srv = httptest.NewServer(http.HandlerFunc(p.serve(transport)))
	t.Cleanup(p.srv.Close)
	return p
}

// URL returns the address a client uses to reach the proxy.
func (p *switchingProxy) URL() string { return p.srv.URL }

// Records returns the proxied requests in order.
func (p *switchingProxy) Records() []proxyRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]proxyRecord(nil), p.records...)
}

func (p *switchingProxy) serve(transport http.RoundTripper) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		up := p.issuing
		if p.toOther {
			up = p.other
		}
		p.records = append(p.records, proxyRecord{Method: r.Method, Path: r.URL.Path, Upstream: up.name})
		p.mu.Unlock()

		isCreds := r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, p.credsPrefix)
		isLeaseRevoke := r.URL.Path == "/v1/sys/leases/revoke"

		rp := &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(up.target)
				pr.Out.Host = up.target.Host
				if up.token != "" {
					pr.Out.Header.Set("X-Vault-Token", up.token)
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				p.mu.Lock()
				defer p.mu.Unlock()
				switch {
				case isCreds && resp.StatusCode == http.StatusOK:
					p.toOther = true
				case isLeaseRevoke:
					p.toOther = false
				}
				return nil
			},
		}
		rp.ServeHTTP(w, r)
	}
}

// TestSwitchingProxy verifies the proxy's routing without Vault: requests go
// to the issuing upstream, the first successful creds read switches them to
// the other upstream, the lease revoke that ends the Close switches back, and
// every request carries its upstream's token.
func TestSwitchingProxy(t *testing.T) {
	type seen struct{ Path, Token string }
	var mu sync.Mutex
	hits := map[string][]seen{}
	credsStatus := http.StatusOK
	upstream := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			mu.Lock()
			hits[name] = append(hits[name], seen{r.URL.Path, r.Header.Get("X-Vault-Token")})
			status := credsStatus
			mu.Unlock()
			if strings.Contains(r.URL.Path, "/creds/") {
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := upstream("a"), upstream("b")
	au, _ := url.Parse(a.URL)
	bu, _ := url.Parse(b.URL)
	p := newSwitchingProxy(t,
		proxyUpstream{name: "a", target: au, token: "token-a"},
		proxyUpstream{name: "b", target: bu, token: "token-b"},
		"gh", http.DefaultTransport)

	do := func(method, path string) {
		t.Helper()
		req, err := http.NewRequest(method, p.URL()+path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Vault-Token", "client-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	mu.Lock()
	credsStatus = http.StatusInternalServerError
	mu.Unlock()
	do(http.MethodGet, "/v1/gh/creds/role")
	mu.Lock()
	credsStatus = http.StatusOK
	mu.Unlock()
	do(http.MethodGet, "/v1/gh/creds/role")
	do(http.MethodPut, "/v1/gh/revoke")
	do(http.MethodPut, "/v1/sys/leases/revoke")
	do(http.MethodGet, "/v1/gh/creds/role")

	want := []proxyRecord{
		{http.MethodGet, "/v1/gh/creds/role", "a"}, // fails, no switch
		{http.MethodGet, "/v1/gh/creds/role", "a"}, // succeeds, switches
		{http.MethodPut, "/v1/gh/revoke", "b"},
		{http.MethodPut, "/v1/sys/leases/revoke", "b"}, // ends the Close, switches back
		{http.MethodGet, "/v1/gh/creds/role", "a"},
	}
	got := p.Records()
	if len(got) != len(want) {
		t.Fatalf("records: got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("record %d: got %+v, want %+v", i, got[i], want[i])
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for name, token := range map[string]string{"a": "token-a", "b": "token-b"} {
		for _, h := range hits[name] {
			if h.Token != token {
				t.Fatalf("upstream %s received token %q, want %q", name, h.Token, token)
			}
		}
	}
	if len(hits["a"]) != 3 || len(hits["b"]) != 2 {
		t.Fatalf("upstream hits: a=%d b=%d, want 3 and 2", len(hits["a"]), len(hits["b"]))
	}
}
