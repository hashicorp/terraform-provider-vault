// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/vault/api"
)

const (
	testToken   = "ghs_0123456789abcdefghijklmnopqrstuvwxyz"
	testLeaseID = "gh/creds/role/abcDEF123"
)

type recordedRequest struct {
	Method, Path, Query, Body, Namespace string
}

// fakeVault answers the two endpoints the resource uses and records what it
// is asked, in order.
type fakeVault struct {
	srv         *httptest.Server
	mu          sync.Mutex
	requests    []recordedRequest
	credsData   map[string]any
	leaseStatus int
	tokenStatus int
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	f := &fakeVault{leaseStatus: http.StatusNoContent, tokenStatus: http.StatusOK}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, recordedRequest{r.Method, r.URL.Path, r.URL.RawQuery, string(body), r.Header.Get("X-Vault-Namespace")})
		leaseStatus, tokenStatus, creds := f.leaseStatus, f.tokenStatus, f.credsData
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/creds/role"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_id": testLeaseID, "lease_duration": 3600, "renewable": false, "data": creds,
			})
		case r.URL.Path == "/v1/gh/revoke":
			w.WriteHeader(tokenStatus)
			if tokenStatus >= 400 {
				_, _ = io.WriteString(w, `{"errors":["token revoke failed"]}`)
			} else {
				_, _ = io.WriteString(w, `{"data":{"status":"revoked"}}`)
			}
		case r.URL.Path == "/v1/sys/leases/revoke":
			w.WriteHeader(leaseStatus)
			if leaseStatus >= 400 {
				_, _ = io.WriteString(w, `{"errors":["revoke failed"]}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeVault) client(t *testing.T, namespace string) *api.Client {
	t.Helper()
	cfg := api.DefaultConfig()
	cfg.Address = f.srv.URL
	cfg.MaxRetries = 0
	c, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken("root")
	if namespace != "" {
		c.SetNamespace(namespace)
	}
	return c
}

func (f *fakeVault) recorded() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests...)
}

func TestReadAccessToken_fields(t *testing.T) {
	full := map[string]any{
		"token":                testToken,
		"expires_at":           "2026-11-29T10:00:00Z",
		"hashed_token":         "hmac-sha256:abc",
		"repositories":         []any{"repo-a"},
		"permissions":          map[string]any{"contents": "read", "metadata": "read"},
		"rate_limit_remaining": 4999,
		"rate_limit_reset":     1795950000,
	}

	t.Run("all keys", func(t *testing.T) {
		f := newFakeVault(t)
		f.credsData = full
		got, secret, diags := readAccessToken(context.Background(), f.client(t, ""), "gh", "role")
		if diags.HasError() {
			t.Fatal(diags)
		}
		if got.Token != testToken || got.ExpiresAt != "2026-11-29T10:00:00Z" || got.HashedToken != "hmac-sha256:abc" {
			t.Fatalf("unexpected scalar fields: %+v", got)
		}
		if len(got.Repositories) != 1 || got.Repositories[0] != "repo-a" {
			t.Fatalf("repositories: %v", got.Repositories)
		}
		if got.Permissions["metadata"] != "read" || got.Permissions["contents"] != "read" {
			t.Fatalf("permissions: %v", got.Permissions)
		}
		if got.RateLimitRemaining == nil || *got.RateLimitRemaining != 4999 || got.RateLimitReset == nil || *got.RateLimitReset != 1795950000 {
			t.Fatalf("rate limit: %v %v", got.RateLimitRemaining, got.RateLimitReset)
		}
		if secret.LeaseID != testLeaseID || secret.Renewable {
			t.Fatalf("lease: %q renewable=%t", secret.LeaseID, secret.Renewable)
		}

		reqs := f.recorded()
		if len(reqs) != 1 || reqs[0].Method != http.MethodGet || reqs[0].Path != "/v1/gh/creds/role" || reqs[0].Query != "" || reqs[0].Body != "" {
			t.Fatalf("the creds read must carry no parameters: %+v", reqs)
		}
	})

	t.Run("rate limit keys absent", func(t *testing.T) {
		f := newFakeVault(t)
		data := map[string]any{}
		for k, v := range full {
			if k != "rate_limit_remaining" && k != "rate_limit_reset" {
				data[k] = v
			}
		}
		f.credsData = data
		got, _, diags := readAccessToken(context.Background(), f.client(t, ""), "gh", "role")
		if diags.HasError() {
			t.Fatal(diags)
		}
		if got.RateLimitRemaining != nil || got.RateLimitReset != nil {
			t.Fatalf("absent keys must stay nil: %v %v", got.RateLimitRemaining, got.RateLimitReset)
		}
	})
}

func TestCloseAccessToken(t *testing.T) {
	const (
		revokePath = "/v1/gh/revoke"
		leasePath  = "/v1/sys/leases/revoke"
	)
	tests := []struct {
		name         string
		tokenStatus  int
		token        string
		leaseStatus  int
		leaseID      string
		wantWarnings int
		wantPaths    []string
	}{
		{"token and lease revoked", 200, testToken, 204, testLeaseID, 0, []string{revokePath, leasePath}},
		{"token revoke fails, lease still revoked", 500, testToken, 204, testLeaseID, 1, []string{revokePath, leasePath}},
		{"lease revoke fails after token revoked", 200, testToken, 500, testLeaseID, 1, []string{revokePath, leasePath}},
		{"both fail", 500, testToken, 500, testLeaseID, 2, []string{revokePath, leasePath}},
		{"no lease", 200, testToken, 204, "", 1, []string{revokePath}},
		{"no token", 200, "", 204, testLeaseID, 0, []string{leasePath}},
		{"nothing to revoke", 200, "", 204, "", 1, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeVault(t)
			f.tokenStatus = tt.tokenStatus
			f.leaseStatus = tt.leaseStatus
			pd := accessTokenPrivateData{Token: tt.token, LeaseID: tt.leaseID, Namespace: "ns1", Mount: "gh"}

			diags := closeAccessToken(context.Background(), f.client(t, "ns1"), pd)

			if diags.HasError() {
				t.Fatalf("Close must never add an error: %v", diags)
			}
			if diags.WarningsCount() != tt.wantWarnings {
				t.Fatalf("warnings: got %d, want %d: %v", diags.WarningsCount(), tt.wantWarnings, diags)
			}
			for _, d := range diags {
				if text := d.Summary() + d.Detail(); strings.Contains(text, testToken) || strings.Contains(text, testLeaseID) {
					t.Fatalf("a diagnostic contains the token or lease ID: %q", text)
				}
			}

			reqs := f.recorded()
			if len(reqs) != len(tt.wantPaths) {
				t.Fatalf("requests: got %+v, want paths %v", reqs, tt.wantPaths)
			}
			for i, r := range reqs {
				if r.Path != tt.wantPaths[i] || r.Method != http.MethodPut {
					t.Fatalf("request %d: got %s %s, want PUT %s", i, r.Method, r.Path, tt.wantPaths[i])
				}
				if r.Namespace != "ns1" {
					t.Fatalf("request %d: namespace header %q", i, r.Namespace)
				}
				if strings.Contains(r.Path, testToken) || strings.Contains(r.Query, testToken) {
					t.Fatalf("request %d: the token is in the URL", i)
				}
				// Only the revoke path takes the token, and only in its body.
				if r.Path != revokePath && strings.Contains(r.Body, testToken) {
					t.Fatalf("request %d: the token is sent to %s", i, r.Path)
				}
				if r.Path == revokePath {
					var body map[string]any
					if err := json.Unmarshal([]byte(r.Body), &body); err != nil || body["token"] != testToken || len(body) != 1 {
						t.Fatalf("request %d: revoke body must carry only the token: %q", i, r.Body)
					}
				}
			}
		})
	}
}

func TestRedact(t *testing.T) {
	pd := accessTokenPrivateData{Token: testToken, LeaseID: testLeaseID}
	got := redact("failed for "+testToken+" and "+testLeaseID, pd)
	if strings.Contains(got, testToken) || strings.Contains(got, testLeaseID) {
		t.Fatalf("not redacted: %s", got)
	}
}
