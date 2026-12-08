// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/vault/api"
)

func TestKVReadRequestErrorResponses(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantSecret bool
		wantErr    bool
	}{
		{
			name:    "403 is surfaced as an error, not a missing secret",
			status:  http.StatusForbidden,
			body:    `{"errors":["permission denied"]}`,
			wantErr: true,
		},
		{
			name:   "404 with error body returns nil secret",
			status: http.StatusNotFound,
			body:   `{"errors":[]}`,
		},
		{
			name:   "404 with empty body returns nil secret",
			status: http.StatusNotFound,
			body:   ``,
		},
		{
			name:       "200 returns the secret",
			status:     http.StatusOK,
			body:       `{"data":{"foo":"bar"}}`,
			wantSecret: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			client, err := api.NewClient(&api.Config{Address: srv.URL})
			if err != nil {
				t.Fatalf("failed to create client: %s", err)
			}

			secret, err := kvReadRequest(client, "secret/foo", nil)
			if tt.wantErr && err == nil {
				t.Fatalf("expected error for status %d, got none", tt.status)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error for status %d: %s", tt.status, err)
			}
			if tt.wantSecret && (secret == nil || secret.Data["foo"] != "bar") {
				t.Fatalf("expected secret with data, got %#v", secret)
			}
			if !tt.wantSecret && !tt.wantErr && secret != nil {
				t.Fatalf("expected nil secret for status %d, got %#v", tt.status, secret)
			}
		})
	}
}
