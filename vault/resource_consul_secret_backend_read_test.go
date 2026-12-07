// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestConsulSecretBackendRead_configNotFound(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mountStatus int
	}{
		{name: "mount exists", mountStatus: http.StatusOK},
		{name: "mount removed", mountStatus: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const backend = "consul"

			meta := testProviderMeta(t, testTokenLookupHandler(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/sys/mounts/" + backend:
					if tc.mountStatus == http.StatusNotFound {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]interface{}{
							"errors": []string{"No secret engine mount at " + backend + "/"},
						})
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"type":        "consul",
						"description": "",
						"options":     map[string]interface{}{},
						"config": map[string]interface{}{
							"default_lease_ttl": 0,
							"max_lease_ttl":     0,
							"force_no_cache":    false,
						},
					})
				case "/v1/" + backend + "/config/access":
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"errors": []string{"No Consul config found at " + backend + "/config/access"},
					})
				default:
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"errors": []string{"not found"}})
				}
			}))

			d := consulSecretBackendResource().TestResourceData()
			d.SetId(backend)

			diags := consulSecretBackendRead(context.Background(), d, meta)
			if diags.HasError() {
				t.Fatalf("expected no error on missing config, got: %v", diags)
			}
			if d.Id() != "" {
				t.Errorf("expected resource removed from state, got id=%q", d.Id())
			}
		})
	}
}
