// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

func TestAgentProviderResourceLifecycle(t *testing.T) {
	var mu sync.Mutex
	configs := map[string]map[string]interface{}{}
	var writes []struct {
		name    string
		payload map[string]interface{}
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/token/lookup-self" {
			writeAgentProviderMockResponse(t, w, http.StatusOK, map[string]interface{}{
				"data": map[string]interface{}{
					"policies": []string{"root"},
					"ttl":      3600,
					"path":     "auth/token/create",
				},
			})
			return
		}

		const pathPrefix = "/v1/agent-registry/providers/aws/"
		if !strings.HasPrefix(r.URL.Path, pathPrefix) {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, pathPrefix)

		switch r.Method {
		case http.MethodPut, http.MethodPost:
			var payload map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			duration, err := time.ParseDuration(fmt.Sprint(payload["sync_frequency"]))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			current := make(map[string]interface{}, len(configs[name])+len(payload))
			for key, value := range configs[name] {
				current[key] = value
			}
			for key, value := range payload {
				current[key] = value
			}
			current["sync_frequency"] = int64(duration / time.Second)
			configs[name] = current
			writes = append(writes, struct {
				name    string
				payload map[string]interface{}
			}{name, payload})
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			mu.Lock()
			payload, ok := configs[name]
			mu.Unlock()
			if !ok {
				writeAgentProviderMockResponse(t, w, http.StatusNotFound, map[string]interface{}{
					"errors": []string{"provider not found"},
				})
				return
			}
			writeAgentProviderMockResponse(t, w, http.StatusOK, map[string]interface{}{
				"data": map[string]interface{}{
					"enabled":         payload["enabled"],
					"sync_frequency":  payload["sync_frequency"],
					"created_at":      "2026-01-01T00:00:00Z",
					"last_updated_at": "2026-01-01T00:00:00Z",
				},
			})
		case http.MethodDelete:
			mu.Lock()
			delete(configs, name)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	resourceName := "vault_agent_provider.source"
	destinationName := "vault_agent_provider.destination"
	config := testAgentProviderLifecycleConfig(server.URL, "90m", "test-secret-v1", "1h10s")
	credentialOnlyConfig := testAgentProviderLifecycleConfig(server.URL, "90m", "test-secret-v2", "1h10s")
	updatedConfig := testAgentProviderLifecycleConfig(server.URL, "1h10s", "test-secret-v2", "90m")

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "90m"),
					resource.TestCheckResourceAttr(resourceName, "credentials_wo_version", "1"),
					resource.TestCheckNoResourceAttr(resourceName, "access_key_id"),
					resource.TestCheckNoResourceAttr(resourceName, "secret_access_key"),
					resource.TestCheckResourceAttr(destinationName, "sync_frequency", "1h10s"),
					resource.TestCheckResourceAttr(destinationName, "credentials_wo_version", "1"),
					resource.TestCheckNoResourceAttr(destinationName, "access_key_id"),
				),
			},
			{
				Config: credentialOnlyConfig,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "90m"),
					resource.TestCheckResourceAttr(resourceName, "credentials_wo_version", "2"),
				),
			},
			{
				Config: updatedConfig,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "1h10s"),
					resource.TestCheckResourceAttr(resourceName, "credentials_wo_version", "2"),
					resource.TestCheckResourceAttr(destinationName, "sync_frequency", "90m"),
					resource.TestCheckResourceAttr(destinationName, "credentials_wo_version", "1"),
				),
			},
			{
				RefreshState: true,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "1h10s"),
					resource.TestCheckResourceAttr(destinationName, "sync_frequency", "90m"),
				),
			},
			{
				ResourceName:            resourceName,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateCheck:        testCheckAgentProviderImportFrequency(time.Hour + 10*time.Second),
				ImportStateVerifyIgnore: []string{"credentials_wo_version", "sync_frequency", "verify_connection"},
			},
		},
	})

	mu.Lock()
	defer mu.Unlock()
	foundResolvedCredential, foundCredentialUpdate, omittedUnchangedCredential := false, false, false
	for _, payload := range writes {
		if payload.name == "destination" && payload.payload["access_key_id"] == "2026-01-01T00:00:00Z" {
			foundResolvedCredential = true
		}
		if payload.name == "source" && payload.payload["sync_frequency"] == "90m" && payload.payload["secret_access_key"] == "test-secret-v2" {
			foundCredentialUpdate = true
		}
		if payload.name == "destination" && payload.payload["sync_frequency"] == "90m" && payload.payload["access_key_id"] == nil {
			omittedUnchangedCredential = true
		}
	}
	if !foundResolvedCredential {
		t.Fatal("unknown access_key_id from another resource was not resolved and written")
	}
	if !foundCredentialUpdate {
		t.Fatal("changed write-only credential was not automatically sent on update")
	}
	if !omittedUnchangedCredential {
		t.Fatal("unchanged credentials were sent during an unrelated update")
	}
}

func testAgentProviderLifecycleConfig(address, sourceFrequency, sourceSecret, destinationFrequency string) string {
	return fmt.Sprintf(`
provider "vault" {
  address               = %q
  token                 = "test-token"
  skip_child_token      = true
  vault_version_override = "2.3.0+ent"
}

resource "vault_agent_provider" "source" {
  type              = "aws"
  name              = "source"
  sync_frequency    = %q
  verify_connection = false
  access_key_id     = "source-access-key"
  secret_access_key = %q
}

resource "vault_agent_provider" "destination" {
  type              = "aws"
  name              = "destination"
  sync_frequency    = %q
  verify_connection = false
  access_key_id     = vault_agent_provider.source.created_at
  secret_access_key = "destination-secret"
}
`, address, sourceFrequency, sourceSecret, destinationFrequency)
}

func writeAgentProviderMockResponse(t *testing.T, w http.ResponseWriter, status int, body interface{}) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Errorf("encode mock Vault response: %v", err)
	}
}
