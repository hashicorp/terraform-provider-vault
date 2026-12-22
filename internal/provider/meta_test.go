// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"sync"
	"testing"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/hashicorp/vault/api"
	vault_consts "github.com/hashicorp/vault/sdk/helper/consts"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

func TestProviderMeta_GetNSClient(t *testing.T) {
	rootClient, err := api.NewClient(api.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		client       *api.Client
		resourceData *schema.ResourceData
		ns           string
		expectNs     string
		wantErr      bool
		expectErr    error
		calls        int
	}{
		{
			name:         "no-resource-data",
			client:       &api.Client{},
			resourceData: nil,
			wantErr:      true,
			expectErr:    errors.New("provider ResourceData not set, init with NewProviderMeta()"),
		},
		{
			name:   "basic-no-root-ns",
			client: rootClient,
			resourceData: schema.TestResourceDataRaw(t,
				map[string]*schema.Schema{
					"namespace": {
						Type:     schema.TypeString,
						Required: true,
					},
				},
				map[string]interface{}{},
			),
			ns:       "foo",
			expectNs: "foo",
		},
		{
			name:   "basic-root-ns",
			client: rootClient,
			resourceData: schema.TestResourceDataRaw(t,
				map[string]*schema.Schema{
					"namespace": {
						Type:     schema.TypeString,
						Required: true,
					},
				},
				map[string]interface{}{
					"namespace": "bar",
				},
			),
			ns:       "foo",
			expectNs: "bar/foo",
			calls:    5,
		},
		{
			name:   "basic-root-ns-trimmed",
			client: rootClient,
			resourceData: schema.TestResourceDataRaw(t,
				map[string]*schema.Schema{
					"namespace": {
						Type:     schema.TypeString,
						Required: true,
					},
				},
				map[string]interface{}{
					"namespace": "bar",
				},
			),
			ns:       "/foo/",
			expectNs: "bar/foo",
			calls:    5,
		},
	}

	assertClientCache := func(t *testing.T, p *ProviderMeta, expectedCache map[string]*api.Client) {
		t.Helper()

		if !reflect.DeepEqual(expectedCache, p.clientCache) {
			t.Errorf("GetNSClient() expected Client cache %#v, actual %#v", expectedCache, p.clientCache)
		}
	}

	assertClientNs := func(t *testing.T, c *api.Client, expectNs string) {
		actualNs := c.Headers().Get(vault_consts.NamespaceHeaderName)
		if actualNs != expectNs {
			t.Errorf("GetNSClient() got ns = %v, want %v", actualNs, expectNs)
		}
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &ProviderMeta{
				client:       tt.client,
				resourceData: tt.resourceData,
			}
			got, err := p.GetNSClient(tt.ns)

			if (err != nil) != tt.wantErr {
				t.Errorf("GetNSClient() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr {
				if err == nil {
					t.Fatalf("GetNSClient() expected an err, actual %#v", err)
				}

				if !reflect.DeepEqual(err, tt.expectErr) {
					t.Errorf("GetNSClient() expected err %#v, actual %#v", tt.expectErr, err)
				}

				var expectedCache map[string]*api.Client
				assertClientCache(t, p, expectedCache)

				return
			}

			assertClientCache(t, p, map[string]*api.Client{
				tt.expectNs: got,
			})
			assertClientNs(t, got, tt.expectNs)

			// test cache locking
			if tt.calls > 0 {
				var wg sync.WaitGroup
				p.clientCache = nil
				wg.Add(tt.calls)
				for i := 0; i < tt.calls; i++ {
					go func() {
						defer wg.Done()
						got, err := p.GetNSClient(tt.ns)
						if err != nil {
							t.Error(err)
							return
						}

						assertClientCache(t, p, map[string]*api.Client{
							tt.expectNs: got,
						})
						assertClientNs(t, got, tt.expectNs)
					}()
				}
				wg.Wait()
			}
		})
	}
}

func TestGetClient(t *testing.T) {
	rootClient, err := api.NewClient(api.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	// mockVaultHandler handles Vault API calls made in setClient()
	// when client is not pre-set in ProviderMeta.
	//
	// When client is pre-set (e.g. to rootClient) in ProviderMeta,
	// we return early in setClient() and never make said Vault API calls.
	mockVaultHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token/lookup-self":
			response := map[string]interface{}{
				"data": map[string]interface{}{
					"id":        "test-token",
					"policies":  []string{"default"},
					"ttl":       3600,
					"renewable": true,
				},
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(response)
		case "/v1/auth/token/create":
			response := map[string]interface{}{
				"auth": map[string]interface{}{
					"client_token":   "child-token-123",
					"policies":       []string{"default"},
					"lease_duration": 3600,
					"renewable":      true,
				},
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(response)
		default:
			w.WriteHeader(http.StatusNotImplemented)
		}
	})

	config, ln := testutil.TestHTTPServer(t, mockVaultHandler)
	defer ln.Close()

	// testing schema.ResourceDiff is not covered here
	// since its field members are private.

	rscData := func(t *testing.T, set bool, ns string) interface{} {
		i := schema.TestResourceDataRaw(t,
			map[string]*schema.Schema{
				consts.FieldNamespace: {
					Type:     schema.TypeString,
					Required: true,
				},
			},
			map[string]interface{}{},
		)
		if set {
			if err := i.Set(consts.FieldNamespace, ns); err != nil {
				t.Fatal(err)
			}
		}
		return i
	}

	instanceState := func(_ *testing.T, set bool, ns string) interface{} {
		i := &terraform.InstanceState{
			Attributes: map[string]string{},
		}
		if set {
			i.Attributes[consts.FieldNamespace] = ns
		}
		return i
	}

	tests := []struct {
		name        string
		meta        interface{}
		ifcNS       string
		envNSImport string
		envNS       string
		want        string
		wantErr     bool
		expectErr   error
		setAttr     bool
		ifaceFunc   func(t *testing.T, set bool, ns string) interface{}
	}{
		{
			name:  "string",
			ifcNS: "ns1-string",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc: func(t *testing.T, set bool, ns string) interface{} {
				return "ns1-string"
			},
			want:    "ns1-string",
			setAttr: true,
		},
		{
			name:  "rsc-data",
			ifcNS: "ns1-rsc-data",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc: rscData,
			want:      "ns1-rsc-data",
			setAttr:   true,
		},
		{
			name:  "inst-state",
			ifcNS: "ns1-inst-state",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			want:      "ns1-inst-state",
			setAttr:   true,
			ifaceFunc: instanceState,
		},
		{
			name: "import-env",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc:   instanceState,
			envNSImport: "ns1-import-env",
			want:        "ns1-import-env",
			setAttr:     false,
		},
		{
			name: "ignore-env-rsc-data",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc:   rscData,
			ifcNS:       "ns1",
			envNSImport: "ns1-import-env",
			want:        "ns1",
			setAttr:     true,
		},
		{
			name: "ignore-env-inst-state",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc:   instanceState,
			ifcNS:       "ns1",
			envNSImport: "ns1-import-env",
			want:        "ns1",
			setAttr:     true,
		},
		{
			name: "prepend-env-string",
			meta: &ProviderMeta{
				client:       nil, // nil client so setClient() does not return early
				resourceData: nil,
			},
			ifaceFunc: func(t *testing.T, set bool, ns string) interface{} {
				return "ns1-string"
			},
			envNS:   "ns0-from-env",
			want:    "ns0-from-env/ns1-string",
			setAttr: true,
		},
		{
			name: "prepend-env-rsc-data",
			meta: &ProviderMeta{
				client:       nil, // nil client so setClient() does not return early
				resourceData: nil,
			},
			ifaceFunc: rscData,
			ifcNS:     "ns1-rsc-data",
			envNS:     "ns0-from-env",
			want:      "ns0-from-env/ns1-rsc-data",
			setAttr:   true,
		},
		{
			name: "prepend-env-inst-state",
			meta: &ProviderMeta{
				client:       nil, // nil client so setClient() does not return early
				resourceData: nil,
			},
			ifaceFunc: instanceState,
			ifcNS:     "ns1-inst-state",
			envNS:     "ns0-from-env",
			want:      "ns0-from-env/ns1-inst-state",
			setAttr:   true,
		},
		{
			name: "error-unsupported-type",
			meta: &ProviderMeta{
				client:       rootClient,
				resourceData: nil,
			},
			ifaceFunc: func(t *testing.T, set bool, ns string) interface{} {
				return nil
			},
			wantErr:   true,
			expectErr: fmt.Errorf("GetClient() called with unsupported type <nil>"),
		},
		{
			name:      "error-not-provider-meta",
			meta:      nil,
			wantErr:   true,
			expectErr: fmt.Errorf("meta argument must be a *provider.ProviderMeta, not <nil>"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.meta != nil {
				m := tt.meta.(*ProviderMeta)

				s := map[string]*schema.Schema{
					consts.FieldNamespace: {
						Type:     schema.TypeString,
						Required: true,
					},
				}
				raw := map[string]interface{}{}

				if m.client == nil {
					// If client is not pre-set, mock Vault server to handle Vault API calls during setClient().
					s[consts.FieldAddress] = &schema.Schema{
						Type:     schema.TypeString,
						Required: true,
					}
					s[consts.FieldToken] = &schema.Schema{
						Type:     schema.TypeString,
						Required: true,
					}
					raw[consts.FieldAddress] = config.Address
					raw[consts.FieldToken] = "test-token"
				}

				m.resourceData = schema.TestResourceDataRaw(t,
					s,
					raw,
				)

				tt.meta = m
			}

			var i interface{}
			if tt.ifaceFunc != nil {
				i = tt.ifaceFunc(t, tt.setAttr, tt.ifcNS)
			}

			// set TERRAFORM_VAULT_NAMESPACE_IMPORT ns in env
			if tt.envNSImport != "" {
				if err := os.Setenv(consts.EnvVarVaultNamespaceImport, tt.envNSImport); err != nil {
					t.Fatal(err)
				}
				defer os.Unsetenv(consts.EnvVarVaultNamespaceImport)
			}

			// set VAULT_NAMESPACE ns in env
			if tt.envNS != "" {
				if err := os.Setenv("VAULT_NAMESPACE", tt.envNS); err != nil {
					t.Fatal(err)
				}
				defer os.Unsetenv("VAULT_NAMESPACE")
			}

			got, err := GetClient(i, tt.meta)
			if tt.wantErr {
				if err == nil {
					t.Errorf("GetClient() error = %v, wantErr %v", err, tt.wantErr)
					return
				}
				if !reflect.DeepEqual(err, tt.expectErr) {
					t.Errorf("GetClient() expected err %#v, actual %#v", tt.expectErr, err)
				}
				return
			}

			actual := got.Headers().Get(vault_consts.NamespaceHeaderName)
			if !reflect.DeepEqual(actual, tt.want) {
				t.Errorf("GetClient() got = %v, want %v", actual, tt.want)
			}
		})
	}
}

func TestSetClient_NamespaceHandling(t *testing.T) {
	tests := []struct {
		name         string
		configuredNS string
		envNS        string
		tokenNS      string
		wantClientNS string
		wantCreateNS string
	}{
		{
			name:         "configured-namespace-takes-precedence",
			configuredNS: "provider-ns",
			envNS:        "env-ns",
			tokenNS:      "token-ns",
			wantClientNS: "provider-ns",
			wantCreateNS: "token-ns",
		},
		{
			name:         "environment-namespace-is-cleared-for-token-lookup",
			envNS:        "env-ns",
			tokenNS:      "token-ns",
			wantClientNS: "env-ns",
			wantCreateNS: "token-ns",
		},
		{
			name:         "token-namespace-fallback-is-preserved",
			tokenNS:      "token-ns",
			wantClientNS: "token-ns",
			wantCreateNS: "token-ns",
		},
		{
			name:         "root-namespace-token-creates-child-token-in-root",
			configuredNS: "provider-ns",
			wantClientNS: "provider-ns",
			wantCreateNS: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VAULT_NAMESPACE", tt.envNS)

			var lookupSelfNamespaceHeader, createNamespaceHeader string
			mockVaultHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/auth/token/lookup-self":
					lookupSelfNamespaceHeader = r.Header.Get(vault_consts.NamespaceHeaderName)
					response := map[string]interface{}{
						"data": map[string]interface{}{
							"id":                      "test-token",
							"policies":                []string{"default"},
							"ttl":                     3600,
							"renewable":               true,
							consts.FieldNamespacePath: tt.tokenNS,
						},
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(response)
				case "/v1/auth/token/create":
					createNamespaceHeader = r.Header.Get(vault_consts.NamespaceHeaderName)
					response := map[string]interface{}{
						"auth": map[string]interface{}{
							"client_token":   "child-token",
							"policies":       []string{"default"},
							"lease_duration": 3600,
							"renewable":      true,
						},
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(response)
				default:
					w.WriteHeader(http.StatusNotImplemented)
				}
			})

			config, ln := testutil.TestHTTPServer(t, mockVaultHandler)
			defer ln.Close()

			d := schema.TestResourceDataRaw(t,
				map[string]*schema.Schema{
					consts.FieldNamespace: {
						Type:     schema.TypeString,
						Optional: true,
					},
					consts.FieldAddress: {
						Type:     schema.TypeString,
						Required: true,
					},
					consts.FieldToken: {
						Type:     schema.TypeString,
						Required: true,
					},
				},
				map[string]interface{}{
					consts.FieldNamespace: tt.configuredNS,
					consts.FieldAddress:   config.Address,
					consts.FieldToken:     "test-token",
				},
			)

			p := &ProviderMeta{resourceData: d}
			client, err := p.GetClient()
			if err != nil {
				t.Fatalf("GetClient() unexpected error: %v", err)
			}

			if lookupSelfNamespaceHeader != "" {
				t.Errorf("lookup-self namespace header = %q, want empty",
					lookupSelfNamespaceHeader)
			}
			if createNamespaceHeader != tt.wantCreateNS {
				t.Errorf("token/create namespace header = %q, want %q",
					createNamespaceHeader, tt.wantCreateNS)
			}
			if got := client.Headers().Get(vault_consts.NamespaceHeaderName); got != tt.wantClientNS {
				t.Errorf("client namespace header = %q, want %q", got, tt.wantClientNS)
			}
			if got := d.Get(consts.FieldNamespace); got != tt.wantClientNS {
				t.Errorf("provider namespace = %q, want %q", got, tt.wantClientNS)
			}
		})
	}
}

func TestIsAPISupported(t *testing.T) {
	testutil.SkipTestAcc(t)
	testutil.TestAccPreCheck(t)

	rootClient, err := api.NewClient(api.DefaultConfig())
	if err != nil {
		t.Fatalf("error initializing root client, err=%s", err)
	}

	VaultVersion10, err := version.NewVersion("1.10.0")
	if err != nil {
		t.Fatal(err)
	}

	VaultVersion11, err := version.NewVersion("1.11.0")
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name       string
		minVersion *version.Version
		expected   bool
		meta       interface{}
	}{
		{
			name:       "supported-greater-than",
			minVersion: version.Must(version.NewSemver("1.8.0")),
			expected:   true,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion11,
			},
		},
		{
			name:       "supported-less-than",
			minVersion: version.Must(version.NewSemver("1.12.0")),
			expected:   false,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion11,
			},
		},
		{
			name:       "supported-equal",
			minVersion: version.Must(version.NewSemver("1.10.0")),
			expected:   true,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion10,
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			if tt.meta != nil {
				m := tt.meta.(*ProviderMeta)
				m.resourceData = schema.TestResourceDataRaw(t,
					map[string]*schema.Schema{
						consts.FieldNamespace: {
							Type:     schema.TypeString,
							Required: true,
						},
						consts.FieldVaultVersionOverride: {
							Type: schema.TypeString,
						},
						consts.FieldSkipGetVaultVersion: {
							Type: schema.TypeBool,
						},
					},
					map[string]interface{}{},
				)
				tt.meta = m
			}

			isTFVersionGreater := tt.meta.(*ProviderMeta).IsAPISupported(tt.minVersion)

			if isTFVersionGreater != tt.expected {
				t.Errorf("IsAPISupported() got = %v, want %v", isTFVersionGreater, tt.expected)
			}
		})
	}
}

func TestIsEnterpriseSupported(t *testing.T) {
	testutil.SkipTestAcc(t)
	testutil.TestAccPreCheck(t)

	rootClient, err := api.NewClient(api.DefaultConfig())
	if err != nil {
		t.Fatalf("error initializing root client, err=%s", err)
	}

	VaultVersion10, err := version.NewVersion("1.10.0")
	if err != nil {
		t.Fatal(err)
	}

	VaultVersion11HSM, err := version.NewVersion("1.11.0+ent.hsm")
	if err != nil {
		t.Fatal(err)
	}

	VaultVersion12, err := version.NewVersion("1.12.0+ent")
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name     string
		expected bool
		meta     interface{}
	}{
		{
			name:     "not-enterprise",
			expected: false,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion10,
			},
		},
		{
			name:     "enterprise-hsm",
			expected: true,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion11HSM,
			},
		},
		{
			name:     "enterprise",
			expected: true,
			meta: &ProviderMeta{
				client:       rootClient,
				vaultVersion: VaultVersion12,
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			if tt.meta != nil {
				m := tt.meta.(*ProviderMeta)
				m.resourceData = schema.TestResourceDataRaw(t,
					map[string]*schema.Schema{
						consts.FieldNamespace: {
							Type:     schema.TypeString,
							Required: true,
						},
						consts.FieldVaultVersionOverride: {
							Type: schema.TypeString,
						},
						consts.FieldSkipGetVaultVersion: {
							Type: schema.TypeBool,
						},
					},
					map[string]interface{}{},
				)
				tt.meta = m
			}

			isEnterprise := tt.meta.(*ProviderMeta).IsEnterpriseSupported()

			if isEnterprise != tt.expected {
				t.Errorf("IsEnterpriseSupported() got = %v, want %v", isEnterprise, tt.expected)
			}
		})
	}
}

// TestGetResourceDataStr tests the GetResourceDataStr function.
// Its subtests should not be run in parallel because it mutates the test runner's environment.
func TestGetResourceDataStr(t *testing.T) {
	tests := map[string]struct {
		schemaData   map[string]interface{}
		field        string
		env          string
		envValue     string
		defaultValue string
		expected     string
	}{
		"field: field present": {
			schemaData: map[string]interface{}{
				"test_field": "field_value",
			},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "env_value",
			defaultValue: "default_value",
			expected:     "field_value",
		},
		"env: field missing, env present": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "env_value",
			defaultValue: "default_value",
			expected:     "env_value",
		},
		"env: field empty, env present": {
			schemaData: map[string]interface{}{
				"test_field": "",
			},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "env_value",
			defaultValue: "default_value",
			expected:     "env_value",
		},
		"default: field missing, env empty": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "",
			defaultValue: "default_value",
			expected:     "default_value",
		},
		"default: field missing, env missing": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "",
			envValue:     "",
			defaultValue: "default_value",
			expected:     "default_value",
		},
		"default: field empty, env empty": {
			schemaData: map[string]interface{}{
				"test_field": "",
			},
			field:        "test_field",
			envValue:     "",
			defaultValue: "default_value",
			expected:     "default_value",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv(tt.env, tt.envValue)
			}

			testSchema := map[string]*schema.Schema{
				"test_field": {
					Type:     schema.TypeString,
					Optional: true,
				},
			}

			d := schema.TestResourceDataRaw(t, testSchema, tt.schemaData)

			result := GetResourceDataStr(d, tt.field, tt.env, tt.defaultValue)
			if result != tt.expected {
				t.Errorf("GetResourceDataStr() got = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestGetResourceDataInt tests the GetResourceDataInt function.
// Its subtests should not be run in parallel because it mutates the test runner's environment.
func TestGetResourceDataInt(t *testing.T) {
	tests := map[string]struct {
		schemaData   map[string]interface{}
		field        string
		env          string
		envValue     string
		defaultValue int
		expected     int
	}{
		"field: field present": {
			schemaData: map[string]interface{}{
				"test_field": 42,
			},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "100",
			defaultValue: 200,
			expected:     42,
		},
		"env: field missing, env present": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "100",
			defaultValue: 200,
			expected:     100,
		},
		"env: field zero, env present": {
			schemaData: map[string]interface{}{
				"test_field": 0,
			},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "100",
			defaultValue: 200,
			expected:     100,
		},
		"default: field missing, env empty": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "",
			defaultValue: 200,
			expected:     200,
		},
		"default: field missing, env missing": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "",
			envValue:     "",
			defaultValue: 200,
			expected:     200,
		},
		"default: field zero, env empty": {
			schemaData: map[string]interface{}{
				"test_field": 0,
			},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "",
			defaultValue: 200,
			expected:     200,
		},
		"default: field missing, env invalid": {
			schemaData:   map[string]interface{}{},
			field:        "test_field",
			env:          "TEST_ENV",
			envValue:     "invalid_int",
			defaultValue: 200,
			expected:     200,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if tt.env != "" {
				t.Setenv(tt.env, tt.envValue)
			}

			testSchema := map[string]*schema.Schema{
				"test_field": {
					Type:     schema.TypeInt,
					Optional: true,
				},
			}

			d := schema.TestResourceDataRaw(t, testSchema, tt.schemaData)

			result := GetResourceDataInt(d, tt.field, tt.env, tt.defaultValue)
			if result != tt.expected {
				t.Errorf("GetResourceDataInt() got = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestMetadataVersionGate verifies the check resources use to decide whether to
// send and read the secrets engine metadata attribute: it needs an Enterprise
// build at 2.3.0 or later. A pre-release such as 2.3.0-beta1 orders below 2.3.0
// under semver, so it must keep the attribute off.
func TestMetadataVersionGate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		vaultVersion string
		want         bool
	}{
		{"2.3.0+ent", true},
		{"2.3.1+ent", true},
		{"2.4.0+ent.hsic", true},
		{"2.3.0-beta1+ent", false},
		{"2.3.0-rc1+ent", false},
		{"2.2.3+ent", false},
		{"2.3.0", false},
		{"2.4.0", false},
	}

	for _, tt := range tests {
		t.Run(tt.vaultVersion, func(t *testing.T) {
			t.Parallel()

			meta := &ProviderMeta{vaultVersion: version.Must(version.NewSemver(tt.vaultVersion))}
			got := IsAPISupported(meta, VaultVersion230) && IsEnterpriseSupported(meta)
			if got != tt.want {
				t.Fatalf("metadata gate for Vault %s: got %v, want %v", tt.vaultVersion, got, tt.want)
			}
		})
	}
}
