// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

func TestConsulSecretBackendRole(t *testing.T) {
	t.Parallel()
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	token := "026a0c16-87cd-4c2d-b3f3-fb539f592b7e"
	resourceName := "vault_consul_secret_backend_role.test"

	createTestCheckBase := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(resourceName, consts.FieldBackend, path),
		resource.TestCheckResourceAttr(resourceName, consts.FieldName, name),
		resource.TestCheckResourceAttr(resourceName, consts.FieldTTL, "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_namespace", "consul-ns-0"),
		resource.TestCheckResourceAttr(resourceName, "partition", "partition-0"),
	}
	updateTestCheckBase := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(resourceName, consts.FieldBackend, path),
		resource.TestCheckResourceAttr(resourceName, consts.FieldName, name),
		resource.TestCheckResourceAttr(resourceName, consts.FieldTTL, "120"),
		resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "true"),
		resource.TestCheckResourceAttr(resourceName, "max_ttl", "240"),
		resource.TestCheckResourceAttr(resourceName, "consul_namespace", "consul-ns-1"),
		resource.TestCheckResourceAttr(resourceName, "partition", "partition-1"),
	}

	// This first test covers the "base case" with all Consul ACL policy types
	// that are supported by the provider.
	createTestCheckFuncs := append(createTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "foo"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.#", "1"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.0", "role-0"),
		resource.TestCheckResourceAttr(resourceName, "service_identities.#", "1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "service_identities.*", "service-0:dc1"),
		resource.TestCheckResourceAttr(resourceName, "node_identities.#", "1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "node_identities.*", "server-0:dc1"))

	updateTestCheckFuncs := append(updateTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "2"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "foo"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "bar"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.#", "3"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.0", "role-0"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.1", "role-1"),
		resource.TestCheckResourceAttr(resourceName, "consul_roles.2", "role-2"),
		resource.TestCheckResourceAttr(resourceName, "service_identities.#", "2"),
		resource.TestCheckTypeSetElemAttr(resourceName, "service_identities.*", "service-0:dc1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "service_identities.*", "service-1"),
		resource.TestCheckResourceAttr(resourceName, "node_identities.#", "2"),
		resource.TestCheckTypeSetElemAttr(resourceName, "node_identities.*", "server-0:dc1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "node_identities.*", "client-0:dc1"))

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestAccPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion111)
		},
		CheckDestroy: testAccConsulSecretBackendRoleCheckDestroy,
		Steps: []resource.TestStep{
			{
				Config:      testConsulSecretBackendRole_initialConfig(path, name, token, false, false),
				ExpectError: regexp.MustCompile("Use either a policy document, a list of policies or roles, or a set of service or node identities, depending on your Consul version"),
			},
			{
				Config:      testConsulSecretBackendRole_initialConfig(path, name, token, true, true),
				ExpectError: regexp.MustCompile(`Conflicting configuration arguments`),
			},
			{
				Config: testConsulSecretBackendRole_initialConfig(path, name, token, false, true),
				Check:  resource.ComposeTestCheckFunc(createTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, nil),
			{
				Config:      testConsulSecretBackendRole_updateConfig(path, name, token, false, false),
				ExpectError: regexp.MustCompile("Use either a policy document, a list of policies or roles, or a set of service or node identities, depending on your Consul version"),
			},
			{
				Config:      testConsulSecretBackendRole_updateConfig(path, name, token, true, true),
				ExpectError: regexp.MustCompile(`Conflicting configuration arguments`),
			},
			{
				Config: testConsulSecretBackendRole_updateConfig(path, name, token, false, true),
				Check:  resource.ComposeTestCheckFunc(updateTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, nil),
		},
	})

	// This separate test is used to check the functionality when using the legacy policies
	// field in the provider with newer versions of Vault (versions 1.11 and above).
	// Imported policies will always be in the new field consul_policies, so the import test ignores
	// both fields but has a custom ImportStateCheck function for those values.
	createImportTestCheckFuncs := append(createTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "1"),
		resource.TestCheckResourceAttr(resourceName, "policies.0", "boo"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "0"))

	updateImportTestCheckFuncs := append(updateTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "2"),
		resource.TestCheckResourceAttr(resourceName, "policies.0", "boo"),
		resource.TestCheckResourceAttr(resourceName, "policies.1", "far"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "0"))

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestAccPreCheck(t) },
		CheckDestroy:             testAccConsulSecretBackendRoleCheckDestroy,
		Steps: []resource.TestStep{
			{
				Config: testConsulSecretBackendRole_initialConfig(path, name, token, true, false),
				Check:  resource.ComposeTestCheckFunc(createImportTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, importStateCheckLegacyPolicies("boo"), "policies", "consul_policies"),
			{
				Config: testConsulSecretBackendRole_updateConfig(path, name, token, true, false),
				Check:  resource.ComposeTestCheckFunc(updateImportTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, importStateCheckLegacyPolicies("boo", "far"), "policies", "consul_policies"),
		},
	})
}

func TestConsulSecretBackendRole_Legacy(t *testing.T) {
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	token := "026a0c16-87cd-4c2d-b3f3-fb539f592b7e"
	resourceName := "vault_consul_secret_backend_role.test"

	createTestCheckBase := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(resourceName, consts.FieldBackend, path),
		resource.TestCheckResourceAttr(resourceName, consts.FieldName, name),
		resource.TestCheckResourceAttr(resourceName, consts.FieldTTL, "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_namespace", "consul-ns-0"),
		resource.TestCheckResourceAttr(resourceName, "partition", "partition-0"),
	}
	updateTestCheckBase := []resource.TestCheckFunc{
		resource.TestCheckResourceAttr(resourceName, consts.FieldBackend, path),
		resource.TestCheckResourceAttr(resourceName, consts.FieldName, name),
		resource.TestCheckResourceAttr(resourceName, consts.FieldTTL, "120"),
		resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "true"),
		resource.TestCheckResourceAttr(resourceName, "max_ttl", "240"),
		resource.TestCheckResourceAttr(resourceName, "consul_namespace", "consul-ns-1"),
		resource.TestCheckResourceAttr(resourceName, "partition", "partition-1"),
	}

	// This test covers the "base case" with all Consul ACL policy types supported by Vault 1.10.
	// Imported policies will always be in the new field consul_policies, so the import test ignores
	// both fields but has a custom ImportStateCheck function for those values.
	createTestCheckFuncs := append(createTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "policies.#", "1"),
		resource.TestCheckResourceAttr(resourceName, "policies.0", "boo"))

	updateTestCheckFuncs := append(updateTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "policies.#", "2"),
		resource.TestCheckResourceAttr(resourceName, "policies.0", "boo"),
		resource.TestCheckResourceAttr(resourceName, "policies.1", "far"))

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestAccPreCheck(t)
			SkipIfAPIVersionGTE(t, testProvider.Meta(), provider.VaultVersion111)
		},
		CheckDestroy: testAccConsulSecretBackendRoleCheckDestroy,
		Steps: []resource.TestStep{
			{
				Config:      testConsulSecretBackendRole_initialConfig(path, name, token, false, false),
				ExpectError: regexp.MustCompile("Use either a policy document, a list of policies, or a list of roles, depending on your Consul version"),
			},
			{
				Config:      testConsulSecretBackendRole_initialConfig(path, name, token, true, true),
				ExpectError: regexp.MustCompile(`Conflicting configuration arguments`),
			},
			{
				Config: testConsulSecretBackendRole_initialConfig(path, name, token, true, false),
				Check:  resource.ComposeTestCheckFunc(createTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, importStateCheckLegacyPolicies("boo"), "policies", "consul_policies"),
			{
				Config:      testConsulSecretBackendRole_updateConfig(path, name, token, false, false),
				ExpectError: regexp.MustCompile("Use either a policy document, a list of policies, or a list of roles, depending on your Consul version"),
			},
			{
				Config:      testConsulSecretBackendRole_updateConfig(path, name, token, true, true),
				ExpectError: regexp.MustCompile(`Conflicting configuration arguments`),
			},
			{
				Config: testConsulSecretBackendRole_updateConfig(path, name, token, true, false),
				Check:  resource.ComposeTestCheckFunc(updateTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, importStateCheckLegacyPolicies("boo", "far"), "policies", "consul_policies"),
		},
	})

	// This separate test is used to check the functionality when using the new consul_policies
	// field in the provider with an older version of Vault (versions 1.10 and below).
	createImportTestCheckFuncs := append(createTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "1"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "foo"))

	updateImportTestCheckFuncs := append(updateTestCheckBase,
		resource.TestCheckResourceAttr(resourceName, "policies.#", "0"),
		resource.TestCheckResourceAttr(resourceName, "consul_policies.#", "2"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "foo"),
		resource.TestCheckTypeSetElemAttr(resourceName, "consul_policies.*", "bar"))

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestAccPreCheck(t) },
		CheckDestroy:             testAccConsulSecretBackendRoleCheckDestroy,
		Steps: []resource.TestStep{
			{
				Config: testConsulSecretBackendRole_initialConfig(path, name, token, false, true),
				Check:  resource.ComposeTestCheckFunc(createImportTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, nil, "consul_roles", "node_identities", "service_identities"),
			{
				Config: testConsulSecretBackendRole_updateConfig(path, name, token, false, true),
				Check:  resource.ComposeTestCheckFunc(updateImportTestCheckFuncs...),
			},
			testutil.GetImportTestStep(resourceName, false, nil, "consul_roles", "node_identities", "service_identities"),
		},
	})
}

func testAccConsulSecretBackendRoleCheckDestroy(s *terraform.State) error {
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "vault_consul_secret_backend_role" {
			continue
		}

		client, e := provider.GetClient(rs.Primary, testProvider.Meta())
		if e != nil {
			return e
		}

		secret, err := client.Logical().Read(rs.Primary.ID)
		if err != nil {
			return err
		}
		if secret != nil {
			return fmt.Errorf("role %q still exists", rs.Primary.ID)
		}
	}
	return nil
}

func testConsulSecretBackendRole_initialConfig(path, name, token string, useLegacyPolicies, useNewFields bool) string {
	config := fmt.Sprintf(`
resource "vault_consul_secret_backend" "test" {
  path = "%s"
  description = "test description"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds = 86400
  address = "127.0.0.1:8500"
  token = "%s"
}

resource "vault_consul_secret_backend_role" "test" {
  backend = vault_consul_secret_backend.test.path
  name = "%s"
  consul_namespace = "consul-ns-0"
  partition = "partition-0"
`, path, token, name)

	if useLegacyPolicies {
		config += `
policies = [
    "boo",
]
`
	}

	if useNewFields {
		config += `
consul_policies = [
	"foo",
]

consul_roles = [
	"role-0",
	# canary to ensure roles is a Set
	"role-0",
]

service_identities = [
	"service-0:dc1",
	# canary to ensure service identities is a Set
	"service-0:dc1",
]

node_identities = [
	"server-0:dc1",
	# canary to ensure node identities is a Set
	"server-0:dc1",
]
`
	}

	return config + "}"
}

func testConsulSecretBackendRole_updateConfig(path, name, token string, useLegacyPolicies, useNewFields bool) string {
	config := fmt.Sprintf(`
resource "vault_consul_secret_backend" "test" {
  path = "%s"
  description = "test description"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds = 86400
  address = "127.0.0.1:8500"
  token = "%s"
}

resource "vault_consul_secret_backend_role" "test" {
  backend = vault_consul_secret_backend.test.path
  name = "%s"
  consul_namespace = "consul-ns-1"
  partition = "partition-1"
  ttl = 120
  max_ttl = 240
  local = true
`, path, token, name)

	if useLegacyPolicies {
		config += `
policies = [
    "boo",
	 "far",
]
`
	}

	if useNewFields {
		config += `
consul_policies = [
	"foo",
	"bar",
]

consul_roles = [
	"role-0",
	"role-1",
	"role-2",
	# canary to ensure roles is a Set
	"role-2",
]

service_identities = [
	"service-0:dc1",
	"service-1",
	# canary to ensure service identities is a Set
	"service-1",
]

node_identities = [
	"server-0:dc1",
	"client-0:dc1",
	# canary to ensure node identities is a Set
	"client-0:dc1",
]
`
	}

	return config + "}"
}

func TestConsulSecretBackendRoleNameFromPath(t *testing.T) {
	{
		name, err := consulSecretBackendRoleNameFromPath("foo/roles/bar")
		if err != nil {
			t.Fatalf("error getting name: %v", err)
		}
		if name != "bar" {
			t.Fatalf("expected name 'bar', but got %s", name)
		}
	}

	{
		name, err := consulSecretBackendRoleNameFromPath("no match")
		if err == nil {
			t.Fatal("Expected error getting name but got nil")
		}
		if name != "" {
			t.Fatalf("expected empty name, but got %s", name)
		}
	}
}

func TestConsulSecretBackendRoleBackendFromPath(t *testing.T) {
	{
		backend, err := consulSecretBackendRoleBackendFromPath("foo/roles/bar")
		if err != nil {
			t.Fatalf("error getting backend: %v", err)
		}
		if backend != "foo" {
			t.Fatalf("expected backend 'foo', but got %s", backend)
		}
	}

	{
		backend, err := consulSecretBackendRoleBackendFromPath("no match")
		if err == nil {
			t.Fatal("Expected error getting backend but got nil")
		}
		if backend != "" {
			t.Fatalf("expected empty backend, but got %s", backend)
		}
	}
}

// TestConsulSecretBackendRole_metadata verifies how the metadata attribute maps
// to what Vault stores: a map is written, {} clears it, and removing the
// attribute also clears it, because the provider treats the configuration as the
// source of truth. It also verifies that an import reads the stored map back.
func TestConsulSecretBackendRole_metadata(t *testing.T) {
	t.Parallel()
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	resourceName := "vault_consul_secret_backend_role.test"

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testConsulSecretBackendRole_metadataConfig(path, name, `metadata = { owner = "payments", team = "eco" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "2"),
					resource.TestCheckResourceAttr(resourceName, "metadata.owner", "payments"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments", "team": "eco"}),
				),
			},
			{
				Config: testConsulSecretBackendRole_metadataConfig(path, name, `metadata = {}`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "0"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, nil),
				),
			},
			{
				Config: testConsulSecretBackendRole_metadataConfig(path, name, `metadata = { owner = "payments" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "1"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments"}),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: testConsulSecretBackendRole_metadataConfig(path, name, ``),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr(resourceName, "metadata.%"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, nil),
				),
			},
		},
	})
}

// TestConsulSecretBackendRole_metadataDrift verifies that metadata changed in
// Vault outside Terraform is detected on the next plan and restored from the
// configuration, both when the stored map is edited and when the role is
// recreated, which leaves Vault with no metadata record.
func TestConsulSecretBackendRole_metadataDrift(t *testing.T) {
	t.Parallel()
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	resourceName := "vault_consul_secret_backend_role.test"
	rolePath := consulSecretBackendRolePath(path, name)
	config := testConsulSecretBackendRole_metadataConfig(path, name, `metadata = { owner = "payments" }`)
	wantUpdate := resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{
			plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
		},
	}

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: config,
				Check:  testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments"}),
			},
			{
				PreConfig: func() {
					client, err := api.NewClient(api.DefaultConfig())
					if err != nil {
						t.Fatal(err)
					}
					if _, err := client.Logical().Write(rolePath, map[string]interface{}{
						consts.FieldMetadata: map[string]interface{}{"owner": "edited-outside-terraform"},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config,
				ConfigPlanChecks: wantUpdate,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.owner", "payments"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments"}),
				),
			},
			{
				PreConfig: func() {
					client, err := api.NewClient(api.DefaultConfig())
					if err != nil {
						t.Fatal(err)
					}
					if _, err := client.Logical().Delete(rolePath); err != nil {
						t.Fatal(err)
					}
					if _, err := client.Logical().Write(rolePath, map[string]interface{}{
						"consul_roles": []string{"role-0"},
					}); err != nil {
						t.Fatal(err)
					}
				},
				Config:           config,
				ConfigPlanChecks: wantUpdate,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.owner", "payments"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments"}),
				),
			},
		},
	})
}

// TestConsulSecretBackendRole_metadataImport verifies that an import reads the
// stored metadata whether or not the configuration sets the attribute, and that
// importing a role without stored metadata leaves the attribute null.
func TestConsulSecretBackendRole_metadataImport(t *testing.T) {
	t.Parallel()
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	resourceName := "vault_consul_secret_backend_role.test"
	withoutMetadata := testConsulSecretBackendRole_metadataConfig(path, name, ``)

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testConsulSecretBackendRole_metadataConfig(path, name, `metadata = { owner = "payments", team = "eco" }`),
				Check:  testConsulSecretBackendRoleVaultMetadata(resourceName, map[string]interface{}{"owner": "payments", "team": "eco"}),
			},
			{
				Config:            withoutMetadata,
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: withoutMetadata,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr(resourceName, "metadata.%"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, nil),
				),
			},
			{
				Config:            withoutMetadata,
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestConsulSecretBackendRole_metadataVersionGate verifies that on a server
// where the metadata gate is closed (Community Edition, older than 2.3.0, or a
// 2.3.0 pre-release) the attribute is neither sent nor read: the apply
// succeeds, the plan stays clean, and Vault holds no metadata.
func TestConsulSecretBackendRole_metadataVersionGate(t *testing.T) {
	t.Parallel()
	path := acctest.RandomWithPrefix("tf-test-consul")
	name := acctest.RandomWithPrefix("tf-test-name")
	resourceName := "vault_consul_secret_backend_role.test"
	config := testConsulSecretBackendRole_metadataConfig(path, name, `metadata = { owner = "payments" }`)

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck: func() {
			testutil.TestAccPreCheck(t)
			meta := testProvider.Meta()
			if provider.IsAPISupported(meta, provider.VaultVersion230) && provider.IsEnterpriseSupported(meta) {
				t.Skip("metadata is supported by this Vault server")
			}
		},
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "metadata.owner", "payments"),
					testConsulSecretBackendRoleVaultMetadata(resourceName, nil),
				),
			},
			{
				Config:   config,
				PlanOnly: true,
			},
		},
	})
}

func testConsulSecretBackendRole_metadataConfig(path, name, metadata string) string {
	return fmt.Sprintf(`
resource "vault_consul_secret_backend" "test" {
  path    = %q
  address = "127.0.0.1:8500"
  token   = "026a0c16-87cd-4c2d-b3f3-fb539f592b7e"
}

resource "vault_consul_secret_backend_role" "test" {
  backend      = vault_consul_secret_backend.test.path
  name         = %q
  consul_roles = ["role-0"]
  %s
}
`, path, name, metadata)
}

// testConsulSecretBackendRoleVaultMetadata checks the metadata Vault itself
// returns for the role. A nil want means Vault holds no metadata, either as an
// omitted field or as an empty map.
func testConsulSecretBackendRoleVaultMetadata(resourceName string, want map[string]interface{}) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return fmt.Errorf("not found: %s", resourceName)
		}
		client, err := provider.GetClient(rs.Primary, testProvider.Meta())
		if err != nil {
			return err
		}
		resp, err := client.Logical().Read(rs.Primary.ID)
		if err != nil {
			return err
		}
		if resp == nil {
			return fmt.Errorf("role %q not found in Vault", rs.Primary.ID)
		}
		got, _ := resp.Data[consts.FieldMetadata].(map[string]interface{})
		if len(got) != len(want) {
			return fmt.Errorf("Vault metadata for %q: got %v, want %v", rs.Primary.ID, got, want)
		}
		for k, v := range want {
			if got[k] != v {
				return fmt.Errorf("Vault metadata for %q: got %v, want %v", rs.Primary.ID, got, want)
			}
		}
		return nil
	}
}

// This custom ImportStateCheck function is used for import tests where the legacy policies field is
// defined, but ensures the returned value always matches under the new field name consul_policies.
func importStateCheckLegacyPolicies(policies ...string) resource.ImportStateCheckFunc {
	return func(states []*terraform.InstanceState) error {
		for _, s := range states {
			for i, p := range policies {
				attr := fmt.Sprintf("consul_policies.%d", i)
				if consulPolicies := s.Attributes[attr]; consulPolicies != p {
					return fmt.Errorf("expected %q for %s, actual %q",
						policies, "consul_policies", consulPolicies)
				}
			}
		}
		return nil
	}
}
