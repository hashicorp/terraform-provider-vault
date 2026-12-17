// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

func TestAccAgentProvider(t *testing.T) {
	name := acctest.RandomWithPrefix("test-agent-provider")
	resourceName := "vault_agent_provider.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestAccPreCheck(t)
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion230)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccAgentProviderConfig(name, "1h", "test-secret-v1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "type", "aws"),
					resource.TestCheckResourceAttr(resourceName, "name", name),
					resource.TestCheckResourceAttr(resourceName, "enabled", "false"),
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "1h"),
					resource.TestCheckResourceAttr(resourceName, "verify_connection", "false"),
					resource.TestCheckResourceAttrSet(resourceName, "created_at"),
					resource.TestCheckResourceAttrSet(resourceName, "last_updated_at"),
					resource.TestCheckResourceAttr(resourceName, "credentials_wo_version", "1"),
					func(state *terraform.State) error {
						resourceState, ok := state.RootModule().Resources[resourceName]
						if !ok {
							return fmt.Errorf("not found: %s", resourceName)
						}
						for _, field := range []string{"access_key_id", "secret_access_key"} {
							if _, ok := resourceState.Primary.Attributes[field]; ok {
								return fmt.Errorf("write-only field %q was stored in Terraform state", field)
							}
						}
						return nil
					},
				),
			},
			{
				Config: testAccAgentProviderConfig(name, "2h", "test-secret-v2"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "sync_frequency", "2h"),
					resource.TestCheckResourceAttr(resourceName, "credentials_wo_version", "2"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateCheck:  testCheckAgentProviderImportFrequency(2 * time.Hour),
				ImportStateVerifyIgnore: []string{
					"credentials_wo_version",
					"sync_frequency",
					"verify_connection",
				},
			},
		},
	})
}

func testCheckAgentProviderImportFrequency(want time.Duration) resource.ImportStateCheckFunc {
	return func(states []*terraform.InstanceState) error {
		if len(states) != 1 {
			return fmt.Errorf("expected one imported state, got %d", len(states))
		}
		value := states[0].Attributes["sync_frequency"]
		got, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid imported sync_frequency %q: %w", value, err)
		}
		if got != want {
			return fmt.Errorf("imported sync_frequency = %q, want %s", value, want)
		}
		return nil
	}
}

func testAccAgentProviderConfig(name, syncFrequency, secretAccessKey string) string {
	return `
resource "vault_agent_provider" "test" {
  type              = "aws"
  name              = "` + name + `"
  enabled           = false
  sync_frequency    = "` + syncFrequency + `"
  verify_connection = false
  access_key_id     = "test-access-key"
  secret_access_key = "` + secretAccessKey + `"
}
`
}
