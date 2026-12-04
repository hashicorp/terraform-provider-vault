// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package identity_test

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

// TestAccIdentityTPMGroup validates the complete lifecycle of a TPM group resource:
// - Creation with minimal config (tests defaults: auto-generated name, empty member_tpm_ids)
// - Updating name field (verifies tpm_group_id remains unchanged as it's immutable)
// - Adding member TPM IDs
// - Import workflow (validates state reconstruction from Vault API)
// - Destruction
func TestAccIdentityTPMGroup(t *testing.T) {
	renamedName := acctest.RandomWithPrefix("tpm-group")
	resourceName := "vault_identity_tpm_group.test"
	tpmOnePublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmTwoPublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	var originalTPMGroupID string

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			// Step 1: Create minimal config with no name or members to assert default behavior
			{
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet(resourceName, "name"),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "0"),
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "0"),
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						originalTPMGroupID = value
						return nil
					}),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			// Step 2: Update name
			{
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            renamedName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "name", renamedName),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "0"),
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != originalTPMGroupID {
							return fmt.Errorf("expected tpm_group_id %q after rename, got %q", originalTPMGroupID, value)
						}
						return nil
					}),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			// Step 3: Add member TPM IDs using resource references
			{
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            renamedName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					memberTPMIds:    "[vault_identity_tpm.one.tpm_id, vault_identity_tpm.two.tpm_id]",
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "name", renamedName),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "2"),
					resource.TestCheckTypeSetElemAttrPair(resourceName, "member_tpm_ids.*", "vault_identity_tpm.one", "tpm_id"),
					resource.TestCheckTypeSetElemAttrPair(resourceName, "member_tpm_ids.*", "vault_identity_tpm.two", "tpm_id"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			// Import test validates an existing TPM group resource in Vault can be imported into Terraform state.
			{
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateIdFunc:                    testAccIdentityTPMGroupImportStateIdFunc(resourceName),
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "tpm_group_id",
			},
			{
				Config: testAccIdentityTPMGroupConfigDestroyOnly(tpmOnePublicKey, tpmTwoPublicKey),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectNonEmptyPlan(),
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionDestroy),
					},
				},
			},
		},
	})
}

// TestAccIdentityTPMGroup_metadata verifies metadata field behavior:
// - Creating with metadata and verifying it's correctly imported from Vault
// - Omitting metadata clears it in Vault (config is the source of truth)
// - Re-adding metadata restores it
// - Setting metadata = {} explicitly clears it in Vault
func TestAccIdentityTPMGroup_metadata(t *testing.T) {
	resourceName := "vault_identity_tpm_group.test"
	groupName := acctest.RandomWithPrefix("tpm-group")
	tpmOnePublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmTwoPublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	var tpmGroupID string

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Step 1: Create with metadata
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					metadata: `{
					environment = "test"
					team = "platform"
				}`,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						tpmGroupID = value
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "2"),
					resource.TestCheckResourceAttr(resourceName, "metadata.environment", "test"),
					resource.TestCheckResourceAttr(resourceName, "metadata.team", "platform"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 2: Import to verify metadata round-trips correctly from Vault
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateIdFunc:                    testAccIdentityTPMGroupImportStateIdFunc(resourceName),
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "tpm_group_id",
			},
			{
				// Step 3: Omitting metadata clears it in Vault
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "0"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 4: Re-add metadata to test explicit clear below
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					metadata: `{
					environment = "test"
					team = "platform"
				}`,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "2"),
					resource.TestCheckResourceAttr(resourceName, "metadata.environment", "test"),
					resource.TestCheckResourceAttr(resourceName, "metadata.team", "platform"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 5: Setting metadata = {} explicitly clears it in Vault
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					metadata:        `{}`,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "metadata.%", "0"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
		},
	})
}

// TestAccIdentityTPMGroup_memberTPMIds verifies member_tpm_ids field behavior:
// - Creating with member TPM IDs and verifying they're correctly imported from Vault
// - Removing one member updates Vault
// - Omitting member_tpm_ids clears members in Vault (config is the source of truth)
func TestAccIdentityTPMGroup_memberTPMIds(t *testing.T) {
	resourceName := "vault_identity_tpm_group.test"
	groupName := acctest.RandomWithPrefix("tpm-group")
	tpmOnePublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmTwoPublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	var tpmGroupID string

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Step 1: Create with member TPM IDs
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					memberTPMIds:    "[vault_identity_tpm.one.tpm_id, vault_identity_tpm.two.tpm_id]",
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						tpmGroupID = value
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "2"),
					resource.TestCheckTypeSetElemAttrPair(resourceName, "member_tpm_ids.*", "vault_identity_tpm.one", "tpm_id"),
					resource.TestCheckTypeSetElemAttrPair(resourceName, "member_tpm_ids.*", "vault_identity_tpm.two", "tpm_id"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 2: Import to verify member_tpm_ids round-trips correctly from Vault
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateIdFunc:                    testAccIdentityTPMGroupImportStateIdFunc(resourceName),
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "tpm_group_id",
			},
			{
				// Step 3: Remove one member
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					memberTPMIds:    "[vault_identity_tpm.one.tpm_id]",
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "1"),
					resource.TestCheckTypeSetElemAttrPair(resourceName, "member_tpm_ids.*", "vault_identity_tpm.one", "tpm_id"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 4: Omitting member_tpm_ids clears all members in Vault
				Config: testAccIdentityTPMGroupConfig(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "0"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
		},
	})
}

// TestAccIdentityTPMGroup_memberTPMNames verifies member_tpm_names field behavior:
// - Creating with member TPM names and verifying they're preserved in state
// - Import ignores member_tpm_names (Vault cannot echo them back — it only stores resolved IDs)
// - Removing one name updates Vault membership
// - Omitting member_tpm_names clears all members in Vault
func TestAccIdentityTPMGroup_memberTPMNames(t *testing.T) {
	resourceName := "vault_identity_tpm_group.test"
	groupName := acctest.RandomWithPrefix("tpm-group")
	tpmOnePublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmTwoPublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmOneName := acctest.RandomWithPrefix("tpm-one")
	tpmTwoName := acctest.RandomWithPrefix("tpm-two")
	var tpmGroupID string

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion223)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Step 1: Create group with two members referenced by name.
				// member_tpm_names are preserved in state; member_tpm_ids should be null.
				Config: testAccIdentityTPMGroupConfigWithTPMNames(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					tpmOneName:      tpmOneName,
					tpmTwoName:      tpmTwoName,
					memberTPMNames:  fmt.Sprintf(`["%s", "%s"]`, tpmOneName, tpmTwoName),
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						tpmGroupID = value
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_names.#", "2"),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmOneName),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmTwoName),
					resource.TestCheckNoResourceAttr(resourceName, "member_tpm_ids.#"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 2: Import. Vault cannot return member_tpm_names so we ignore both
				// representation fields (member_tpm_names and member_tpm_ids) during import
				// verification. After import the state will have member_tpm_ids populated with
				// the IDs Vault resolved from the names.
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateIdFunc:                    testAccIdentityTPMGroupImportStateIdFunc(resourceName),
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "tpm_group_id",
				ImportStateVerifyIgnore:              []string{"member_tpm_names", "member_tpm_ids"},
			},
			{
				// Step 3: Remove one member name. Only tpmOneName remains.
				Config: testAccIdentityTPMGroupConfigWithTPMNames(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					tpmOneName:      tpmOneName,
					tpmTwoName:      tpmTwoName,
					memberTPMNames:  fmt.Sprintf(`["%s"]`, tpmOneName),
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_names.#", "1"),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmOneName),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				// Step 4: Omit member_tpm_names entirely — clears all members in Vault.
				Config: testAccIdentityTPMGroupConfigWithTPMNames(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					tpmOneName:      tpmOneName,
					tpmTwoName:      tpmTwoName,
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrWith(resourceName, "tpm_group_id", func(value string) error {
						if value != tpmGroupID {
							return fmt.Errorf("expected tpm_group_id to remain %q, got %q", tpmGroupID, value)
						}
						return nil
					}),
					resource.TestCheckResourceAttr(resourceName, "member_tpm_ids.#", "0"),
					resource.TestCheckNoResourceAttr(resourceName, "member_tpm_names.#"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
		},
	})
}

// TestAccIdentityTPMGroup_memberTPMNames_deletedMember verifies that when a member TPM
// is deleted out-of-band in Vault, Read gracefully handles the missing TPM (skips it with
// a warning) and refreshes state with only the remaining members.
func TestAccIdentityTPMGroup_memberTPMNames_deletedMember(t *testing.T) {
	resourceName := "vault_identity_tpm_group.test"
	groupName := acctest.RandomWithPrefix("tpm-group")
	tpmOnePublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmTwoPublicKey := testutil.GenerateRSAPublicKeyPEM(t, 2048)
	tpmOneName := acctest.RandomWithPrefix("tpm-one")
	tpmTwoName := acctest.RandomWithPrefix("tpm-two")

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion223)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Step 1: Create group with two members referenced by name.
				Config: testAccIdentityTPMGroupConfigWithTPMNames(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					tpmOneName:      tpmOneName,
					tpmTwoName:      tpmTwoName,
					memberTPMNames:  fmt.Sprintf(`["%s", "%s"]`, tpmOneName, tpmTwoName),
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "member_tpm_names.#", "2"),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmOneName),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmTwoName),
				),
			},
			{
				// Step 2: Delete one member TPM out-of-band directly via the Vault API.
				// A refresh will skip the deleted member gracefully and state will reflect
				// only the remaining member.
				PreConfig: func() {
					client := acctestutil.TestProvider.Meta().(*provider.ProviderMeta).MustGetClient()
					_, err := client.Logical().Delete(fmt.Sprintf("identity/tpm/name/%s", tpmTwoName))
					if err != nil {
						t.Fatalf("failed to delete TPM %q out-of-band: %s", tpmTwoName, err)
					}
				},
				Config: testAccIdentityTPMGroupConfigWithTPMNames(tpmGroupConfigFields{
					name:            groupName,
					tpmOnePublicKey: tpmOnePublicKey,
					tpmTwoPublicKey: tpmTwoPublicKey,
					tpmOneName:      tpmOneName,
					tpmTwoName:      tpmTwoName,
					memberTPMNames:  fmt.Sprintf(`["%s"]`, tpmOneName),
				}),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "member_tpm_names.#", "1"),
					resource.TestCheckTypeSetElemAttr(resourceName, "member_tpm_names.*", tpmOneName),
				),
			},
		},
	})
}

type tpmGroupConfigFields struct {
	name            string
	tpmOnePublicKey string
	tpmTwoPublicKey string
	tpmOneName      string
	tpmTwoName      string
	memberTPMIds    string
	memberTPMNames  string
	metadata        string
}

func testAccIdentityTPMGroupConfig(config tpmGroupConfigFields) string {
	tpmResources := fmt.Sprintf(`
resource "vault_identity_tpm" "one" {
  tpm_ek_public_key = <<EOT
%s
EOT
}

resource "vault_identity_tpm" "two" {
  tpm_ek_public_key = <<EOT
%s
EOT
}

`, config.tpmOnePublicKey, config.tpmTwoPublicKey)

	groupResource := `resource "vault_identity_tpm_group" "test" {
`

	if config.name != "" {
		groupResource += fmt.Sprintf(`  name = "%s"
`, config.name)
	}

	if config.memberTPMIds != "" {
		groupResource += fmt.Sprintf(`  member_tpm_ids = %s
`, config.memberTPMIds)
	}

	if config.memberTPMNames != "" {
		groupResource += fmt.Sprintf(`  member_tpm_names = %s
`, config.memberTPMNames)
	}

	if config.metadata != "" {
		groupResource += fmt.Sprintf(`  metadata = %s
`, config.metadata)
	}

	groupResource += `}`

	return tpmResources + groupResource
}

func testAccIdentityTPMGroupConfigDestroyOnly(tpmOnePublicKey, tpmTwoPublicKey string) string {
	return fmt.Sprintf(`
resource "vault_identity_tpm" "one" {
  tpm_ek_public_key = <<EOT
%s
EOT
}

resource "vault_identity_tpm" "two" {
  tpm_ek_public_key = <<EOT
%s
EOT
}
`, tpmOnePublicKey, tpmTwoPublicKey)
}

// testAccIdentityTPMGroupConfigWithTPMNames renders TPM resources with explicit names so
// member_tpm_names can reference them by known string values rather than resource attribute
// references. (member_tpm_names values must be static strings — Vault resolves them to IDs
// server-side and does not echo them back, so we cannot use attribute references here.)
func testAccIdentityTPMGroupConfigWithTPMNames(config tpmGroupConfigFields) string {
	tpmResources := fmt.Sprintf(`
resource "vault_identity_tpm" "one" {
  name              = "%s"
  tpm_ek_public_key = <<EOT
%s
EOT
}

resource "vault_identity_tpm" "two" {
  name              = "%s"
  tpm_ek_public_key = <<EOT
%s
EOT
}

`, config.tpmOneName, config.tpmOnePublicKey, config.tpmTwoName, config.tpmTwoPublicKey)

	groupResource := `resource "vault_identity_tpm_group" "test" {
	 depends_on = [
	   vault_identity_tpm.one,
	   vault_identity_tpm.two,
	 ]
`

	if config.name != "" {
		groupResource += fmt.Sprintf(`  name = "%s"
`, config.name)
	}

	if config.memberTPMNames != "" {
		groupResource += fmt.Sprintf(`  member_tpm_names = %s
`, config.memberTPMNames)
	}

	if config.metadata != "" {
		groupResource += fmt.Sprintf(`  metadata = %s
`, config.metadata)
	}

	groupResource += `}`

	return tpmResources + groupResource
}

func testAccIdentityTPMGroupImportStateIdFunc(resourceName string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return "", fmt.Errorf("not found: %s", resourceName)
		}
		return rs.Primary.Attributes["tpm_group_id"], nil
	}
}
