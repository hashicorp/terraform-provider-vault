// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys_test

import (
	"fmt"
	"regexp"
	"strconv"
	"testing"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

// oauthActivationFlagHCL returns the HCL block to activate the oauth-resource-server
// flag and a depends_on snippet for the profile resource. Both are empty strings on
// Vault 2.1.0+, where the activation-flags path was removed and the feature is always on.
func oauthActivationFlagHCL() (flagBlock, dependsOn string) {
	if acctestutil.IsAPIVersionGTE(provider.VaultVersion210) {
		return "", ""
	}
	return `
resource "vault_activation_flags" "oauth" {
  feature = "oauth-resource-server"
}
`, `  depends_on = [vault_activation_flags.oauth]
`
}

// TestAccOAuthResourceServerConfigProfile_jwks tests JWKS-based profile
func TestAccOAuthResourceServerConfigProfile_jwks(t *testing.T) {
	acctestutil.TestEntPreCheck(t)
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldIssuerId, "https://example.com"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUseJWKS, "true"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldJWKSURI, "https://example.com/.well-known/jwks.json"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldEnabled, "true"),
					resource.TestCheckResourceAttrSet(resourceName, consts.FieldID),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_pem tests PEM-based profile
func TestAccOAuthResourceServerConfigProfile_pem(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	// Generate a test RSA public key
	publicKeyPEM := `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo
4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh
kd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ
0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg
cKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc
mwIDAQAB
-----END PUBLIC KEY-----`

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_pem(profileName, publicKeyPEM),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldIssuerId, "https://example.com"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUseJWKS, "false"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldPublicKeys+".#", "1"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldPublicKeys+".0.key_id", "key-1"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldEnabled, "true"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_withAudiences tests profile with audiences
func TestAccOAuthResourceServerConfigProfile_withAudiences(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_withAudiences(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldAudiences+".#", "2"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldAudiences+".0", "api.example.com"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldAudiences+".1", "vault.example.com"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_update tests updating profile fields
func TestAccOAuthResourceServerConfigProfile_update(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldEnabled, "true"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUserClaim, "sub"),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwksUpdated(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldEnabled, "false"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUserClaim, "email"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldClockSkewLeeway, "30"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_requiresReplace tests fields that require replacement
func TestAccOAuthResourceServerConfigProfile_requiresReplace(t *testing.T) {
	profileName1 := acctest.RandomWithPrefix("test-profile-1")
	profileName2 := acctest.RandomWithPrefix("test-profile-2")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName1),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName2),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_namespace tests profile in a namespace
func TestAccOAuthResourceServerConfigProfile_namespace(t *testing.T) {
	ns := acctest.RandomWithPrefix("ns")
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_namespace(ns, profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldNamespace, ns),
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
				),
			},
			{
				PreConfig: func() {
					t.Setenv(consts.EnvVarVaultNamespaceImport, ns)
				},
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_algorithms tests custom algorithms
func TestAccOAuthResourceServerConfigProfile_algorithms(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_algorithms(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldSupportedAlgorithms+".#", "2"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldSupportedAlgorithms+".0", "RS256"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldSupportedAlgorithms+".1", "ES256"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_duplicateProfileNameAcrossNamespaces tests that the
// same profile_name can be used in different namespaces (namespace-scoped uniqueness).
// This creates two separate profiles with the same profile_name in different
// namespaces to prove that profile_name uniqueness is scoped to the namespace.
func TestAccOAuthResourceServerConfigProfile_duplicateProfileNameAcrossNamespaces(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	ns1 := acctest.RandomWithPrefix("ns1")
	ns2 := acctest.RandomWithPrefix("ns2")

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion201)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Create two profiles with the same profile_name in different namespaces
				// This should succeed, proving namespace-scoped uniqueness
				Config: testAccOAuthResourceServerConfigProfileConfig_twoNamespaces(ns1, ns2, profileName),
				Check: resource.ComposeTestCheckFunc(
					// Verify first profile exists in ns1
					resource.TestCheckResourceAttr("vault_oauth_resource_server_config_profile.test1", consts.FieldNamespace, ns1),
					resource.TestCheckResourceAttr("vault_oauth_resource_server_config_profile.test1", consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttrSet("vault_oauth_resource_server_config_profile.test1", consts.FieldID),
					// Verify second profile exists in ns2 with the same profile_name
					resource.TestCheckResourceAttr("vault_oauth_resource_server_config_profile.test2", consts.FieldNamespace, ns2),
					resource.TestCheckResourceAttr("vault_oauth_resource_server_config_profile.test2", consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttrSet("vault_oauth_resource_server_config_profile.test2", consts.FieldID),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_rarOptional tests RAR with optional authorization_details
func TestAccOAuthResourceServerConfigProfile_rarOptional(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion203)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_rarOptional(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, "optional_authorization_details", "true"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_rarMandatory tests RAR with mandatory authorization_details (default)
func TestAccOAuthResourceServerConfigProfile_rarMandatory(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion203)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_rarMandatory(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, "optional_authorization_details", "false"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_rarUpdate tests updating RAR setting
func TestAccOAuthResourceServerConfigProfile_rarUpdate(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion203)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				// Start with RAR mandatory (default)
				Config: testAccOAuthResourceServerConfigProfileConfig_rarMandatory(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "optional_authorization_details", "false"),
				),
			},
			{
				// Update to RAR optional
				Config: testAccOAuthResourceServerConfigProfileConfig_rarOptional(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "optional_authorization_details", "true"),
				),
			},
			{
				// Update back to RAR mandatory
				Config: testAccOAuthResourceServerConfigProfileConfig_rarMandatory(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "optional_authorization_details", "false"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_authorizationDetailsClaimDefault tests that
// authorization_details_claim defaults to "authorization_details" when not set.
func TestAccOAuthResourceServerConfigProfile_authorizationDetailsClaimDefault(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldAuthorizationDetailsClaim, "authorization_details"),
					resource.TestCheckResourceAttrSet(resourceName, consts.FieldID),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_authorizationDetailsClaim tests setting a
// custom authorization_details_claim value.
func TestAccOAuthResourceServerConfigProfile_authorizationDetailsClaim(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaim(profileName, "rar_details"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldAuthorizationDetailsClaim, "rar_details"),
					resource.TestCheckResourceAttrSet(resourceName, consts.FieldID),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaim(profileName, "custom_claim"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldAuthorizationDetailsClaim, "custom_claim"),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldAuthorizationDetailsClaim, "authorization_details"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaimUnknown(profileName, "deferred_claim"),
				Check:  resource.TestCheckResourceAttr(resourceName, consts.FieldAuthorizationDetailsClaim, "deferred_claim"),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_claimsConfig tests unique_id_claim and actor_claim fields
func TestAccOAuthResourceServerConfigProfile_claimsConfig(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_claimsConfig(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUniqueIDClaim, "jti"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldActorClaim, "act"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_uniqueIDClaimRequiresReplace tests that
// changing unique_id_claim forces replacement (it is immutable in Vault), and that
// an unrelated update does not trigger a replacement.
func TestAccOAuthResourceServerConfigProfile_uniqueIDClaimRequiresReplace(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_uniqueIDClaim(profileName, "jti", false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUniqueIDClaim, "jti"),
				),
			},
			{
				// Changing unique_id_claim must replace the resource.
				Config: testAccOAuthResourceServerConfigProfileConfig_uniqueIDClaim(profileName, "custom_id", false),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldUniqueIDClaim, "custom_id"),
				),
			},
			{
				// An unrelated change must update in place and keep unique_id_claim.
				Config: testAccOAuthResourceServerConfigProfileConfig_uniqueIDClaim(profileName, "custom_id", true),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldUniqueIDClaim, "custom_id"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldNoDefaultPolicy, "true"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_local tests that the local flag is
// persisted and read back correctly. A local profile is cluster-scoped and
// never replicated to performance secondaries.
func TestAccOAuthResourceServerConfigProfile_local(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_local(profileName, true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "true"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_localDefault tests that the local
// flag defaults to false when not explicitly set.
func TestAccOAuthResourceServerConfigProfile_localDefault(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "false"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_localRequiresReplace tests that
// changing the local flag forces replacement instead of attempting an in-place
// update.
func TestAccOAuthResourceServerConfigProfile_localRequiresReplace(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion220)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_local(profileName, false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "false"),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_local(profileName, true),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionReplace),
					},
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldLocal, "true"),
				),
			},
		},
	})
}

// TestAccOAuthResourceServerConfigProfile_maxTokenValidity tests setting,
// updating, importing, and clearing max_token_validity.
func TestAccOAuthResourceServerConfigProfile_maxTokenValidity(t *testing.T) {
	profileName := acctest.RandomWithPrefix("test-profile")
	resourceName := "vault_oauth_resource_server_config_profile.test"

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccOAuthResourceServerConfigProfilePreCheck(t, provider.VaultVersion230)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      testAccOAuthResourceServerConfigProfileConfig_maxTokenValidity(profileName, -1),
				ExpectError: regexp.MustCompile(`must\s+be\s+at\s+least\s+0`),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_maxTokenValidity(profileName, 900),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldProfileName, profileName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldMaxTokenValidity, "900"),
				),
			},
			{
				Config: testAccOAuthResourceServerConfigProfileConfig_maxTokenValidity(profileName, 3600),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(resourceName, plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.TestCheckResourceAttr(resourceName, consts.FieldMaxTokenValidity, "3600"),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateIdFunc: testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName),
				ImportStateVerify: true,
			},
			{
				// Removing the argument writes 0, which clears the limit in Vault.
				Config: testAccOAuthResourceServerConfigProfileConfig_jwks(profileName),
				Check:  resource.TestCheckResourceAttr(resourceName, consts.FieldMaxTokenValidity, "0"),
			},
		},
	})
}

// Config helper functions

func testAccOAuthResourceServerConfigProfilePreCheck(t *testing.T, minVersion *version.Version) {
	t.Helper()
	acctestutil.TestAccPreCheck(t)
	acctestutil.TestEntPreCheck(t)
	acctestutil.SkipIfAPIVersionLT(t, minVersion)

	meta := acctestutil.TestProvider.Meta().(*provider.ProviderMeta)
	t.Setenv(
		"TF_VAR_vault_test_activate_oauth_resource_server",
		strconv.FormatBool(!meta.IsAPISupported(provider.VaultVersion210)),
	)
}

func testAccOAuthResourceServerConfigProfileConfig_jwks(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_jwksUpdated(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name      = "%s"
  issuer_id         = "https://example.com"
  use_jwks          = true
  jwks_uri          = "https://example.com/.well-known/jwks.json"
  enabled           = false
  user_claim        = "email"
  clock_skew_leeway = 30
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_pem(profileName, publicKeyPEM string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = false

  public_keys {
    key_id = "key-1"
    pem    = <<-EOT
%s
EOT
  }
}
`, flagBlock, dependsOn, profileName, publicKeyPEM)
}

func testAccOAuthResourceServerConfigProfileConfig_withAudiences(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
  audiences    = ["api.example.com", "vault.example.com"]
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_namespace(ns, profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_namespace" "test" {
  path = "%s"
}

resource "vault_oauth_resource_server_config_profile" "test" {
%s  namespace    = vault_namespace.test.path
  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
}
`, flagBlock, ns, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_twoNamespaces(ns1, ns2, profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_namespace" "test1" {
  path = "%s"
}

resource "vault_namespace" "test2" {
  path = "%s"
}

# First profile with profile_name in namespace 1
resource "vault_oauth_resource_server_config_profile" "test1" {
%s  namespace    = vault_namespace.test1.path
  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
}

# Second profile with the same profile_name in namespace 2
# This should succeed because profile_name uniqueness is namespace-scoped
resource "vault_oauth_resource_server_config_profile" "test2" {
%s  namespace    = vault_namespace.test2.path
  profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
}
`, flagBlock, ns1, ns2, dependsOn, profileName, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_algorithms(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name         = "%s"
  issuer_id            = "https://example.com"
  use_jwks             = true
  jwks_uri             = "https://example.com/.well-known/jwks.json"
  supported_algorithms = ["RS256", "ES256"]
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_rarOptional(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name                   = "%s"
  issuer_id                      = "https://example.com"
  use_jwks                       = true
  jwks_uri                       = "https://example.com/.well-known/jwks.json"
  optional_authorization_details = true
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_rarMandatory(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name                   = "%s"
  issuer_id                      = "https://example.com"
  use_jwks                       = true
  jwks_uri                       = "https://example.com/.well-known/jwks.json"
  optional_authorization_details = false
}
`, flagBlock, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaim(profileName, claim string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name                 = %q
  issuer_id                    = "https://example.com"
  use_jwks                     = true
  jwks_uri                     = "https://example.com/.well-known/jwks.json"
  authorization_details_claim  = %q
}
`, flagBlock, dependsOn, profileName, claim)
}

// testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaimUnknown
// returns a profile configuration that sets authorization_details_claim from a
// terraform_data output. The terraform_data resource is new in the step that
// applies this configuration, so the claim is unknown during plan and resolves
// during apply.
//
// It guards against ModifyPlan treating an unknown claim like an omitted one
// and planning the default "authorization_details". If the prior state holds a
// custom claim, Terraform rejects that plan with "Provider produced invalid
// plan". If the prior state holds the default, the apply fails with "Provider
// produced inconsistent final plan" when other attributes also change;
// otherwise, the plan shows no changes, so the apply doesn't write the
// configured claim. Use this configuration in a step after one that sets a
// custom claim, and verify that the resolved claim is written.
func testAccOAuthResourceServerConfigProfileConfig_authorizationDetailsClaimUnknown(profileName, claim string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "terraform_data" "claim" {
  input = %q
}

resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name                = %q
  issuer_id                   = "https://example.com"
  use_jwks                    = true
  jwks_uri                    = "https://example.com/.well-known/jwks.json"
  authorization_details_claim = terraform_data.claim.output
}
`, flagBlock, claim, dependsOn, profileName)
}

func testAccOAuthResourceServerConfigProfileConfig_claimsConfig(profileName string) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name    = "%s"
  issuer_id       = "https://example.com"
  use_jwks        = true
  jwks_uri        = "https://example.com/.well-known/jwks.json"
  unique_id_claim = "jti"
  actor_claim     = "act"
}
`, flagBlock, dependsOn, profileName)
}
func testAccOAuthResourceServerConfigProfileConfig_uniqueIDClaim(profileName, uniqueIDClaim string, noDefaultPolicy bool) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name       = "%s"
  issuer_id          = "https://example.com"
  use_jwks           = true
  jwks_uri           = "https://example.com/.well-known/jwks.json"
  unique_id_claim    = "%s"
  no_default_policy  = %t
}
`, flagBlock, dependsOn, profileName, uniqueIDClaim, noDefaultPolicy)
}

func testAccOAuthResourceServerConfigProfileConfig_local(profileName string, local bool) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s profile_name = "%s"
  issuer_id    = "https://example.com"
  use_jwks     = true
  jwks_uri     = "https://example.com/.well-known/jwks.json"
  local        = %t
}
`, flagBlock, dependsOn, profileName, local)
}

func testAccOAuthResourceServerConfigProfileConfig_maxTokenValidity(profileName string, maxTokenValidity int) string {
	flagBlock, dependsOn := oauthActivationFlagHCL()
	return fmt.Sprintf(`
%s
resource "vault_oauth_resource_server_config_profile" "test" {
%s  profile_name       = "%s"
  issuer_id          = "https://example.com"
  use_jwks           = true
  jwks_uri           = "https://example.com/.well-known/jwks.json"
  max_token_validity = %d
}
`, flagBlock, dependsOn, profileName, maxTokenValidity)
}

func testAccOAuthResourceServerConfigProfileImportStateIdFunc(resourceName string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return "", fmt.Errorf("not found: %s", resourceName)
		}
		return rs.Primary.Attributes[consts.FieldProfileName], nil
	}
}
