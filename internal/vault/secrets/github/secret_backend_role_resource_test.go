// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

const roleResource = "vault_github_secret_backend_role.test"

// vaultStrings flattens a Vault list value into strings.
func vaultStrings(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, e := range list {
		out = append(out, fmt.Sprint(e))
	}
	return out
}

func TestAccGitHubSecretBackendRole_lifecycle(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	checkRole := func(repos, ids []string, perms map[string]any, ttl int64) resource.TestCheckFunc {
		return testCheckVaultRole(mount, func(data map[string]any) error {
			if got := vaultStrings(data[consts.FieldRepositories]); !reflect.DeepEqual(got, repos) {
				return fmt.Errorf("repositories: got %v, want %v", got, repos)
			}
			if got := vaultStrings(data[consts.FieldRepositoryIDs]); !reflect.DeepEqual(got, ids) {
				return fmt.Errorf("repository_ids: got %v, want %v", got, ids)
			}
			if got := data[consts.FieldPermissions]; !reflect.DeepEqual(got, perms) {
				return fmt.Errorf("permissions: got %v, want %v", got, perms)
			}
			if got, _ := data[consts.FieldTTL].(json.Number); got.String() != fmt.Sprint(ttl) {
				return fmt.Errorf("ttl: got %v, want %d", data[consts.FieldTTL], ttl)
			}
			return nil
		})
	}

	// The last mint request is the role validation: its scope must be the
	// role's, exactly.
	checkLastMint := func(repos, ids []string, perms map[string]string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			mints := fake.MintRequests()
			if len(mints) == 0 {
				return fmt.Errorf("no mint request reached the fake")
			}
			var req struct {
				Repositories  []string          `json:"repositories"`
				RepositoryIDs []int64           `json:"repository_ids"`
				Permissions   map[string]string `json:"permissions"`
			}
			if err := json.Unmarshal([]byte(mints[len(mints)-1]), &req); err != nil {
				return err
			}
			gotIDs := []string{}
			for _, id := range req.RepositoryIDs {
				gotIDs = append(gotIDs, fmt.Sprint(id))
			}
			if len(req.Repositories) != len(repos) || (len(repos) > 0 && !reflect.DeepEqual(req.Repositories, repos)) ||
				!reflect.DeepEqual(gotIDs, ids) || !reflect.DeepEqual(req.Permissions, perms) {
				return fmt.Errorf("last mint scope %s does not match the role", mints[len(mints)-1])
			}
			return nil
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				Config: testGitHubRoleConfig(mount, fake, `
  repositories = ["repo-a"]
  permissions  = { contents = "read" }
`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(roleResource, consts.FieldName, "tf-role"),
					resource.TestCheckResourceAttr(roleResource, consts.FieldInstallationID, fmt.Sprint(fake.InstallationID())),
					resource.TestCheckResourceAttr(roleResource, "repositories.#", "1"),
					resource.TestCheckResourceAttr(roleResource, "repositories.0", "repo-a"),
					resource.TestCheckResourceAttr(roleResource, "permissions.contents", "read"),
					resource.TestCheckResourceAttr(roleResource, consts.FieldTTL, "0"),
					checkRole([]string{"repo-a"}, []string{}, map[string]any{"contents": "read"}, 0),
					checkLastMint([]string{"repo-a"}, []string{}, map[string]string{"contents": "read"}),
					testCheckAllTokensRevoked(fake),
				),
			},
			{
				Config: testGitHubRoleConfig(mount, fake, `
  repositories   = ["repo-a"]
  repository_ids = [12345]
  permissions    = { contents = "write" }
  ttl            = 600
`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(roleResource, "repository_ids.0", "12345"),
					resource.TestCheckResourceAttr(roleResource, "permissions.contents", "write"),
					resource.TestCheckResourceAttr(roleResource, consts.FieldTTL, "600"),
					checkRole([]string{"repo-a"}, []string{"12345"}, map[string]any{"contents": "write"}, 600),
					checkLastMint([]string{"repo-a"}, []string{"12345"}, map[string]string{"contents": "write"}),
					testCheckAllTokensRevoked(fake),
				),
			},
			{
				// Removing an attribute clears it in Vault: the full role is sent.
				Config: testGitHubRoleConfig(mount, fake, `
  repository_ids = [12345]
  permissions    = { contents = "write" }
`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr(roleResource, "repositories.#"),
					resource.TestCheckResourceAttr(roleResource, consts.FieldTTL, "0"),
					checkRole([]string{}, []string{"12345"}, map[string]any{"contents": "write"}, 0),
					testCheckAllTokensRevoked(fake),
				),
			},
			{
				ResourceName:                         roleResource,
				ImportState:                          true,
				ImportStateIdFunc:                    func(*terraform.State) (string, error) { return mount + "/role/tf-role", nil },
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: consts.FieldName,
			},
		},
	})
}

func TestAccGitHubSecretBackendRole_invalidPermission(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				Config: testGitHubRoleConfig(mount, fake, `
  repositories = ["repo-a"]
  permissions  = { contents = "maintain" }
`),
				ExpectError: regexp.MustCompile(`has level "maintain"`),
			},
			{
				// The failed apply left no role behind.
				Config: backendCfg{Version: 1}.render(mount, fake),
				Check: func(_ *terraform.State) error {
					secret, err := testVaultClient().Logical().Read(mount + "/role/tf-role")
					if err != nil || secret != nil {
						return fmt.Errorf("role exists after a failed create: %v, %v", secret, err)
					}
					return nil
				},
			},
		},
	})
}
