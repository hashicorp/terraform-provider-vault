// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

const tokenRoleAttrs = `
  repositories = ["repo-a"]
  permissions  = { contents = "read" }
`

const tokenEphemeral = `
ephemeral "vault_github_access_token" "t" {
  mount    = vault_mount.test.path
  role     = vault_github_secret_backend_role.test.name
  mount_id = vault_mount.test.id
}
`

func testGitHubTokenConfig(mount string, f *fakeGitHub, extra string) string {
	return testGitHubRoleConfig(mount, f, tokenRoleAttrs) + tokenEphemeral + extra
}

func echoFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"echo": echoprovider.NewProviderServer(),
	}
}

// leaseKeys lists the leases Vault holds for the role.
func leaseKeys(mount string) ([]string, error) {
	secret, err := testVaultClient().Logical().List("sys/leases/lookup/" + mount + "/creds/tf-role/")
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, nil
	}
	return vaultStrings(secret.Data["keys"]), nil
}

// testCheckLastMintScope requires the last mint request to carry exactly the
// role's scope: creds reads take no overrides.
func testCheckLastMintScope(f *fakeGitHub, repos []string, perms map[string]string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		mints := f.MintRequests()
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
		if !reflect.DeepEqual(req.Repositories, repos) || len(req.RepositoryIDs) != 0 || !reflect.DeepEqual(req.Permissions, perms) {
			return fmt.Errorf("last mint %s is not the role's scope", mints[len(mints)-1])
		}
		return nil
	}
}

func TestAccGitHubAccessToken_basic(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	echo := `
provider "echo" {
  data = {
    mount                = ephemeral.vault_github_access_token.t.mount
    role                 = ephemeral.vault_github_access_token.t.role
    token                = ephemeral.vault_github_access_token.t.token
    expires_at           = ephemeral.vault_github_access_token.t.expires_at
    hashed_token         = ephemeral.vault_github_access_token.t.hashed_token
    repositories         = ephemeral.vault_github_access_token.t.repositories
    permissions          = ephemeral.vault_github_access_token.t.permissions
    rate_limit_remaining = ephemeral.vault_github_access_token.t.rate_limit_remaining
    rate_limit_reset     = ephemeral.vault_github_access_token.t.rate_limit_reset
    lease_id             = ephemeral.vault_github_access_token.t.lease_id
    lease_duration       = ephemeral.vault_github_access_token.t.lease_duration
    lease_renewable      = ephemeral.vault_github_access_token.t.lease_renewable
  }
}

resource "echo" "test" {}
`
	data := func(key string) tfjsonpath.Path { return tfjsonpath.New("data").AtMapKey(key) }

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		ProtoV6ProviderFactories: echoFactories(),
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				Config: testGitHubTokenConfig(mount, fake, echo),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("echo.test", data("mount"), knownvalue.StringExact(mount)),
					statecheck.ExpectKnownValue("echo.test", data("role"), knownvalue.StringExact("tf-role")),
					statecheck.ExpectKnownValue("echo.test", data("token"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("echo.test", data("expires_at"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("echo.test", data("hashed_token"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("echo.test", data("lease_id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("echo.test", data("lease_duration"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("echo.test", data("lease_renewable"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue("echo.test", data("repositories"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("repo-a")})),
					statecheck.ExpectKnownValue("echo.test", data("permissions"),
						knownvalue.MapExact(map[string]knownvalue.Check{"contents": knownvalue.StringExact("read")})),
					statecheck.ExpectKnownValue("echo.test", data("rate_limit_remaining"), knownvalue.Int64Exact(4999)),
					statecheck.ExpectKnownValue("echo.test", data("rate_limit_reset"), knownvalue.NotNull()),
				},
				Check: testCheckLastMintScope(fake, []string{"repo-a"}, map[string]string{"contents": "read"}),
			},
			// Terraform re-opens ephemeral resources on destroy, after the engine
			// config is gone, which would leave a lease Vault cannot revoke.
			{Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs)},
		},
	})
}

func TestAccGitHubAccessToken_notInState(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	kvMount := acctest.RandomWithPrefix("tf-test-kv")
	setAppKey(t, fake.AppKeyPEM())

	// The token leaves the ephemeral resource only through a write-only
	// attribute, so it never reaches state or plan.
	extra := fmt.Sprintf(`
resource "vault_mount" "kv" {
  path = %q
  type = "kv-v2"
}

resource "vault_kv_secret_v2" "holder" {
  mount                = vault_mount.kv.path
  name                 = "holder"
  data_json_wo         = jsonencode({ token = ephemeral.vault_github_access_token.t.token })
  data_json_wo_version = 1
}
`, kvMount)

	secrets := func() []string {
		return append(fake.IssuedTokens(), mount+"/creds/")
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				Config: testGitHubTokenConfig(mount, fake, extra),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{planHasNo("GitHub token or lease prefix", secrets)},
				},
				Check: resource.ComposeTestCheckFunc(
					checkStateHasNo("GitHub token or lease prefix", secrets),
					func(_ *terraform.State) error {
						secret, err := testVaultClient().KVv2(kvMount).Get(context.Background(), "holder")
						if err != nil {
							return err
						}
						stored, _ := secret.Data["token"].(string)
						for _, issued := range fake.IssuedTokens() {
							if stored == issued {
								return nil
							}
						}
						return fmt.Errorf("the KV secret does not hold a token issued by the fake")
					},
				),
			},
			{
				// By now tokens exist, and the plan re-opens the ephemeral resource:
				// the plan, not only the state, must be free of them.
				Config: testGitHubTokenConfig(mount, fake, extra),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
						planHasNo("GitHub token or lease prefix", secrets),
					},
				},
			},
		},
	})
}

func TestAccGitHubAccessToken_close(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	issuedBefore, revokeCallsBefore := 0, 0

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		ProtoV6ProviderFactories: echoFactories(),
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				// Backend and role first, so the tokens minted by role validation
				// are told apart from those minted through creds.
				Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs),
				Check: func(_ *terraform.State) error {
					issuedBefore = len(fake.IssuedTokens())
					revokeCallsBefore = fake.Calls(routeRevoke)
					return nil
				},
			},
			{
				Config: testGitHubTokenConfig(mount, fake, `
provider "echo" {
  data = ephemeral.vault_github_access_token.t.mount
}

resource "echo" "test" {}
`),
				Check: resource.ComposeTestCheckFunc(
					// Every token, validation tokens included, is invalidated at GitHub.
					testCheckAllTokensRevoked(fake),
					func(_ *terraform.State) error {
						keys, err := leaseKeys(mount)
						if err != nil {
							return err
						}
						if len(keys) != 0 {
							return fmt.Errorf("%d leases remain after Close", len(keys))
						}
						return nil
					},
					// The lease callback also revokes at GitHub, so "revoked" alone does
					// not prove the write to <mount>/revoke. When both run, GitHub sees two
					// revokes per creds token: the write accepts the token (204) and the
					// lease callback then finds it already invalid (401).
					func(_ *terraform.State) error {
						minted := len(fake.IssuedTokens()) - issuedBefore
						if minted == 0 {
							return fmt.Errorf("no token was minted through creds")
						}
						if got, want := fake.Calls(routeRevoke)-revokeCallsBefore, 2*minted; got != want {
							return fmt.Errorf("GitHub saw %d revokes for %d creds tokens, want %d: Close must use revoke and then the lease", got, minted, want)
						}
						return nil
					},
				),
			},
			{Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs)},
		},
	})
}

func TestAccGitHubAccessToken_closeWarnings(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	echo := `
provider "echo" {
  data = ephemeral.vault_github_access_token.t.mount
}

resource "echo" "test" {}
`
	t.Cleanup(func() {
		fake.SetRevokeStatus(0)
		_ = testVaultClient().Sys().RevokePrefix(mount + "/creds/tf-role")
	})

	issuedBefore := 0

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		ProtoV6ProviderFactories: echoFactories(),
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				// The backend and role are created while GitHub still revokes normally.
				Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs),
				Check: func(_ *terraform.State) error {
					issuedBefore = len(fake.IssuedTokens())
					return nil
				},
			},
			{
				// Both Close calls fail, yet the apply succeeds: failures are warnings.
				PreConfig: func() { fake.SetRevokeStatus(500) },
				Config:    testGitHubTokenConfig(mount, fake, echo),
				Check: func(_ *terraform.State) error {
					revoked := map[string]bool{}
					for _, tok := range fake.RevokedTokens() {
						revoked[tok] = true
					}
					minted := fake.IssuedTokens()[issuedBefore:]
					if len(minted) == 0 {
						return fmt.Errorf("no token was minted through creds")
					}
					for _, tok := range minted {
						if revoked[tok] {
							return fmt.Errorf("a creds token was revoked although GitHub failed every revoke")
						}
					}
					keys, err := leaseKeys(mount)
					if err != nil {
						return err
					}
					if len(keys) == 0 {
						return fmt.Errorf("the lease is gone although its revoke failed")
					}
					return nil
				},
			},
			{
				// Clear the failure and the leftover leases so the mount can be destroyed.
				PreConfig: func() {
					fake.SetRevokeStatus(0)
					if err := testVaultClient().Sys().RevokePrefix(mount + "/creds/tf-role"); err != nil && !strings.Contains(err.Error(), "404") {
						t.Fatal(err)
					}
				},
				Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs),
			},
		},
	})
}
