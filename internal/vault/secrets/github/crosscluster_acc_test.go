// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

const (
	envVarGitHubSecondaryAddr  = "TF_ACC_GITHUB_SECONDARY_ADDR"
	envVarGitHubSecondaryToken = "TF_ACC_GITHUB_SECONDARY_TOKEN"
)

// proxiedProvider points the provider at addr with a placeholder token: the
// switching proxy replaces the token for each cluster.
func proxiedProvider(addr string) string {
	return fmt.Sprintf(`
provider "vault" {
  address          = %q
  token            = "replaced-by-the-proxy"
  skip_child_token = true
}
`, addr)
}

// TestAccGitHubAccessToken_closeNonIssuingCluster verifies that Close
// invalidates the token at GitHub when the provider's address reaches a
// cluster other than the one that issued it, in both directions (TC-TF-005,
// AC-8.4).
//
// It needs an Enterprise performance replication pair built from the feature
// branch, with VAULT_ADDR and VAULT_TOKEN naming the primary and
// TF_ACC_GITHUB_SECONDARY_ADDR and TF_ACC_GITHUB_SECONDARY_TOKEN naming the
// secondary, the provider's fake GitHub server reachable from both clusters
// (TF_ACC_GITHUB_FAKE_ADDR) and Terraform 1.11 or later. A switching proxy
// sends Open's creds read to the issuing cluster and everything up to the end of
// the Close to the other cluster, because Terraform uses one provider address
// for both. The proxy sets each cluster's own token, since service tokens are
// cluster-local.
func TestAccGitHubAccessToken_closeNonIssuingCluster(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	secondary := testutil.SkipTestEnvUnset(t, envVarGitHubSecondaryAddr, envVarGitHubSecondaryToken)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	primaryClient := testVaultClient()
	cfg := api.DefaultConfig()
	cfg.Address = secondary[0]
	secondaryClient, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("secondary client: %v", err)
	}
	secondaryClient.SetToken(secondary[1])

	upstream := func(name string, c *api.Client) proxyUpstream {
		target, err := url.Parse(c.Address())
		if err != nil {
			t.Fatalf("%s address: %v", name, err)
		}
		return proxyUpstream{name: name, target: target, token: c.Token()}
	}
	primary, sec := upstream("primary", primaryClient), upstream("secondary", secondaryClient)
	transport := api.DefaultConfig().HttpClient.Transport
	toPrimary := newSwitchingProxy(t, sec, primary, mount, transport)
	toSecondary := newSwitchingProxy(t, primary, sec, mount, transport)

	t.Cleanup(func() {
		_ = secondaryClient.Sys().RevokePrefix(mount + "/creds/tf-role")
		_ = primaryClient.Sys().RevokePrefix(mount + "/creds/tf-role")
	})

	issuedBefore, revokesBefore := 0, 0
	secrets := func() []string { return append(fake.IssuedTokens(), mount+"/creds/") }

	checkRun := func(p *switchingProxy, issuing, other string) resource.TestCheckFunc {
		return func(_ *terraform.State) error {
			var opens, revokes, leaseRevokes int
			for _, rec := range p.Records() {
				switch {
				case rec.Method == http.MethodGet && rec.Path == "/v1/"+mount+"/creds/tf-role":
					opens++
					if rec.Upstream != issuing {
						return fmt.Errorf("Open's creds read reached %s, want %s", rec.Upstream, issuing)
					}
				case rec.Method == http.MethodPut && rec.Path == "/v1/"+mount+"/revoke":
					revokes++
					if rec.Upstream != other {
						return fmt.Errorf("Close's revoke reached %s, want %s", rec.Upstream, other)
					}
				case rec.Method == http.MethodPut && rec.Path == "/v1/sys/leases/revoke":
					leaseRevokes++
					if rec.Upstream != other {
						return fmt.Errorf("Close's lease revoke reached %s, want %s", rec.Upstream, other)
					}
				}
			}
			if opens == 0 || revokes != opens || leaseRevokes != opens {
				return fmt.Errorf("proxied %d opens, %d token revokes and %d lease revokes, want equal non-zero counts", opens, revokes, leaseRevokes)
			}

			minted := fake.IssuedTokens()[issuedBefore:]
			if len(minted) != opens {
				return fmt.Errorf("fake GitHub issued %d tokens for %d opens", len(minted), opens)
			}
			// Only the token revoke reaches GitHub: the lease belongs to the
			// issuing cluster, so the other cluster never calls GitHub for it.
			if got := fake.Calls(routeRevoke) - revokesBefore; got != len(minted) {
				return fmt.Errorf("GitHub saw %d revokes for %d tokens, want one each", got, len(minted))
			}
			for _, tok := range minted {
				for name, c := range map[string]*api.Client{"primary": primaryClient, "secondary": secondaryClient} {
					resp, err := c.Logical().Write(mount+"/revoke", map[string]any{"token": tok})
					if err != nil {
						return fmt.Errorf("revoking a closed token again through the %s failed: %v", name, redactToken(err.Error(), tok))
					}
					if resp == nil || resp.Data["status"] != "already_invalid" {
						return fmt.Errorf("the closed token was still valid at GitHub when revoked again through the %s", name)
					}
				}
			}
			issuedBefore, revokesBefore = len(fake.IssuedTokens()), fake.Calls(routeRevoke)
			return nil
		}
	}

	roleVisibleOnSecondary := func(_ *terraform.State) error {
		deadline := time.Now().Add(60 * time.Second)
		for {
			secret, err := secondaryClient.Logical().Read(mount + "/role/tf-role")
			if err == nil && secret != nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the role did not replicate to the secondary within 60s")
			}
			time.Sleep(time.Second)
		}
		issuedBefore, revokesBefore = len(fake.IssuedTokens()), fake.Calls(routeRevoke)
		return nil
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		ProtoV6ProviderFactories: echoFactories(),
		CheckDestroy:             testCheckPathGone(mount + "/role/tf-role"),
		Steps: []resource.TestStep{
			{
				Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs),
				Check:  roleVisibleOnSecondary,
			},
			{
				// Open on the secondary, Close through the primary.
				Config: proxiedProvider(toPrimary.URL()) + testGitHubTokenConfig(mount, fake, echoResource),
				Check: resource.ComposeTestCheckFunc(
					checkRun(toPrimary, "secondary", "primary"),
					checkStateHasNo("GitHub token or lease prefix", secrets),
				),
			},
			{
				// Open on the primary, Close through the secondary.
				Config: proxiedProvider(toSecondary.URL()) + testGitHubTokenConfig(mount, fake, echoResource),
				Check: resource.ComposeTestCheckFunc(
					checkRun(toSecondary, "primary", "secondary"),
					checkStateHasNo("GitHub token or lease prefix", secrets),
				),
			},
			{Config: testGitHubRoleConfig(mount, fake, tokenRoleAttrs)},
		},
	})
}

const echoResource = `
provider "echo" {
  data = ephemeral.vault_github_access_token.t.mount
}

resource "echo" "test" {}
`

// redactToken removes tok from msg.
func redactToken(msg, tok string) string {
	if tok == "" {
		return msg
	}
	return strings.ReplaceAll(msg, tok, "[redacted]")
}
