// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

const envVarGitHubFakeAddr = "TF_ACC_GITHUB_FAKE_ADDR"

// testAccPreCheckGitHub gates an acceptance test on Vault Enterprise, on the
// github engine being in Vault's plugin catalog and on TF_ACC_GITHUB_FAKE_ADDR
// (a host:port Vault can reach). It returns the started fake GitHub server.
// Acceptance tests bind the same fake port, so none may run in parallel.
func testAccPreCheckGitHub(t *testing.T) *fakeGitHub {
	t.Helper()

	acctestutil.TestEntPreCheck(t)
	addr := testutil.SkipTestEnvUnset(t, envVarGitHubFakeAddr)[0]

	client := acctestutil.TestProvider.Meta().(*provider.ProviderMeta).MustGetClient()
	if _, err := client.Sys().GetPluginWithContext(context.Background(), &api.GetPluginInput{
		Name: "github",
		Type: api.PluginTypeSecrets,
	}); err != nil {
		t.Skip("Vault has no github secrets engine in its plugin catalog")
	}

	return newFakeGitHub(t, addr)
}

// leakNeedles returns the strings whose presence proves secret leaked. A
// multi-line value (a PEM) also matches line by line, because JSON encodes
// its newlines.
func leakNeedles(secret string) []string {
	if secret == "" {
		return nil
	}
	needles := []string{secret}
	if strings.Contains(secret, "\n") {
		for _, line := range strings.Split(secret, "\n") {
			line = strings.TrimSpace(line)
			if len(line) >= 20 && !strings.HasPrefix(line, "-----") {
				needles = append(needles, line)
			}
		}
	}
	return needles
}

// leakedIn reports whether any secret occurs in haystack.
func leakedIn(haystack string, secrets []string) bool {
	for _, s := range secrets {
		for _, n := range leakNeedles(s) {
			if strings.Contains(haystack, n) {
				return true
			}
		}
	}
	return false
}

// checkStateHasNo fails when any secret appears in any attribute of any
// resource in the state. The failure names the label and the attribute key
// only. secrets is a function because tokens exist only after the apply.
func checkStateHasNo(label string, secrets func() []string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		found := secrets()
		for _, m := range s.Modules {
			for addr, rs := range m.Resources {
				if rs.Primary == nil {
					continue
				}
				for key, val := range rs.Primary.Attributes {
					if leakedIn(val, found) {
						return fmt.Errorf("%s found in state attribute %s of %s", label, key, addr)
					}
				}
			}
		}
		return nil
	}
}

type planHasNoCheck struct {
	label   string
	secrets func() []string
}

func (c planHasNoCheck) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	raw, err := json.Marshal(req.Plan)
	if err != nil {
		resp.Error = fmt.Errorf("encoding plan: %w", err)
		return
	}
	if leakedIn(string(raw), c.secrets()) {
		resp.Error = fmt.Errorf("%s found in the plan", c.label)
	}
}

// planHasNo fails when any secret appears anywhere in the plan JSON.
func planHasNo(label string, secrets func() []string) plancheck.PlanCheck {
	return planHasNoCheck{label: label, secrets: secrets}
}

// envVarAppKey carries the App private key into the configuration through an
// ephemeral variable, so the key is in neither the plan nor the state.
const envVarAppKey = "TF_VAR_github_app_key"

func setAppKey(t *testing.T, keyPEM string) {
	t.Helper()
	t.Setenv(envVarAppKey, keyPEM)
}

func testGitHubMountConfig(mount string) string {
	return fmt.Sprintf(`
resource "vault_mount" "test" {
  path = %q
  type = "github"
}
`, mount)
}

// backendCfg renders the mount and vault_github_secret_backend. Zero values
// mean: base_url is the fake's URL, ca_cert is the fake's CA, and
// verify_connection is left to its default.
type backendCfg struct {
	BaseURL     string
	OmitBaseURL bool
	OmitCACert  bool
	Verify      string
	Version     int
	OmitVersion bool
}

func (c backendCfg) render(mount string, f *fakeGitHub) string {
	baseURL := c.BaseURL
	if baseURL == "" {
		baseURL = f.URL()
	}
	baseURLLine := fmt.Sprintf("  base_url       = %q\n", baseURL)
	if c.OmitBaseURL {
		baseURLLine = ""
	}
	var extra strings.Builder
	if !c.OmitCACert {
		fmt.Fprintf(&extra, "  ca_cert = <<-EOT\n%sEOT\n", f.CACertPEM())
	}
	if c.Verify != "" {
		fmt.Fprintf(&extra, "  verify_connection = %s\n", c.Verify)
	}
	if !c.OmitVersion {
		fmt.Fprintf(&extra, "  private_key_wo_version = %d\n", c.Version)
	}

	return testGitHubMountConfig(mount) + fmt.Sprintf(`
variable "github_app_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "vault_github_secret_backend" "test" {
  mount          = vault_mount.test.path
  app_id         = %d
%s  private_key_wo = var.github_app_key
%s}
`, f.AppID(), baseURLLine, extra.String())
}

func testVaultClient() *api.Client {
	return acctestutil.TestProvider.Meta().(*provider.ProviderMeta).MustGetClient()
}

// testCheckConfigGone is a CheckDestroy that requires <mount>/config to be
// absent. A missing mount counts as absent.
func testCheckConfigGone(mount string) resource.TestCheckFunc {
	return testCheckPathGone(mount + "/config")
}

func testCheckPathGone(p string) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		secret, err := testVaultClient().Logical().Read(p)
		if err != nil {
			var respErr *api.ResponseError
			if errors.As(err, &respErr) && (respErr.StatusCode == 404 || respErr.StatusCode == 400) {
				return nil
			}
			return err
		}
		if secret != nil {
			return fmt.Errorf("%s still exists", p)
		}
		return nil
	}
}

// testGitHubRoleConfig renders the backend (verify_connection on, so role
// writes reach the fake) and a role named "tf-role". attrs is spliced into
// the role block.
func testGitHubRoleConfig(mount string, f *fakeGitHub, attrs string) string {
	return backendCfg{Version: 1}.render(mount, f) + fmt.Sprintf(`
resource "vault_github_secret_backend_role" "test" {
  mount           = vault_github_secret_backend.test.mount
  name            = "tf-role"
  installation_id = %d
%s
}
`, f.InstallationID(), attrs)
}

// testCheckVaultRole reads <mount>/role/tf-role and hands its data to check.
func testCheckVaultRole(mount string, check func(data map[string]any) error) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		secret, err := testVaultClient().Logical().Read(mount + "/role/tf-role")
		if err != nil {
			return err
		}
		if secret == nil {
			return fmt.Errorf("%s/role/tf-role does not exist", mount)
		}
		return check(secret.Data)
	}
}

// testCheckAllTokensRevoked requires every token the fake issued to be revoked
// again, which is how role validation cleans up its temporary token.
func testCheckAllTokensRevoked(f *fakeGitHub) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		issued, revoked := f.IssuedTokens(), f.RevokedTokens()
		if len(issued) == 0 || len(issued) != len(revoked) {
			return fmt.Errorf("fake GitHub issued %d tokens and saw %d revoked", len(issued), len(revoked))
		}
		return nil
	}
}

// testCheckVaultConfig reads <mount>/config and hands its data to check.
func testCheckVaultConfig(mount string, check func(data map[string]any) error) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		secret, err := testVaultClient().Logical().Read(mount + "/config")
		if err != nil {
			return err
		}
		if secret == nil {
			return fmt.Errorf("%s/config does not exist", mount)
		}
		return check(secret.Data)
	}
}

func testCheckFakeCalls(f *fakeGitHub, route string, want int) resource.TestCheckFunc {
	return func(_ *terraform.State) error {
		if got := f.Calls(route); got != want {
			return fmt.Errorf("fake GitHub %q calls: got %d, want %d", route, got, want)
		}
		return nil
	}
}
