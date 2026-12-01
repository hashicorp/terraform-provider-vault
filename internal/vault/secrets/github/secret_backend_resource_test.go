// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
)

const backendResource = "vault_github_secret_backend.test"

func TestAccGitHubSecretBackend_basic(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	key := fake.AppKeyPEM()
	setAppKey(t, key)
	keys := func() []string { return []string{key} }

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				Config: backendCfg{}.render(mount, fake),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{planHasNo("App private key", keys)},
				},
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(backendResource, consts.FieldMount, mount),
					resource.TestCheckResourceAttr(backendResource, consts.FieldAppID, fmt.Sprint(fake.AppID())),
					resource.TestCheckResourceAttr(backendResource, consts.FieldBaseURL, fake.URL()),
					resource.TestCheckResourceAttr(backendResource, consts.FieldCACert, fake.CACertPEM()),
					resource.TestCheckResourceAttr(backendResource, consts.FieldVerifyConnection, "true"),
					resource.TestCheckNoResourceAttr(backendResource, consts.FieldPrivateKeyWO),
					checkStateHasNo("App private key", keys),
					testCheckFakeCalls(fake, routeApp, 1),
					testCheckVaultConfig(mount, func(data map[string]any) error {
						if len(data) != 3 {
							return fmt.Errorf("config read returned %d keys, want app_id, base_url and ca_cert", len(data))
						}
						for _, k := range []string{consts.FieldAppID, consts.FieldBaseURL, consts.FieldCACert} {
							if _, ok := data[k]; !ok {
								return fmt.Errorf("config read is missing %s", k)
							}
						}
						return nil
					}),
				),
			},
			{
				ResourceName:                         backendResource,
				ImportState:                          true,
				ImportStateId:                        mount,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: consts.FieldMount,
				ImportStateVerifyIgnore: []string{
					consts.FieldPrivateKeyWO, consts.FieldPrivateKeyWOVersion, consts.FieldVerifyConnection,
				},
			},
		},
	})
}

func TestAccGitHubSecretBackend_keyRotation(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	k1, k2, k3 := fake.AppKeyPEM(), fake.NewKeyPEM(), fake.NewKeyPEM()
	setAppKey(t, k1)
	keys := func() []string { return []string{k1, k2, k3} }

	noLeak := resource.ComposeTestCheckFunc(
		resource.TestCheckNoResourceAttr(backendResource, consts.FieldPrivateKeyWO),
		checkStateHasNo("App private key", keys),
	)
	plan := resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{planHasNo("App private key", keys)}}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				Config:           backendCfg{Version: 1}.render(mount, fake),
				ConfigPlanChecks: plan,
				Check:            resource.ComposeTestCheckFunc(noLeak, testCheckFakeCalls(fake, routeApp, 1)),
			},
			{
				// Rotating the key at GitHub, then bumping the version, re-sends it.
				PreConfig: func() {
					fake.SetAppKeyPEM(k2)
					setAppKey(t, k2)
				},
				Config:           backendCfg{Version: 2}.render(mount, fake),
				ConfigPlanChecks: plan,
				Check:            resource.ComposeTestCheckFunc(noLeak, testCheckFakeCalls(fake, routeApp, 2)),
			},
			{
				// A new key value without a version change is not sent.
				PreConfig:        func() { setAppKey(t, k3) },
				Config:           backendCfg{Version: 2}.render(mount, fake),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan(), planHasNo("App private key", keys)}},
				Check:            resource.ComposeTestCheckFunc(noLeak, testCheckFakeCalls(fake, routeApp, 2)),
			},
		},
	})
}

func TestAccGitHubSecretBackend_verifyConnection(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	good, bad := fake.AppKeyPEM(), fake.NewKeyPEM()
	setAppKey(t, good)

	offline := backendCfg{BaseURL: "https://127.0.0.1:1", Verify: "false", Version: 1}
	online := backendCfg{Version: 1}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				// No GitHub call: Terraform can write the config before the network exists.
				Config: offline.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(backendResource, consts.FieldVerifyConnection, "false"),
					resource.TestCheckResourceAttr(backendResource, consts.FieldBaseURL, "https://127.0.0.1:1"),
					testCheckFakeCalls(fake, routeApp, 0),
				),
			},
			{
				// verify_connection is not read back, so a refresh shows no drift.
				Config:   offline.render(mount, fake),
				PlanOnly: true,
			},
			{
				Config: online.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(backendResource, consts.FieldVerifyConnection, "true"),
					testCheckFakeCalls(fake, routeApp, 1),
				),
			},
			{
				PreConfig:   func() { setAppKey(t, bad) },
				Config:      backendCfg{Version: 2}.render(mount, fake),
				ExpectError: regexp.MustCompile(`authentication failed`),
			},
			{
				// The failed check left the stored config in service.
				PreConfig: func() {
					setAppKey(t, good)
					if err := testCheckVaultConfig(mount, func(data map[string]any) error {
						if data[consts.FieldBaseURL] != fake.URL() {
							return fmt.Errorf("base_url changed to %v", data[consts.FieldBaseURL])
						}
						return nil
					})(nil); err != nil {
						t.Fatal(err)
					}
					if secret, err := testVaultClient().Logical().Read(mount + "/config/verify"); err != nil || secret == nil {
						t.Fatalf("config/verify on the stored config: %v, %v", secret, err)
					}
				},
				Config: online.render(mount, fake),
			},
		},
	})
}

func TestAccGitHubSecretBackend_baseURLChange(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())
	moved := fake.URL() + "/api/v3"

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				Config: backendCfg{Version: 1}.render(mount, fake),
			},
			{
				// The version is unchanged: the key is re-sent anyway, so the
				// engine's "key required when base_url changes" rule holds.
				Config: backendCfg{BaseURL: moved, Version: 1}.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(backendResource, consts.FieldBaseURL, moved),
					testCheckVaultConfig(mount, func(data map[string]any) error {
						if data[consts.FieldBaseURL] != moved {
							return fmt.Errorf("base_url: got %v, want %s", data[consts.FieldBaseURL], moved)
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestAccGitHubSecretBackend_baseURLRemoval(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				Config: backendCfg{Verify: "false", Version: 1}.render(mount, fake),
				Check:  resource.TestCheckResourceAttr(backendResource, consts.FieldBaseURL, fake.URL()),
			},
			{
				// Removing base_url reverts it to the documented default.
				Config: backendCfg{OmitBaseURL: true, Verify: "false", Version: 1}.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(backendResource, consts.FieldBaseURL, "https://api.github.com"),
					testCheckVaultConfig(mount, func(data map[string]any) error {
						if data[consts.FieldBaseURL] != "https://api.github.com" {
							return fmt.Errorf("base_url: got %v", data[consts.FieldBaseURL])
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestAccGitHubSecretBackend_createOverExistingConfig(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				// Mount only; the config is written out of band with a ca_cert
				// that the Terraform configuration does not carry.
				Config: testGitHubMountConfig(mount),
				Check: func(_ *terraform.State) error {
					_, err := testVaultClient().Logical().Write(mount+"/config", map[string]any{
						"app_id":            fake.AppID(),
						"private_key":       fake.AppKeyPEM(),
						"base_url":          fake.URL(),
						"ca_cert":           fake.CACertPEM(),
						"verify_connection": false,
					})
					return err
				},
			},
			{
				Config: backendCfg{OmitCACert: true, Verify: "false", Version: 1}.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr(backendResource, consts.FieldCACert),
					testCheckVaultConfig(mount, func(data map[string]any) error {
						if v, _ := data[consts.FieldCACert].(string); v != "" {
							return fmt.Errorf("the stale ca_cert survived the create")
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestAccGitHubSecretBackend_caCertRemoval(t *testing.T) {
	fake := testAccPreCheckGitHub(t)
	mount := acctest.RandomWithPrefix("tf-test-github")
	setAppKey(t, fake.AppKeyPEM())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctestutil.TestEntPreCheck(t) },
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		CheckDestroy:             testCheckConfigGone(mount),
		Steps: []resource.TestStep{
			{
				Config: backendCfg{Verify: "false", Version: 1}.render(mount, fake),
				Check:  resource.TestCheckResourceAttr(backendResource, consts.FieldCACert, fake.CACertPEM()),
			},
			{
				Config: backendCfg{OmitCACert: true, Verify: "false", Version: 1}.render(mount, fake),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckNoResourceAttr(backendResource, consts.FieldCACert),
					testCheckVaultConfig(mount, func(data map[string]any) error {
						if v, _ := data[consts.FieldCACert].(string); v != "" {
							return fmt.Errorf("ca_cert still set in Vault")
						}
						return nil
					}),
				),
			},
		},
	})
}
