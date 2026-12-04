// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

func TestAccKMIPSecretScope_remount(t *testing.T) {
	testutil.SkipTestAccEnt(t)

	path := acctest.RandomWithPrefix("tf-test-kmip")
	remountPath := acctest.RandomWithPrefix("tf-test-kmip-updated")
	resourceType := "vault_kmip_secret_scope"
	resourceName := resourceType + ".test"

	lns, closer, err := testutil.GetDynamicTCPListeners("127.0.0.1", 1)
	if err != nil {
		t.Fatal(err)
	}

	if err = closer(); err != nil {
		t.Fatal(err)
	}

	addr1 := lns[0].Addr().String()
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		PreCheck:                 func() { testutil.TestEntPreCheck(t) },
		CheckDestroy:             testCheckMountDestroyed(resourceType, consts.MountTypeKMIP, consts.FieldPath),
		Steps: []resource.TestStep{
			{
				Config: testKMIPSecretScope_initialConfig(path, addr1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldPath, path),
					resource.TestCheckResourceAttr(resourceName, "scope", "test"),
				),
			},
			{
				Config: testKMIPSecretScope_initialConfig(remountPath, addr1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldPath, remountPath),
					resource.TestCheckResourceAttr(resourceName, "scope", "test"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func testKMIPSecretScope_initialConfig(path string, listenAddr string) string {
	return fmt.Sprintf(`
resource "vault_kmip_secret_backend" "kmip" {
  path = "%s"
  listen_addrs = ["%s"]
  description = "test description"
}

resource "vault_kmip_secret_scope" "test" {
    path = vault_kmip_secret_backend.kmip.path
    scope = "test"
}`, path, listenAddr)
}

func TestKmipSecretScopeImportState(t *testing.T) {
	tests := []struct {
		name          string
		id            string
		expectErr     bool
		expectedPath  string
		expectedScope string
	}{
		{
			name:          "multi segment mount path",
			id:            "kmip/org-name/scope/scope-name",
			expectedPath:  "kmip/org-name",
			expectedScope: "scope-name",
		},
		{
			name:          "mount path literally named kmip",
			id:            "kmip/scope/scope-name",
			expectedPath:  "kmip",
			expectedScope: "scope-name",
		},
		{
			name:      "missing mount path",
			id:        "scope/scope-name",
			expectErr: true,
		},
		{
			name:      "missing scope marker",
			id:        "kmip/org-name/scope-name",
			expectErr: true,
		},
		{
			name:      "empty mount path",
			id:        "/scope/scope-name",
			expectErr: true,
		},
		{
			name:      "too few segments",
			id:        "scope",
			expectErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := kmipSecretScopeResource().Data(&terraform.InstanceState{ID: tc.id})

			results, err := kmipSecretScopeImportState(context.Background(), d, nil)
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected an error for ID %q, got none", tc.id)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for ID %q: %s", tc.id, err)
			}
			if len(results) != 1 {
				t.Fatalf("expected 1 result for ID %q, got %d", tc.id, len(results))
			}

			got := results[0]
			if v := got.Get(consts.FieldPath).(string); v != tc.expectedPath {
				t.Errorf("path = %q, want %q", v, tc.expectedPath)
			}
			if v := got.Get(consts.FieldScope).(string); v != tc.expectedScope {
				t.Errorf("scope = %q, want %q", v, tc.expectedScope)
			}
		})
	}
}
