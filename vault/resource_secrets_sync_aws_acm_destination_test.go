// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	terraformtesting "github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	syncutil "github.com/hashicorp/terraform-provider-vault/internal/sync"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

const (
	defaultAwsAcmCertificateNameTemplate = "vault/{{ .MountAccessor }}/{{ .CommonName }}"
	updatedAwsAcmCertificateNameTemplate = "vault-{{ .MountAccessor }}-{{ .CommonName }}"

	// envAWSACMVaultEnvCreds makes the ACM tests omit access_key_id and
	// secret_access_key, so that Vault uses the AWS credentials from its own
	// environment. Use it with temporary credentials: the aws-acm destination
	// does not accept a session token.
	envAWSACMVaultEnvCreds = "TEST_AWS_ACM_USE_VAULT_ENV_CREDS"
	envAWSACMRoleARN       = "TEST_AWS_ACM_ROLE_ARN"
	envAWSACMExternalID    = "TEST_AWS_ACM_EXTERNAL_ID"
	// envAWSACMPKIAssociations enables the tests that need a Vault server with the PKI association
	// API and the check that refuses to delete a destination with PKI associations.
	envAWSACMPKIAssociations = "TEST_AWS_ACM_PKI_ASSOCIATIONS"
)

type awsACMTestCreds struct {
	accessKey string
	secretKey string
}

func getTestAWSACMCreds(t *testing.T) awsACMTestCreds {
	t.Helper()
	if os.Getenv(envAWSACMVaultEnvCreds) != "" {
		return awsACMTestCreds{}
	}
	accessKey, secretKey := testutil.GetTestAWSCreds(t)
	return awsACMTestCreds{accessKey: accessKey, secretKey: secretKey}
}

func (c awsACMTestCreds) hcl() string {
	if c.accessKey == "" {
		return ""
	}
	return fmt.Sprintf("  access_key_id     = %q\n  secret_access_key = %q\n", c.accessKey, c.secretKey)
}

func (c awsACMTestCreds) check(resourceName string) resource.TestCheckFunc {
	if c.accessKey == "" {
		return resource.ComposeTestCheckFunc(
			resource.TestCheckNoResourceAttr(resourceName, fieldAccessKeyID),
			resource.TestCheckNoResourceAttr(resourceName, fieldSecretAccessKey),
		)
	}
	return resource.ComposeTestCheckFunc(
		resource.TestCheckResourceAttr(resourceName, fieldAccessKeyID, c.accessKey),
		resource.TestCheckResourceAttr(resourceName, fieldSecretAccessKey, c.secretKey),
	)
}

func TestAWSACMSecretsSyncDestination_schema(t *testing.T) {
	r := awsAcmSecretsSyncDestinationResource()
	if err := r.InternalValidate(nil, true); err != nil {
		t.Fatalf("schema failed internal validation: %s", err)
	}

	for _, field := range []string{consts.FieldGranularity, consts.FieldSecretNameTemplate, consts.FieldKmsKeyID, consts.FieldReplicaRegions} {
		if _, ok := r.Schema[field]; ok {
			t.Errorf("field %q is not supported by aws-acm destinations and must not be in the schema", field)
		}
	}

	if !r.Schema[consts.FieldName].ForceNew {
		t.Errorf("field %q must be ForceNew", consts.FieldName)
	}

	// Vault does not return the region it resolves when region is omitted, so removing it from
	// the config must keep the current value. Region changes are handled by CustomizeDiff.
	if region := r.Schema[consts.FieldRegion]; !region.Computed || !region.Optional {
		t.Errorf("field %q must be optional and computed", consts.FieldRegion)
	}

	deliveryMode := r.Schema[consts.FieldDeliveryMode]
	if !deliveryMode.Required {
		t.Errorf("field %q must be required", consts.FieldDeliveryMode)
	}

	tests := map[string]bool{
		"full_bundle": false,
		"cert_only":   true,
		"FULL_BUNDLE": true,
		"":            true,
	}
	for value, wantErr := range tests {
		_, errs := deliveryMode.ValidateFunc(value, consts.FieldDeliveryMode)
		if gotErr := len(errs) > 0; gotErr != wantErr {
			t.Errorf("delivery_mode %q: expected error=%t, got errors=%v", value, wantErr, errs)
		}
	}
}

func TestAWSACMSecretsSyncDestination(t *testing.T) {
	destName := acctest.RandomWithPrefix("tf-sync-dest-aws-acm")
	resourceName := "vault_secrets_sync_aws_acm_destination.test"
	creds := getTestAWSACMCreds(t)
	region := testutil.GetTestAWSRegion(t)

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		CheckDestroy:             testAWSACMSecretsSyncDestinationDestroyed,
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testAWSACMSecretsSyncDestinationConfig_initial(creds, region, destName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldName, destName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldType, awsAcmSyncType),
					resource.TestCheckResourceAttr(resourceName, consts.FieldRegion, region),
					resource.TestCheckResourceAttr(resourceName, consts.FieldDeliveryMode, awsAcmDeliveryModeFullBundle),
					resource.TestCheckResourceAttr(resourceName, consts.FieldCertificateNameTemplate, defaultAwsAcmCertificateNameTemplate),
					testCheckCustomTags(resourceName, map[string]string{"foo": "bar"}),
					creds.check(resourceName),
				),
			},
			{
				Config: testAWSACMSecretsSyncDestinationConfig_updated(creds, region, destName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldName, destName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldType, awsAcmSyncType),
					resource.TestCheckResourceAttr(resourceName, consts.FieldRegion, region),
					resource.TestCheckResourceAttr(resourceName, consts.FieldDeliveryMode, awsAcmDeliveryModeFullBundle),
					resource.TestCheckResourceAttr(resourceName, consts.FieldCertificateNameTemplate, updatedAwsAcmCertificateNameTemplate),
					testCheckCustomTags(resourceName, map[string]string{"foo": "bar", "baz": "bux"}),
					resource.TestCheckResourceAttr(resourceName, "allowed_ipv4_addresses.#", "1"),
					resource.TestCheckTypeSetElemAttr(resourceName, "allowed_ipv4_addresses.*", "0.0.0.0/0"),
					resource.TestCheckResourceAttr(resourceName, "allowed_ports.#", "1"),
					resource.TestCheckTypeSetElemAttr(resourceName, "allowed_ports.*", "443"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldDisableStrictNetworking, "true"),
					creds.check(resourceName),
				),
			},
			{
				// Vault replaces the full tag set on update, so removed tags must not come back.
				Config: testAWSACMSecretsSyncDestinationConfig_tagsRemoved(creds, region, destName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldCertificateNameTemplate, updatedAwsAcmCertificateNameTemplate),
					testCheckCustomTags(resourceName, nil),
				),
			},
			{
				// Vault replaces the whole config on write, so removed networking settings must be
				// cleared in Vault and in state.
				Config: testAWSACMSecretsSyncDestinationConfig_networkingRemoved(creds, region, destName),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "allowed_ipv4_addresses.#", "0"),
					resource.TestCheckResourceAttr(resourceName, "allowed_ports.#", "0"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldDisableStrictNetworking, "false"),
				),
			},
			testutil.GetImportTestStep(resourceName, false, nil,
				fieldAccessKeyID,
				fieldSecretAccessKey,
				consts.FieldDisableStrictNetworking, // Vault API doesn't return false when not set
			),
		},
	})
}

// TestAWSACMSecretsSyncDestination_destroyWithPKIAssociation verifies that Vault refuses a plain
// destroy of a destination that still has a PKI association, as documented for the resource, and
// that the destination can be removed once the association is dropped with force_delete.
//
// The delete check is a Vault change that is not part of every 2.3.0 server: without it a plain
// delete succeeds and this test fails. It is skipped unless TEST_AWS_ACM_PKI_ASSOCIATIONS is set,
// and the gate should be replaced by a version check once the change is released.
func TestAWSACMSecretsSyncDestination_destroyWithPKIAssociation(t *testing.T) {
	testutil.SkipTestEnvUnset(t, envAWSACMPKIAssociations)
	destName := acctest.RandomWithPrefix("tf-sync-dest-aws-acm-assoc")
	pkiMount := acctest.RandomWithPrefix("tf-acm-pki")
	roleName := "tf-acm-role"
	resourceName := "vault_secrets_sync_aws_acm_destination.test"
	creds := getTestAWSACMCreds(t)
	region := testutil.GetTestAWSRegion(t)
	destPath := syncutil.SecretsSyncDestinationPath(destName, awsAcmSyncType)

	// The association needs a PKI role to issue from.
	createAssociation := func() {
		client := testProvider.Meta().(*provider.ProviderMeta).MustGetClient()
		if err := client.Sys().Mount(pkiMount, &api.MountInput{Type: "pki"}); err != nil {
			t.Fatalf("error mounting pki: %s", err)
		}
		t.Cleanup(func() { _ = client.Sys().Unmount(pkiMount) })

		if _, err := client.Logical().Write(pkiMount+"/root/generate/internal", map[string]interface{}{
			"common_name": "root.example.com",
			"ttl":         "8760h",
		}); err != nil {
			t.Fatalf("error generating pki root: %s", err)
		}
		if _, err := client.Logical().Write(pkiMount+"/roles/"+roleName, map[string]interface{}{
			"allow_any_name": true,
			"key_type":       "rsa",
			"key_bits":       2048,
			"ttl":            "720h",
			"max_ttl":        "720h",
		}); err != nil {
			t.Fatalf("error creating pki role: %s", err)
		}
		if _, err := client.Logical().Write(destPath+"/associations/pki/issue", map[string]interface{}{
			"mount":       pkiMount,
			"role":        roleName,
			"common_name": "tf-acc-test.example.com",
		}); err != nil {
			t.Fatalf("error creating pki association: %s", err)
		}
	}

	// force_delete drops the association records, which lets the destination be deleted. The
	// certificate that was imported into ACM stays there and is not managed by Vault anymore.
	forceDeleteDestination := func() {
		client := testProvider.Meta().(*provider.ProviderMeta).MustGetClient()
		if _, err := client.Logical().DeleteWithData(destPath, map[string][]string{"force_delete": {"true"}}); err != nil {
			t.Fatalf("error force deleting destination: %s", err)
		}
	}

	config := testAWSACMSecretsSyncDestinationConfig_initial(creds, region, destName)

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		CheckDestroy:             testAWSACMSecretsSyncDestinationDestroyed,
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: config,
				Check:  resource.TestCheckResourceAttr(resourceName, consts.FieldName, destName),
			},
			{
				PreConfig:   createAssociation,
				Config:      config,
				Destroy:     true,
				ExpectError: regexp.MustCompile(`PKI association`),
			},
			{
				// Vault deletes the destination, so the destroy has nothing left to remove.
				PreConfig: forceDeleteDestination,
				Config:    config,
				Destroy:   true,
			},
		},
	})
}

// TestAWSACMSecretsSyncDestination_assumeRole needs a real IAM role, because Vault
// validates the effective AWS identity through STS when an ACM destination is written.
func TestAWSACMSecretsSyncDestination_assumeRole(t *testing.T) {
	destName := acctest.RandomWithPrefix("tf-sync-dest-aws-acm-role")
	resourceName := "vault_secrets_sync_aws_acm_destination.test"
	creds := getTestAWSACMCreds(t)
	region := testutil.GetTestAWSRegion(t)
	roleArn := testutil.SkipTestEnvUnset(t, envAWSACMRoleARN)[0]
	externalID := os.Getenv(envAWSACMExternalID)

	externalIDHCL := ""
	if externalID != "" {
		externalIDHCL = fmt.Sprintf("  external_id = %q\n", externalID)
	}

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		CheckDestroy:             testAWSACMSecretsSyncDestinationDestroyed,
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name          = "%s"
  region        = "%s"
  delivery_mode = "full_bundle"
  role_arn      = "%s"
%s%s%s
}`, destName, region, roleArn, externalIDHCL, creds.hcl(), customTagsHCL(awsSyncCustomTagsWithOwner(nil))),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldRoleArn, roleArn),
					resource.TestCheckResourceAttr(resourceName, consts.FieldExternalID, externalID),
				),
			},
			testutil.GetImportTestStep(resourceName, false, nil,
				fieldAccessKeyID,
				fieldSecretAccessKey,
				consts.FieldDisableStrictNetworking,
			),
		},
	})
}

func TestAWSACMSecretsSyncDestination_invalidDeliveryMode(t *testing.T) {
	destName := acctest.RandomWithPrefix("tf-sync-dest-aws-acm")

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		CheckDestroy:             testAWSACMSecretsSyncDestinationDestroyed,
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name          = "%s"
  region        = "us-east-1"
  delivery_mode = "cert_only"
}`, destName),
				ExpectError: regexp.MustCompile(`expected delivery_mode to be one of \["full_bundle"\]`),
			},
		},
	})
}

func TestAWSACMSecretsSyncDestinationWIF(t *testing.T) {
	destName := acctest.RandomWithPrefix("tf-sync-dest-aws-acm-wif")
	resourceName := "vault_secrets_sync_aws_acm_destination.test"
	region := testutil.GetTestAWSRegion(t)
	values := testutil.SkipTestEnvUnset(t, "IDENTITY_TOKEN_AUDIENCE", "ROLE_ARN")
	audience := values[0]
	roleArn := values[1]

	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: testAccProtoV5ProviderFactories(context.Background(), t),
		CheckDestroy:             testAWSACMSecretsSyncDestinationDestroyed,
		PreCheck: func() {
			acctestutil.TestEntPreCheck(t)
			SkipIfAPIVersionLT(t, testProvider.Meta(), provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testAWSACMSecretsSyncDestinationWIFConfig(destName, region, audience, roleArn, 30, 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldName, destName),
					resource.TestCheckResourceAttr(resourceName, consts.FieldRegion, region),
					resource.TestCheckResourceAttr(resourceName, consts.FieldRoleArn, roleArn),
					resource.TestCheckResourceAttr(resourceName, consts.FieldDeliveryMode, awsAcmDeliveryModeFullBundle),
					resource.TestCheckResourceAttr(resourceName, consts.FieldIdentityTokenTTL, "30"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldIdentityTokenAudienceWOVersion, "1"),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldIdentityTokenAudienceWO),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldIdentityTokenKeyWO),
				),
			},
			{
				Config: testAWSACMSecretsSyncDestinationWIFConfig(destName, region, audience, roleArn, 60, 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldIdentityTokenTTL, "60"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldIdentityTokenAudienceWOVersion, "2"),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldIdentityTokenAudienceWO),
					testAWSACMSecretsSyncDestinationUsesWIF(resourceName),
				),
			},
			{
				// The audience version does not change, so this update must still send the
				// write-only audience: Vault replaces the whole config on write.
				Config: testAWSACMSecretsSyncDestinationWIFConfig(destName, region, audience, roleArn, 90, 2),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldIdentityTokenTTL, "90"),
					testAWSACMSecretsSyncDestinationUsesWIF(resourceName),
				),
			},
			testutil.GetImportTestStep(resourceName, false, nil,
				consts.FieldIdentityTokenAudienceWO,
				consts.FieldIdentityTokenAudienceWOVersion,
				consts.FieldIdentityTokenKeyWO,
				consts.FieldIdentityTokenKeyWOVersion,
				consts.FieldDisableStrictNetworking,
			),
			{
				Config: fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "conflict" {
  name                       = "%s-conflict"
  region                     = "%s"
  delivery_mode              = "full_bundle"
  access_key_id              = "AKIAEXAMPLE"
  secret_access_key          = "secret"
  identity_token_audience_wo = "%s"
  identity_token_audience_wo_version = 1
}`, destName, region, audience),
				ExpectError: regexp.MustCompile(`conflicts with`),
			},
		},
	})
}

func testAWSACMSecretsSyncDestinationConfig_initial(creds awsACMTestCreds, region, destName string) string {
	return fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name          = "%s"
  region        = "%s"
  delivery_mode = "full_bundle"
%s%s
}
`, destName, region, creds.hcl(), customTagsHCL(awsSyncCustomTagsWithOwner(map[string]string{"foo": "bar"})))
}

// The networking step must still let Vault reach AWS STS, which it calls on every
// write of an ACM destination, so it allows all IPv4 addresses on port 443.
func testAWSACMSecretsSyncDestinationConfig_updated(creds awsACMTestCreds, region, destName string) string {
	return fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name                      = "%s"
  region                    = "%s"
  delivery_mode             = "full_bundle"
  certificate_name_template = "%s"
  allowed_ipv4_addresses    = ["0.0.0.0/0"]
  allowed_ports             = [443]
  disable_strict_networking = true
%s%s
}
`, destName, region, updatedAwsAcmCertificateNameTemplate, creds.hcl(),
		customTagsHCL(awsSyncCustomTagsWithOwner(map[string]string{"foo": "bar", "baz": "bux"})))
}

func testAWSACMSecretsSyncDestinationConfig_tagsRemoved(creds awsACMTestCreds, region, destName string) string {
	return fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name                      = "%s"
  region                    = "%s"
  delivery_mode             = "full_bundle"
  certificate_name_template = "%s"
  allowed_ipv4_addresses    = ["0.0.0.0/0"]
  allowed_ports             = [443]
  disable_strict_networking = true
%s%s
}
`, destName, region, updatedAwsAcmCertificateNameTemplate, creds.hcl(),
		customTagsHCL(awsSyncCustomTagsWithOwner(nil)))
}

func testAWSACMSecretsSyncDestinationWIFConfig(destName, region, audience, roleArn string, ttl, audienceVersion int) string {
	return fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name                               = "%s"
  region                             = "%s"
  role_arn                           = "%s"
  delivery_mode                      = "full_bundle"
  identity_token_audience_wo         = "%s"
  identity_token_audience_wo_version = %d
  identity_token_ttl                 = %d
%s
}`, destName, region, roleArn, audience, audienceVersion, ttl, customTagsHCL(awsSyncCustomTagsWithOwner(nil)))
}

func testAWSACMSecretsSyncDestinationConfig_networkingRemoved(creds awsACMTestCreds, region, destName string) string {
	return fmt.Sprintf(`
resource "vault_secrets_sync_aws_acm_destination" "test" {
  name                      = "%s"
  region                    = "%s"
  delivery_mode             = "full_bundle"
  certificate_name_template = "%s"
%s%s
}
`, destName, region, updatedAwsAcmCertificateNameTemplate, creds.hcl(),
		customTagsHCL(awsSyncCustomTagsWithOwner(nil)))
}

func testAWSACMSecretsSyncDestinationDestroyed(s *terraformtesting.State) error {
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "vault_secrets_sync_aws_acm_destination" {
			continue
		}
		client, err := provider.GetClient(rs.Primary, testProvider.Meta())
		if err != nil {
			return err
		}
		secret, err := client.Logical().Read(syncutil.SecretsSyncDestinationPath(rs.Primary.ID, awsAcmSyncType))
		if err != nil {
			return fmt.Errorf("error checking for aws-acm destination %q: %w", rs.Primary.ID, err)
		}
		if secret != nil {
			return fmt.Errorf("aws-acm destination %q still exists", rs.Primary.ID)
		}
	}
	return nil
}

// testAWSACMSecretsSyncDestinationUsesWIF checks that Vault still authenticates the destination
// with workload identity federation.
func testAWSACMSecretsSyncDestinationUsesWIF(resourceName string) resource.TestCheckFunc {
	return func(s *terraformtesting.State) error {
		rs, ok := s.RootModule().Resources[resourceName]
		if !ok {
			return fmt.Errorf("resource %q not found in state", resourceName)
		}
		client, err := provider.GetClient(rs.Primary, testProvider.Meta())
		if err != nil {
			return err
		}
		secret, err := client.Logical().Read(syncutil.SecretsSyncDestinationPath(rs.Primary.ID, awsAcmSyncType))
		if err != nil {
			return err
		}
		if secret == nil || secret.Data["uses_wif"] != true {
			return fmt.Errorf("aws-acm destination %q no longer uses workload identity federation", rs.Primary.ID)
		}
		return nil
	}
}

// The tests below do not need Vault or AWS.

func newAWSACMTestMeta(t *testing.T, address, versionOverride string) interface{} {
	t.Helper()

	raw := map[string]interface{}{
		consts.FieldAddress: address,
		consts.FieldToken:   "test-token",
	}
	if versionOverride != "" {
		raw[consts.FieldVaultVersionOverride] = versionOverride
	}

	d := schema.TestResourceDataRaw(t,
		map[string]*schema.Schema{
			consts.FieldAddress:              {Type: schema.TypeString, Required: true},
			consts.FieldToken:                {Type: schema.TypeString, Required: true},
			consts.FieldVaultVersionOverride: {Type: schema.TypeString, Optional: true},
			consts.FieldSkipChildToken:       {Type: schema.TypeBool, Optional: true},
		}, raw)

	meta, err := provider.NewProviderMeta(d)
	if err != nil {
		t.Fatal(err)
	}
	return meta
}

type awsACMRecordedRequest struct {
	method string
	path   string
	body   map[string]interface{}
}

// newAWSACMMockVault serves just enough of the Vault API for the provider client to be
// created and records every request made to the aws-acm destination path.
func newAWSACMMockVault(t *testing.T) (string, func() []awsACMRecordedRequest) {
	t.Helper()

	var (
		mu       sync.Mutex
		requests []awsACMRecordedRequest
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/token/lookup-self":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"id": "test-token", "policies": []string{"root"}, "ttl": 0,
			}})
		case r.URL.Path == "/v1/auth/token/create":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"auth": map[string]interface{}{
				"client_token": "child-token", "policies": []string{"root"}, "lease_duration": 3600,
			}})
		case strings.HasPrefix(r.URL.Path, "/v1/sys/sync/destinations/aws-acm/"):
			rec := awsACMRecordedRequest{method: r.Method, path: r.URL.Path}
			if r.Method == http.MethodPut || r.Method == http.MethodPost {
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &rec.body)
				mu.Lock()
				requests = append(requests, rec)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			mu.Lock()
			requests = append(requests, rec)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{
				"connection_details": map[string]interface{}{},
				"options":            map[string]interface{}{},
			}})
		default:
			w.WriteHeader(http.StatusNotImplemented)
		}
	})

	config, ln := testutil.TestHTTPServer(t, handler)
	t.Cleanup(func() { _ = ln.Close() })

	return config.Address, func() []awsACMRecordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]awsACMRecordedRequest(nil), requests...)
	}
}

// awsACMPlanUpdate plans an update from state to config, like Terraform does on apply.
func awsACMPlanUpdate(t *testing.T, r *schema.Resource, meta interface{}, state *terraform.InstanceState, config map[string]interface{}) (*terraform.InstanceDiff, *schema.ResourceData) {
	t.Helper()
	diff, err := r.Diff(context.Background(), state, terraform.NewResourceConfigRaw(config), meta)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		t.Fatal("expected a diff")
	}
	d, err := schema.InternalMap(r.Schema).Data(state, diff)
	if err != nil {
		t.Fatal(err)
	}
	return diff, d
}

// Vault replaces the whole destination config on write, so the write-only values must be sent on
// every update, not only when their version changes. Otherwise Vault drops them and the destination
// silently stops using workload identity federation.
func TestAWSACMSecretsSyncDestination_updateResendsWriteOnlyValues(t *testing.T) {
	addr, recorded := newAWSACMMockVault(t)
	meta := newAWSACMTestMeta(t, addr, "2.3.0+ent")
	r := awsAcmSecretsSyncDestinationResource()

	state := &terraform.InstanceState{
		ID: "acm-dest",
		Attributes: map[string]string{
			"id":                                 "acm-dest",
			"name":                               "acm-dest",
			"delivery_mode":                      "full_bundle",
			"region":                             "us-east-1",
			"role_arn":                           "arn:aws:iam::123456789012:role/test",
			"identity_token_audience_wo_version": "1",
			"identity_token_key_wo_version":      "1",
			"custom_tags.%":                      "0",
		},
	}
	// only custom_tags changes, the write-only versions stay the same
	config := map[string]interface{}{
		"name":                               "acm-dest",
		"delivery_mode":                      "full_bundle",
		"region":                             "us-east-1",
		"role_arn":                           "arn:aws:iam::123456789012:role/test",
		"identity_token_audience_wo_version": 1,
		"identity_token_key_wo_version":      1,
		"custom_tags":                        map[string]interface{}{"foo": "bar"},
	}
	diff, d := awsACMPlanUpdate(t, r, meta, state, config)
	diff.RawConfig = awsACMConfigValue(t, map[string]cty.Value{
		consts.FieldIdentityTokenAudienceWO: cty.StringVal("aud"),
		consts.FieldIdentityTokenKeyWO:      cty.StringVal("key"),
	})

	if diags := r.UpdateContext(context.Background(), d, meta); diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}

	var write *awsACMRecordedRequest
	for _, req := range recorded() {
		if req.method == http.MethodPut || req.method == http.MethodPost {
			req := req
			write = &req
		}
	}
	if write == nil {
		t.Fatal("no write request was sent to Vault")
	}
	for field, want := range map[string]string{
		consts.FieldIdentityTokenAudience: "aud",
		consts.FieldIdentityTokenKey:      "key",
		consts.FieldRoleArn:               "arn:aws:iam::123456789012:role/test",
	} {
		if got := write.body[field]; got != want {
			t.Errorf("%s: expected %q to be sent, got %#v", field, want, got)
		}
	}
	for _, f := range []string{consts.FieldGranularity, consts.FieldSecretNameTemplate} {
		if _, ok := write.body[f]; ok {
			t.Errorf("%s must not be sent to aws-acm destinations", f)
		}
	}
}

func TestAWSACMSecretsSyncDestination_regionDiff(t *testing.T) {
	addr, _ := newAWSACMMockVault(t)
	meta := newAWSACMTestMeta(t, addr, "2.3.0+ent")
	r := awsAcmSecretsSyncDestinationResource()

	tests := map[string]struct {
		stateRegion  string
		configRegion string
		wantNew      bool
	}{
		"region set on a destination created without one": {"", "us-east-1", false},
		"configured region changed":                       {"us-east-1", "us-west-2", true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			state := &terraform.InstanceState{ID: "acm-dest", Attributes: map[string]string{
				"id": "acm-dest", "name": "acm-dest", "delivery_mode": "full_bundle", "region": tt.stateRegion,
			}}
			diff, _ := awsACMPlanUpdate(t, r, meta, state, map[string]interface{}{
				"name": "acm-dest", "delivery_mode": "full_bundle", "region": tt.configRegion,
			})
			if got := diff.RequiresNew(); got != tt.wantNew {
				t.Errorf("expected RequiresNew=%t, got %t", tt.wantNew, got)
			}
		})
	}
}

func TestAWSACMSecretsSyncDestination_versionGate(t *testing.T) {
	addr, recorded := newAWSACMMockVault(t)
	meta := newAWSACMTestMeta(t, addr, "2.2.0+ent")
	r := awsAcmSecretsSyncDestinationResource()

	d := schema.TestResourceDataRaw(t, r.Schema, map[string]interface{}{
		"name":          "acm-dest",
		"delivery_mode": "full_bundle",
	})

	for name, f := range map[string]func(context.Context, *schema.ResourceData, interface{}) diag.Diagnostics{
		"create": r.CreateContext,
		"update": r.UpdateContext,
	} {
		diags := f(context.Background(), d, meta)
		if !diags.HasError() || !strings.Contains(diags[0].Summary, "feature not enabled on current Vault version") {
			t.Errorf("%s: expected a version error, got %v", name, diags)
		}
	}
	if n := len(recorded()); n != 0 {
		t.Errorf("no request should reach the destination path on unsupported versions, got %d", n)
	}
}

func awsACMConfigValue(t *testing.T, attrs map[string]cty.Value) cty.Value {
	t.Helper()
	typ := awsAcmSecretsSyncDestinationResource().CoreConfigSchema().ImpliedType()
	vals := map[string]cty.Value{}
	for name, at := range typ.AttributeTypes() {
		vals[name] = cty.NullVal(at)
	}
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

func TestAWSACMSecretsSyncDestination_validateWIFConfig(t *testing.T) {
	str := cty.StringVal
	num := cty.NumberIntVal

	tests := map[string]struct {
		attrs     map[string]cty.Value
		wantAttrs []string
	}{
		"no wif": {attrs: map[string]cty.Value{}},
		"valid": {attrs: map[string]cty.Value{
			consts.FieldRoleArn:                        str("arn"),
			consts.FieldIdentityTokenAudienceWO:        str("aud"),
			consts.FieldIdentityTokenAudienceWOVersion: num(1),
		}},
		"missing role_arn": {
			attrs: map[string]cty.Value{
				consts.FieldIdentityTokenAudienceWO:        str("aud"),
				consts.FieldIdentityTokenAudienceWOVersion: num(1),
			},
			wantAttrs: []string{consts.FieldRoleArn},
		},
		"empty role_arn": {
			attrs: map[string]cty.Value{
				consts.FieldRoleArn:                        str(""),
				consts.FieldIdentityTokenAudienceWO:        str("aud"),
				consts.FieldIdentityTokenAudienceWOVersion: num(1),
			},
			wantAttrs: []string{consts.FieldRoleArn},
		},
		"missing audience version": {
			attrs: map[string]cty.Value{
				consts.FieldRoleArn:                 str("arn"),
				consts.FieldIdentityTokenAudienceWO: str("aud"),
			},
			wantAttrs: []string{consts.FieldIdentityTokenAudienceWOVersion},
		},
		"missing key version": {
			attrs: map[string]cty.Value{
				consts.FieldIdentityTokenKeyWO: str("key"),
			},
			wantAttrs: []string{consts.FieldIdentityTokenKeyWOVersion},
		},
		"unknown role_arn is not validated": {attrs: map[string]cty.Value{
			consts.FieldRoleArn:                        cty.UnknownVal(cty.String),
			consts.FieldIdentityTokenAudienceWO:        str("aud"),
			consts.FieldIdentityTokenAudienceWOVersion: num(1),
		}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resp := &schema.ValidateResourceConfigFuncResponse{}
			validateAwsAcmWIFConfig(context.Background(), schema.ValidateResourceConfigFuncRequest{
				RawConfig: awsACMConfigValue(t, tt.attrs),
			}, resp)

			var got []string
			for _, d := range resp.Diagnostics {
				if len(d.AttributePath) == 0 {
					t.Fatalf("diagnostic has no attribute path: %v", d)
				}
				got = append(got, d.AttributePath[0].(cty.GetAttrStep).Name)
			}
			if strings.Join(got, ",") != strings.Join(tt.wantAttrs, ",") {
				t.Errorf("expected errors on %v, got %v (%v)", tt.wantAttrs, got, resp.Diagnostics)
			}
		})
	}
}

func TestAWSACMSecretsSyncDestination_validateConfig(t *testing.T) {
	r := awsAcmSecretsSyncDestinationResource()

	long := strings.Repeat("a", awsAcmMaxTagKeyLength+1)
	longValue := strings.Repeat("a", awsAcmMaxTagValueLength+1)
	// multi-byte characters count once toward the limit, as in Vault and ACM
	maxMultiByteValue := strings.Repeat("é", awsAcmMaxTagValueLength)
	tags := func(n int, extra ...string) map[string]interface{} {
		m := map[string]interface{}{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("k%d", i)] = "v"
		}
		for _, k := range extra {
			m[k] = "v"
		}
		return m
	}
	// Vault applies the "hashicorp:vault", "name", "association_id" and "serial_number" tags when
	// it issues a certificate, leaving 46 for custom tags unless the config sets one of them.
	maxCustomTags := awsAcmMaxTags - len(awsAcmReservedTags)

	base := func(extra map[string]interface{}) map[string]interface{} {
		m := map[string]interface{}{"name": "acm-dest", "delivery_mode": "full_bundle"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	tests := map[string]struct {
		raw     map[string]interface{}
		wantErr string
	}{
		"minimal":                               {raw: base(nil)},
		"max custom tags":                       {raw: base(map[string]interface{}{"custom_tags": tags(maxCustomTags)})},
		"too many custom tags":                  {raw: base(map[string]interface{}{"custom_tags": tags(maxCustomTags + 1)}), wantErr: "too many custom tags"},
		"max tags with reserved name":           {raw: base(map[string]interface{}{"custom_tags": tags(maxCustomTags, "name")})},
		"max tags with reserved association_id": {raw: base(map[string]interface{}{"custom_tags": tags(maxCustomTags, "association_id")})},
		"46 custom tags":                        {raw: base(map[string]interface{}{"custom_tags": tags(46)})},
		"47 custom tags":                        {raw: base(map[string]interface{}{"custom_tags": tags(47)}), wantErr: "too many custom tags"},
		"custom tag key length":                 {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{long: "v"}}), wantErr: "key too long"},
		"custom tag value length":               {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{"k": longValue}}), wantErr: "value too long"},
		"multi-byte tag value":                  {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{"k": maxMultiByteValue}})},
		"aws: tag key prefix":                   {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{"AWS:team": "v"}}), wantErr: `must not start with "aws:"`},
		"empty tag key":                         {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{"": "v"}}), wantErr: "must not be empty"},
		"invalid tag characters":                {raw: base(map[string]interface{}{"custom_tags": map[string]interface{}{"k": "*.example.com"}}), wantErr: "invalid custom tag characters"},
		"valid template":                        {raw: base(map[string]interface{}{"certificate_name_template": "vault-{{ .MountAccessor }}-{{ .CommonName }}"})},
		"invalid template":                      {raw: base(map[string]interface{}{"certificate_name_template": "{{ .CommonName "}), wantErr: "not a valid template"},
		"zero identity ttl":                     {raw: base(map[string]interface{}{"identity_token_ttl": 0}), wantErr: "expected identity_token_ttl to be at least"},
		"missing delivery mode":                 {raw: map[string]interface{}{"name": "acm-dest"}, wantErr: "delivery_mode"},
		"valid role arn":                        {raw: base(map[string]interface{}{"role_arn": "arn:aws:iam::123456789012:role/path/my-role"})},
		"invalid role arn":                      {raw: base(map[string]interface{}{"role_arn": "arn:aws:iam::123456789012:user/me"}), wantErr: "must be an IAM role ARN"},
		"access key without secret": {
			raw:     base(map[string]interface{}{"access_key_id": "AKIA"}),
			wantErr: "all of",
		},
		"secret without access key": {
			raw:     base(map[string]interface{}{"secret_access_key": "secret"}),
			wantErr: "all of",
		},
		"access key with audience": {
			raw: base(map[string]interface{}{"access_key_id": "AKIA", "secret_access_key": "secret",
				"identity_token_audience_wo": "aud", "identity_token_audience_wo_version": 1}),
			wantErr: "conflicts with",
		},
		"external id with audience": {
			raw:     base(map[string]interface{}{"external_id": "id", "identity_token_audience_wo": "aud", "identity_token_audience_wo_version": 1}),
			wantErr: "conflicts with",
		},
		"audience version without audience": {
			raw:     base(map[string]interface{}{"identity_token_audience_wo_version": 1}),
			wantErr: "all of",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			diags := r.Validate(terraform.NewResourceConfigRaw(tt.raw))
			if tt.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("unexpected error: %v", diags)
				}
				return
			}
			if !diags.HasError() {
				t.Fatalf("expected an error containing %q", tt.wantErr)
			}
			var msgs []string
			for _, d := range diags {
				msgs = append(msgs, d.Summary+" "+d.Detail)
			}
			if !strings.Contains(strings.Join(msgs, "\n"), tt.wantErr) {
				t.Errorf("expected an error containing %q, got %v", tt.wantErr, msgs)
			}
		})
	}
}
