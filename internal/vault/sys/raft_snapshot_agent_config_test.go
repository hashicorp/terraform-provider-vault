// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-provider-vault/acctestutil"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/internal/providertest"
	"github.com/hashicorp/terraform-provider-vault/testutil"
)

func TestAccRaftSnapshotAgentConfig_basic(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
		},
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_basic(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldIntervalSeconds, "3600"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldPathPrefix, "/tmp"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldStorageType, "local"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldLocalMaxSpace, "4096"),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_updated(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldIntervalSeconds, "7200"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldPathPrefix, "/tmp"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldStorageType, "local"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldLocalMaxSpace, "4096"),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_aws(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldIntervalSeconds, "7200"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldPathPrefix, "path/in/bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSS3Bucket, "my-bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSS3Region, "us-east-1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSAccessKeyID, "aws-access-key-id"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSSecretAccessKey, "aws-secret-access-key"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSSessionToken, "aws-session-token"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSS3EnableKMS, "true"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_backups", consts.FieldAWSS3KMSKey, "alias/VaultBackupKMS"),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_google(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldIntervalSeconds, "7200"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldPathPrefix, "path/in/bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldStorageType, "google-gcs"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldGoogleGCSBucket, "my-bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.google_backups", consts.FieldGoogleServiceAccountKey, "{}"),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_azure(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldIntervalSeconds, "7200"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldPathPrefix, "path/in/bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldStorageType, "azure-blob"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldAzureContainerName, "my-bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldAzureAccountName, "azure-account-name"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldAzureAccountKey, "azure-account-key"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldAzureBlobEnvironment, "azure-env"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_backups", consts.FieldAzureAuthMode, "shared"),
				),
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_azureManagedIdentity tests Azure Managed Identity
// authentication with and without autoload feature.
// Step 1: Tests azure_auth_mode and azure_client_id (Requires Vault Enterprise 1.18.0+)
// Step 2: Tests autoload_enabled with Azure Managed Identity (Requires Vault Enterprise 1.21.0+)
func TestAccRaftSnapshotAgentConfig_azureManagedIdentity(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion118)
		},
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_azureManagedIdentity(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldAzureClientID, "test-client-id"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldAzureAuthMode, "managed"),
				),
			},
			{
				SkipFunc: func() (bool, error) {
					acctestutil.PreCheck(t)
					pm := acctestutil.TestProvider.Meta().(*provider.ProviderMeta)
					return !pm.IsAPISupported(provider.VaultVersion121), nil
				},
				Config: testAccRaftSnapshotAgentConfig_azureManagedIdentityWithAutoload(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldAutoloadEnabled, "true"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldAzureClientID, "test-client-id"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_managed_identity", consts.FieldAzureAuthMode, "managed"),
				),
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_azureEnvironment tests Azure Environment authentication
// which uses azidentity.NewDefaultCredential() to authenticate using environment variables.
// Requires Vault Enterprise 1.18.0+
func TestAccRaftSnapshotAgentConfig_azureEnvironment(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion118)
		},
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_azureEnvironment(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_environment", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_environment", consts.FieldAzureAuthMode, "environment"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_environment", consts.FieldStorageType, "azure-blob"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_environment", consts.FieldAzureContainerName, "my-bucket"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.azure_environment", consts.FieldAzureAccountName, "azure-account-name"),
				),
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_azureAuthModeNegative tests negative scenarios
// for Azure authentication modes to ensure proper validation.
// Requires Vault Enterprise 1.18.0+
func TestAccRaftSnapshotAgentConfig_azureAuthModeNegative(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion118)
		},
		Steps: []resource.TestStep{
			{
				Config:      testAccRaftSnapshotAgentConfig_azureSharedMissingKey(name),
				ExpectError: regexp.MustCompile("azure_account_key is required"),
			},
			{
				Config:      testAccRaftSnapshotAgentConfig_azureManagedMissingClientID(name),
				ExpectError: regexp.MustCompile("azure_client_id is required"),
			},
			{
				Config:      testAccRaftSnapshotAgentConfig_azureInvalidAuthMode(name),
				ExpectError: regexp.MustCompile("azure_auth_mode must be one of"),
			},
		},
	})
}

func TestAccRaftSnapshotAgentConfig_import(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
		},
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_basic(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldIntervalSeconds, "3600"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldRetain, "1"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldPathPrefix, "/tmp"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldFilePrefix, "vault-snapshot"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldStorageType, "local"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.test", consts.FieldLocalMaxSpace, "4096"),
				),
			},
			{
				ResourceName:      "vault_raft_snapshot_agent_config.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_awsWriteOnly tests the write-only aws_secret_access_key_wo
// field with automatic change detection via private data hash comparison
func TestAccRaftSnapshotAgentConfig_awsWriteOnly(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
		},
		Steps: []resource.TestStep{
			{
				// Step 1: Create with write-only secret, auto-managed version
				Config: testAccRaftSnapshotAgentConfig_awsWriteOnly(name, "secret-v1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldName, name),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldStorageType, "aws-s3"),
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldSecretsWOVersion, "1"),
					// Write-only field should not be in state
					resource.TestCheckNoResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldAWSSecretAccessKeyWO),
					// Legacy field should not be set
					resource.TestCheckNoResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldAWSSecretAccessKey),
				),
			},
			{
				// Step 2: Change the secret, version should auto-increment
				Config: testAccRaftSnapshotAgentConfig_awsWriteOnly(name, "secret-v2"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo", consts.FieldSecretsWOVersion, "2"),
				),
			},
			{
				// Step 3: Same secret, should be a no-op
				Config:   testAccRaftSnapshotAgentConfig_awsWriteOnly(name, "secret-v2"),
				PlanOnly: true,
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_awsWriteOnlyManualVersion tests the write-only field
// with a manually managed secrets_wo_version.
func TestAccRaftSnapshotAgentConfig_awsWriteOnlyManualVersion(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
		},
		Steps: []resource.TestStep{
			{
				// Step 1: Create with explicit version
				Config: testAccRaftSnapshotAgentConfig_awsWriteOnlyManualVersion(name, "secret-v1", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo_manual", consts.FieldSecretsWOVersion, "1"),
				),
			},
			{
				// Step 2: Bump version to trigger update
				Config: testAccRaftSnapshotAgentConfig_awsWriteOnlyManualVersion(name, "secret-v2", 3),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("vault_raft_snapshot_agent_config.aws_wo_manual", consts.FieldSecretsWOVersion, "3"),
				),
			},
		},
	})
}

// TestAccRaftSnapshotAgentConfig_awsWriteOnlyConflict tests that aws_secret_access_key
// and aws_secret_access_key_wo cannot be set simultaneously.
func TestAccRaftSnapshotAgentConfig_awsWriteOnlyConflict(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.Test(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
		},
		Steps: []resource.TestStep{
			{
				Config:      testAccRaftSnapshotAgentConfig_awsWriteOnlyConflict(name),
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
		},
	})
}

func testAccRaftSnapshotAgentConfig_basic(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "test" {
  name = "%s"
  interval_seconds = 3600
  retain = 1
  path_prefix = "/tmp"
  storage_type = "local"
  local_max_space = 4096
}`, name)
}

func testAccRaftSnapshotAgentConfig_updated(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "test" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "/tmp"
  storage_type = "local"
  local_max_space = 4096
}`, name)
}

func testAccRaftSnapshotAgentConfig_aws(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "aws_backups" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "aws-s3"
  aws_s3_bucket = "my-bucket"
  aws_s3_region = "us-east-1"
  aws_access_key_id = "aws-access-key-id"
  aws_secret_access_key = "aws-secret-access-key"
  aws_session_token = "aws-session-token"
  aws_s3_enable_kms = true
  aws_s3_kms_key = "alias/VaultBackupKMS"
}`, name)
}

func testAccRaftSnapshotAgentConfig_google(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "google_backups" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "google-gcs"
  google_gcs_bucket = "my-bucket"
  google_service_account_key = "{}"
}`, name)
}

func testAccRaftSnapshotAgentConfig_azure(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_backups" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_account_key = "azure-account-key"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "shared"
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureManagedIdentity(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_managed_identity" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "managed"
  azure_client_id = "test-client-id"
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureEnvironment(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_environment" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "environment"
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureSharedMissingKey(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_shared_missing_key" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "shared"
  # Missing azure_account_key - should cause error
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureManagedMissingClientID(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_managed_missing_client_id" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "managed"
  # Missing azure_client_id - should cause error
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureInvalidAuthMode(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_invalid_auth_mode" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  azure_auth_mode = "invalid-mode"
}`, name)
}

// Write only tests for AWS S3 storage type.
// requires Vault Enterprise 1.21.0+
func testAccRaftSnapshotAgentConfig_awsWriteOnly(name, secret string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "aws_wo" {
  name                    = "%s"
  interval_seconds        = 7200
  retain                  = 1
  path_prefix             = "wo/%s"
  storage_type            = "aws-s3"
  aws_s3_bucket           = "my-bucket"
  aws_s3_region           = "us-east-1"
  aws_access_key_id       = "aws-access-key-id"
  aws_secret_access_key_wo = "%s"
}`, name, name, secret)
}

func testAccRaftSnapshotAgentConfig_awsWriteOnlyManualVersion(name, secret string, version int) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "aws_wo_manual" {
  name                    = "%s"
  interval_seconds        = 7200
  retain                  = 1
  path_prefix             = "wo-manual/%s"
  storage_type            = "aws-s3"
  aws_s3_bucket           = "my-bucket"
  aws_s3_region           = "us-east-1"
  aws_access_key_id       = "aws-access-key-id"
  aws_secret_access_key_wo = "%s"
  secrets_wo_version      = %d
}`, name, name, secret, version)
}

func testAccRaftSnapshotAgentConfig_awsWriteOnlyConflict(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "aws_wo_conflict" {
  name                    = "%s"
  interval_seconds        = 7200
  retain                  = 1
  path_prefix             = "path/in/bucket/conflict"
  storage_type            = "aws-s3"
  aws_s3_bucket           = "my-bucket"
  aws_s3_region           = "us-east-1"
  aws_access_key_id       = "aws-access-key-id"
  aws_secret_access_key   = "legacy-secret"
  aws_secret_access_key_wo = "wo-secret"
}`, name)
}

func testAccRaftSnapshotAgentConfig_azureManagedIdentityWithAutoload(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "azure_managed_identity" {
  name = "%s"
  interval_seconds = 7200
  retain = 1
  path_prefix = "path/in/bucket"
  storage_type = "azure-blob"
  azure_container_name = "my-bucket"
  azure_account_name = "azure-account-name"
  azure_blob_environment = "azure-env"
  autoload_enabled = true
  azure_auth_mode = "managed"
  azure_client_id = "test-client-id"
}`, name)
}

// Requires Vault Enterprise 2.3.0+. Vault does not contact OCI on write, so no tenancy is needed.
func TestAccRaftSnapshotAgentConfig_oci(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resourceName := "vault_raft_snapshot_agent_config.oci"
	resource.ParallelTest(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_ociWorkloadIdentity(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldName, name),
					resource.TestCheckResourceAttr(resourceName, consts.FieldStorageType, "oracle-oci"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldPathPrefix, "oci/"+name),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIAuthMode, "oke_workload_identity"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIRegion, "us-ashburn-1"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCINamespace, "mytenancyns"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIBucket, "vault-snapshots"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIEndpoint, "https://objectstorage.us-ashburn-1.oraclecloud.com"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIKMSKeyID, "ocid1.key.oc1..aaaa"),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCITenancyOCID),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldSecretsWOVersion),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_ociAPIKey(name, "pem-v1"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIAuthMode, "api_key"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCITenancyOCID, "ocid1.tenancy.oc1..aaaa"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIUserOCID, "ocid1.user.oc1..aaaa"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIFingerprint, "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"),
					resource.TestCheckResourceAttr(resourceName, consts.FieldSecretsWOVersion, "1"),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCIPrivateKeyWO),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCIPrivateKeyPassphraseWO),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_ociAPIKey(name, "pem-v2"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldSecretsWOVersion, "2"),
				),
			},
			{
				Config:   testAccRaftSnapshotAgentConfig_ociAPIKey(name, "pem-v2"),
				PlanOnly: true,
			},
			{
				Config: testAccRaftSnapshotAgentConfig_ociWorkloadIdentity(name),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldOCIAuthMode, "oke_workload_identity"),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCITenancyOCID),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCIUserOCID),
					resource.TestCheckNoResourceAttr(resourceName, consts.FieldOCIFingerprint),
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

// TestAccRaftSnapshotAgentConfig_ociManualVersion tests a manually managed
// secrets_wo_version with only OCI write-only secrets set.
func TestAccRaftSnapshotAgentConfig_ociManualVersion(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resourceName := "vault_raft_snapshot_agent_config.oci_manual"
	resource.ParallelTest(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config: testAccRaftSnapshotAgentConfig_ociManualVersion(name, "pem-v1", 1),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldSecretsWOVersion, "1"),
				),
			},
			{
				Config: testAccRaftSnapshotAgentConfig_ociManualVersion(name, "pem-v2", 3),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, consts.FieldSecretsWOVersion, "3"),
				),
			},
		},
	})
}

func TestAccRaftSnapshotAgentConfig_ociNegative(t *testing.T) {
	name := acctest.RandomWithPrefix("tf-test-raft-snapshot")
	resource.ParallelTest(t, resource.TestCase{
		ProtoV5ProviderFactories: providertest.ProtoV5ProviderFactories,
		PreCheck: func() {
			testutil.SkipTestEnvSet(t, "SKIP_RAFT_TESTS")
			acctestutil.TestEntPreCheck(t)
			acctestutil.SkipIfAPIVersionLT(t, provider.VaultVersion230)
		},
		Steps: []resource.TestStep{
			{
				Config:      testAccRaftSnapshotAgentConfig_ociMissingBucket(name),
				ExpectError: regexp.MustCompile("specified oracle-oci storage without setting oci_bucket"),
			},
			{
				Config:      testAccRaftSnapshotAgentConfig_ociInvalidAuthMode(name),
				ExpectError: regexp.MustCompile("oci_auth_mode must be one of"),
			},
			{
				Config:      testAccRaftSnapshotAgentConfig_ociAPIKeyMissingTenancy(name),
				ExpectError: regexp.MustCompile("oci_tenancy_ocid is required"),
			},
		},
	})
}

func testAccRaftSnapshotAgentConfig_ociWorkloadIdentity(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci" {
  name             = "%s"
  interval_seconds = 86400
  retain           = 7
  path_prefix      = "oci/%s"
  storage_type     = "oracle-oci"
  oci_auth_mode    = "oke_workload_identity"
  oci_region       = "us-ashburn-1"
  oci_namespace    = "mytenancyns"
  oci_bucket       = "vault-snapshots"
  oci_endpoint     = "https://objectstorage.us-ashburn-1.oraclecloud.com"
  oci_kms_key_id   = "ocid1.key.oc1..aaaa"
}`, name, name)
}

func testAccRaftSnapshotAgentConfig_ociAPIKey(name, privateKey string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci" {
  name                          = "%s"
  interval_seconds              = 86400
  retain                        = 7
  path_prefix                   = "oci/%s"
  storage_type                  = "oracle-oci"
  oci_auth_mode                 = "api_key"
  oci_region                    = "us-ashburn-1"
  oci_namespace                 = "mytenancyns"
  oci_bucket                    = "vault-snapshots"
  oci_endpoint                  = "https://objectstorage.us-ashburn-1.oraclecloud.com"
  oci_kms_key_id                = "ocid1.key.oc1..aaaa"
  oci_tenancy_ocid              = "ocid1.tenancy.oc1..aaaa"
  oci_user_ocid                 = "ocid1.user.oc1..aaaa"
  oci_fingerprint               = "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
  oci_private_key_wo            = "%s"
  oci_private_key_passphrase_wo = "passphrase"
}`, name, name, privateKey)
}

func testAccRaftSnapshotAgentConfig_ociManualVersion(name, privateKey string, version int) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci_manual" {
  name               = "%s"
  interval_seconds   = 86400
  retain             = 7
  path_prefix        = "oci-manual/%s"
  storage_type       = "oracle-oci"
  oci_auth_mode      = "api_key"
  oci_region         = "us-ashburn-1"
  oci_namespace      = "mytenancyns"
  oci_bucket         = "vault-snapshots"
  oci_tenancy_ocid   = "ocid1.tenancy.oc1..aaaa"
  oci_user_ocid      = "ocid1.user.oc1..aaaa"
  oci_fingerprint    = "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
  oci_private_key_wo = "%s"
  secrets_wo_version = %d
}`, name, name, privateKey, version)
}

func testAccRaftSnapshotAgentConfig_ociMissingBucket(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci_missing_bucket" {
  name             = "%s"
  interval_seconds = 86400
  retain           = 7
  path_prefix      = "oci/%s"
  storage_type     = "oracle-oci"
  oci_auth_mode    = "oke_workload_identity"
  oci_region       = "us-ashburn-1"
  oci_namespace    = "mytenancyns"
}`, name, name)
}

func testAccRaftSnapshotAgentConfig_ociInvalidAuthMode(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci_invalid_auth_mode" {
  name             = "%s"
  interval_seconds = 86400
  retain           = 7
  path_prefix      = "oci/%s"
  storage_type     = "oracle-oci"
  oci_auth_mode    = "invalid-mode"
  oci_region       = "us-ashburn-1"
  oci_namespace    = "mytenancyns"
  oci_bucket       = "vault-snapshots"
}`, name, name)
}

func testAccRaftSnapshotAgentConfig_ociAPIKeyMissingTenancy(name string) string {
	return fmt.Sprintf(`
resource "vault_raft_snapshot_agent_config" "oci_api_key_missing_tenancy" {
  name               = "%s"
  interval_seconds   = 86400
  retain             = 7
  path_prefix        = "oci/%s"
  storage_type       = "oracle-oci"
  oci_auth_mode      = "api_key"
  oci_region         = "us-ashburn-1"
  oci_namespace      = "mytenancyns"
  oci_bucket         = "vault-snapshots"
  oci_user_ocid      = "ocid1.user.oc1..aaaa"
  oci_fingerprint    = "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
  oci_private_key_wo = "pem"
}`, name, name)
}
