// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	fwvalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/util"
	"github.com/hashicorp/vault/api"
)

const raftSnapshotAutoPath = "sys/storage/raft/snapshot-auto/config/%s"

// Ensure the implementation satisfies the expected interfaces
var (
	_ resource.ResourceWithConfigure  = &RaftSnapshotAgentConfigResource{}
	_ resource.ResourceWithModifyPlan = &RaftSnapshotAgentConfigResource{}
)

const privateStateKeySecretsHash = "secrets_wo_hash"

// NewRaftSnapshotAgentConfigResource returns the implementation for this resource
func NewRaftSnapshotAgentConfigResource() resource.Resource {
	return &RaftSnapshotAgentConfigResource{}
}

// RaftSnapshotAgentConfigResource implements the methods that define this resource
type RaftSnapshotAgentConfigResource struct {
	base.ResourceWithConfigure
	base.WithImportByID
}

// RaftSnapshotAgentConfigModel describes the Terraform resource data model
type RaftSnapshotAgentConfigModel struct {
	base.BaseModelLegacy

	Name            types.String `tfsdk:"name"`
	IntervalSeconds types.Int64  `tfsdk:"interval_seconds"`
	Retain          types.Int64  `tfsdk:"retain"`
	PathPrefix      types.String `tfsdk:"path_prefix"`
	FilePrefix      types.String `tfsdk:"file_prefix"`
	StorageType     types.String `tfsdk:"storage_type"`
	AutoloadEnabled types.Bool   `tfsdk:"autoload_enabled"`
	LocalMaxSpace   types.Int64  `tfsdk:"local_max_space"`

	// AWS S3 fields
	AWSS3Bucket               types.String `tfsdk:"aws_s3_bucket"`
	AWSS3Region               types.String `tfsdk:"aws_s3_region"`
	AWSAccessKeyID            types.String `tfsdk:"aws_access_key_id"`
	AWSSecretAccessKey        types.String `tfsdk:"aws_secret_access_key"`
	AWSSecretAccessKeyWO      types.String `tfsdk:"aws_secret_access_key_wo"`
	SecretsWOVersion          types.Int64  `tfsdk:"secrets_wo_version"`
	AWSSessionToken           types.String `tfsdk:"aws_session_token"`
	AWSS3Endpoint             types.String `tfsdk:"aws_s3_endpoint"`
	AWSS3DisableTLS           types.Bool   `tfsdk:"aws_s3_disable_tls"`
	AWSS3ForcePathStyle       types.Bool   `tfsdk:"aws_s3_force_path_style"`
	AWSS3EnableKMS            types.Bool   `tfsdk:"aws_s3_enable_kms"`
	AWSS3ServerSideEncryption types.Bool   `tfsdk:"aws_s3_server_side_encryption"`
	AWSS3KMSKey               types.String `tfsdk:"aws_s3_kms_key"`

	// Google GCS fields
	GoogleGCSBucket         types.String `tfsdk:"google_gcs_bucket"`
	GoogleServiceAccountKey types.String `tfsdk:"google_service_account_key"`
	GoogleEndpoint          types.String `tfsdk:"google_endpoint"`
	GoogleDisableTLS        types.Bool   `tfsdk:"google_disable_tls"`

	// Azure fields
	AzureContainerName   types.String `tfsdk:"azure_container_name"`
	AzureAccountName     types.String `tfsdk:"azure_account_name"`
	AzureAccountKey      types.String `tfsdk:"azure_account_key"`
	AzureBlobEnvironment types.String `tfsdk:"azure_blob_environment"`
	AzureEndpoint        types.String `tfsdk:"azure_endpoint"`
	AzureClientID        types.String `tfsdk:"azure_client_id"`
	AzureAuthMode        types.String `tfsdk:"azure_auth_mode"`

	// OCI Object Storage fields
	OCIAuthMode               types.String `tfsdk:"oci_auth_mode"`
	OCIRegion                 types.String `tfsdk:"oci_region"`
	OCINamespace              types.String `tfsdk:"oci_namespace"`
	OCIBucket                 types.String `tfsdk:"oci_bucket"`
	OCIEndpoint               types.String `tfsdk:"oci_endpoint"`
	OCIKMSKeyID               types.String `tfsdk:"oci_kms_key_id"`
	OCITenancyOCID            types.String `tfsdk:"oci_tenancy_ocid"`
	OCIUserOCID               types.String `tfsdk:"oci_user_ocid"`
	OCIFingerprint            types.String `tfsdk:"oci_fingerprint"`
	OCIPrivateKeyWO           types.String `tfsdk:"oci_private_key_wo"`
	OCIPrivateKeyPassphraseWO types.String `tfsdk:"oci_private_key_passphrase_wo"`
}

// Metadata defines the resource name
func (r *RaftSnapshotAgentConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_raft_snapshot_agent_config"
}

// Schema defines this resource's schema
func (r *RaftSnapshotAgentConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldName: schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the snapshot agent configuration.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			consts.FieldIntervalSeconds: schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "Number of seconds between snapshots.",
			},
			consts.FieldRetain: schema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(1),
				MarkdownDescription: "How many snapshots are to be kept.",
			},
			consts.FieldPathPrefix: schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The directory or bucket prefix to use.",
			},
			consts.FieldFilePrefix: schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("vault-snapshot"),
				MarkdownDescription: "The file or object name of snapshot files will start with this string.",
			},
			consts.FieldStorageType: schema.StringAttribute{
				Required:            true,
				MarkdownDescription: `What storage service to send snapshots to. One of "local", "azure-blob", "aws-s3", "google-gcs", or "oracle-oci".`,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []fwvalidator.String{
					stringvalidator.OneOf("local", "azure-blob", "aws-s3", "google-gcs", "oracle-oci"),
				},
			},
			consts.FieldAutoloadEnabled: schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Have Vault automatically load the latest snapshot after it is written. " +
					"Note that this does not mean the snapshot is automatically applied to the cluster, " +
					"it is just loaded and available for recovery operations. " +
					`Requires Vault Enterprise 1.21.0+. Not supported with storage_type = "local".`,
			},
			consts.FieldLocalMaxSpace: schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "The maximum space, in bytes, to use for snapshots.",
			},
			consts.FieldAWSS3Bucket: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "S3 bucket to write snapshots to.",
			},
			consts.FieldAWSS3Region: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "AWS region bucket is in.",
			},
			consts.FieldAWSAccessKeyID: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "AWS access key ID.",
			},
			consts.FieldAWSSecretAccessKey: schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "AWS secret access key.",
				DeprecationMessage:  "Use aws_secret_access_key_wo instead, which is a write-only attribute that is never stored in state.",
				Validators: []fwvalidator.String{
					stringvalidator.ConflictsWith(
						path.MatchRoot(consts.FieldAWSSecretAccessKeyWO),
					),
				},
			},
			consts.FieldAWSSecretAccessKeyWO: schema.StringAttribute{
				Optional:  true,
				WriteOnly: true,
				Sensitive: true,
				MarkdownDescription: "AWS secret access key. Write-only: never stored in state. " +
					"If secrets_wo_version is not set, changes are automatically detected via a hash stored in private state.",
				Validators: []fwvalidator.String{
					stringvalidator.ConflictsWith(
						path.MatchRoot(consts.FieldAWSSecretAccessKey),
					),
				},
			},
			consts.FieldSecretsWOVersion: schema.Int64Attribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.UseStateForUnknown(),
				},
				Validators: []fwvalidator.Int64{
					secretsWOVersionValidator{},
				},
				MarkdownDescription: "Version number for write-only secret updates. " +
					"If not set, the provider automatically detects changes to write-only secrets " +
					"using a SHA-256 hash stored in private state. If set manually, you control " +
					"when the secret is updated by incrementing this value.",
			},
			consts.FieldAWSSessionToken: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "AWS session token.",
			},
			consts.FieldAWSS3Endpoint: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "AWS endpoint. This is typically only set when using a non-AWS S3 implementation like Minio.",
			},
			consts.FieldAWSS3DisableTLS: schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Disable TLS for the S3 endpoint. This should only be used for testing purposes.",
			},
			consts.FieldAWSS3ForcePathStyle: schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Use the endpoint/bucket URL style instead of bucket.endpoint.",
			},
			consts.FieldAWSS3EnableKMS: schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Use KMS to encrypt bucket contents.",
			},
			consts.FieldAWSS3ServerSideEncryption: schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Use AES256 to encrypt bucket contents.",
			},
			consts.FieldAWSS3KMSKey: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Use named KMS key, when aws_s3_enable_kms=true",
			},
			consts.FieldGoogleGCSBucket: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "GCS bucket to write snapshots to.",
			},
			consts.FieldGoogleServiceAccountKey: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Google service account key in JSON format.",
			},
			consts.FieldGoogleEndpoint: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "GCS endpoint. This is typically only set when using a non-Google GCS implementation like fake-gcs-server.",
			},
			consts.FieldGoogleDisableTLS: schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Disable TLS for the GCS endpoint.",
			},
			consts.FieldAzureContainerName: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Azure container name to write snapshots to.",
			},
			consts.FieldAzureAccountName: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Azure account name.",
			},
			consts.FieldAzureAccountKey: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Azure account key. Required when azure_auth_mode is 'shared'.",
			},
			consts.FieldAzureBlobEnvironment: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Azure blob environment.",
			},
			consts.FieldAzureEndpoint: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Azure blob storage endpoint. This is typically only set when using a non-Azure implementation like Azurite.",
			},
			consts.FieldAzureClientID: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Azure client ID for authentication. Required when azure_auth_mode is 'managed'. " +
					"Requires Vault Enterprise 1.18.0+.",
			},
			consts.FieldAzureAuthMode: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "Azure authentication mode. Required for azure-blob storage. " +
					"Possible values are 'shared', 'managed', or 'environment'. " +
					"Requires Vault Enterprise 1.18.0+.",
			},
			consts.FieldOCIAuthMode: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "OCI authentication mode. Required for oracle-oci storage. " +
					"Possible values are 'oke_workload_identity', 'instance_principal', 'resource_principal', or 'api_key'. " +
					"Requires Vault Enterprise 2.3.0+.",
			},
			consts.FieldOCIRegion: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI region the bucket is in.",
			},
			consts.FieldOCINamespace: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI Object Storage namespace.",
			},
			consts.FieldOCIBucket: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI Object Storage bucket to write snapshots to.",
			},
			consts.FieldOCIEndpoint: schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "OCI Object Storage endpoint, an https URL with a host. " +
					"Typically only set for private endpoints or dedicated regions.",
			},
			consts.FieldOCIKMSKeyID: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCID of the OCI Vault key used for server-side encryption.",
			},
			consts.FieldOCITenancyOCID: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI tenancy OCID. Required when oci_auth_mode is 'api_key'.",
			},
			consts.FieldOCIUserOCID: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI user OCID. Required when oci_auth_mode is 'api_key'.",
			},
			consts.FieldOCIFingerprint: schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "OCI API key fingerprint. Required when oci_auth_mode is 'api_key'.",
			},
			consts.FieldOCIPrivateKeyWO: schema.StringAttribute{
				Optional:  true,
				WriteOnly: true,
				Sensitive: true,
				MarkdownDescription: "PEM-encoded OCI API private key. Required when oci_auth_mode is 'api_key'. " +
					"Write-only: never stored in state.",
			},
			consts.FieldOCIPrivateKeyPassphraseWO: schema.StringAttribute{
				Optional:  true,
				WriteOnly: true,
				Sensitive: true,
				MarkdownDescription: "Passphrase for oci_private_key_wo. Only used when oci_auth_mode is 'api_key'. " +
					"Write-only: never stored in state.",
			},
		},
		MarkdownDescription: "Manages Raft Snapshot Agent Configuration.",
	}

	base.MustAddLegacyBaseSchema(&resp.Schema)
}

// ModifyPlan implements resource.ResourceWithModifyPlan to detect write-only secret changes.
func (r *RaftSnapshotAgentConfigResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Skip on destroy (no plan)
	if req.Plan.Raw.IsNull() {
		return
	}

	// Check if user manually set secrets_wo_version in config
	var configVersion *int64
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), &configVersion)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if configVersion != nil {
		// Manual mode: user controls the version, don't auto-detect
		return
	}

	// Auto mode: compare hashes to detect write-only value changes
	newHash := r.calculateSecretsHash(ctx, req.Config)
	if newHash == "" {
		// No write-only secrets set — resolve Computed unknown to null
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), types.Int64Null())...)
		return
	}

	// On Create (no prior state), set initial version to 1
	if req.State.Raw.IsNull() {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), int64(1))...)
		return
	}

	// On Update, compare hashes
	oldHashBytes, diags := req.Private.GetKey(ctx, privateStateKeySecretsHash)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	oldHash := ""
	if oldHashBytes != nil {
		if err := json.Unmarshal(oldHashBytes, &oldHash); err != nil {
			resp.Diagnostics.AddError("Failed to decode secrets hash", err.Error())
			return
		}
	}

	if newHash != oldHash {
		// Hash changed — increment version in plan
		var stateVersion types.Int64
		resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), &stateVersion)...)
		if resp.Diagnostics.HasError() {
			return
		}

		currentVersion := int64(0)
		if !stateVersion.IsNull() && !stateVersion.IsUnknown() {
			currentVersion = stateVersion.ValueInt64()
		}
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), currentVersion+1)...)
	}
}

// calculateSecretsHash computes a SHA-256 hash of all write-only secret values from config.
func (r *RaftSnapshotAgentConfigResource) calculateSecretsHash(ctx context.Context, config tfsdk.Config) string {
	var awsSecretWO, ociPrivateKeyWO, ociPassphraseWO *string
	config.GetAttribute(ctx, path.Root(consts.FieldAWSSecretAccessKeyWO), &awsSecretWO)
	config.GetAttribute(ctx, path.Root(consts.FieldOCIPrivateKeyWO), &ociPrivateKeyWO)
	config.GetAttribute(ctx, path.Root(consts.FieldOCIPrivateKeyPassphraseWO), &ociPassphraseWO)

	if awsSecretWO == nil && ociPrivateKeyWO == nil && ociPassphraseWO == nil {
		return ""
	}

	// The AWS entry is written first and unseparated so existing AWS-only hashes stay unchanged.
	h := sha256.New()
	if awsSecretWO != nil {
		h.Write([]byte("aws_secret_access_key_wo:" + *awsSecretWO))
	}
	if ociPrivateKeyWO != nil {
		h.Write([]byte("\noci_private_key_wo:" + *ociPrivateKeyWO))
	}
	if ociPassphraseWO != nil {
		h.Write([]byte("\noci_private_key_passphrase_wo:" + *ociPassphraseWO))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Create is called during the terraform apply command
func (r *RaftSnapshotAgentConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data RaftSnapshotAgentConfigModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	name := data.Name.ValueString()
	vaultPath := fmt.Sprintf(raftSnapshotAutoPath, name)

	// Read write-only values from config
	woSecrets := r.readWriteOnlySecrets(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	config, diags := r.buildConfig(data, woSecrets)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, fmt.Sprintf("Configuring automatic snapshots: %q", name))
	if _, err = vaultClient.Logical().WriteWithContext(ctx, vaultPath, config); err != nil {
		resp.Diagnostics.AddError(
			errutil.VaultCreateErr(fmt.Errorf("error writing %q: %s", vaultPath, err)),
		)
		return
	}
	tflog.Debug(ctx, fmt.Sprintf("Configured automatic snapshots: %q", name))

	data.ID = types.StringValue(name)

	// Store hash in private state if using auto-managed mode
	r.storeSecretsHash(ctx, req.Config, resp.Private, &resp.Diagnostics)

	resp.Diagnostics.Append(r.readIntoModel(ctx, vaultClient, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Read is called during the terraform apply, terraform plan, and terraform refresh commands
func (r *RaftSnapshotAgentConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data RaftSnapshotAgentConfigModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	diags := r.readIntoModel(ctx, vaultClient, &data)
	// If readIntoModel cleared the ID, the resource was not found
	if data.ID.ValueString() == "" {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Update is called during the terraform apply command
func (r *RaftSnapshotAgentConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data RaftSnapshotAgentConfigModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	name := data.Name.ValueString()
	vaultPath := fmt.Sprintf(raftSnapshotAutoPath, name)

	// Read write-only values from config
	woSecrets := r.readWriteOnlySecrets(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	config, diags := r.buildConfig(data, woSecrets)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, fmt.Sprintf("Updating automatic snapshots: %q", name))
	if _, err = vaultClient.Logical().WriteWithContext(ctx, vaultPath, config); err != nil {
		resp.Diagnostics.AddError(
			errutil.VaultUpdateErr(fmt.Errorf("error writing %q: %s", vaultPath, err)),
		)
		return
	}
	tflog.Debug(ctx, fmt.Sprintf("Updated automatic snapshots: %q", name))

	data.ID = types.StringValue(name)

	// Update hash in private state
	r.storeSecretsHash(ctx, req.Config, resp.Private, &resp.Diagnostics)

	resp.Diagnostics.Append(r.readIntoModel(ctx, vaultClient, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Delete is called during the terraform apply command
func (r *RaftSnapshotAgentConfigResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data RaftSnapshotAgentConfigModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	name := data.ID.ValueString()
	path := fmt.Sprintf(raftSnapshotAutoPath, name)

	tflog.Debug(ctx, fmt.Sprintf("Removing Raft Snapshot Agent Config: %q", name))

	_, err = vaultClient.Logical().DeleteWithContext(ctx, path)
	if err != nil && util.Is404(err) {
		tflog.Warn(ctx, fmt.Sprintf("%q not found, removing from state", name))
		return
	}
	if err != nil {
		resp.Diagnostics.AddError(
			errutil.VaultDeleteErr(fmt.Errorf("error removing raft snapshot agent config from %q: %s", path, err)),
		)
		return
	}
	tflog.Debug(ctx, fmt.Sprintf("Removed raft snapshot agent config: %q", name))
}

// writeOnlySecrets holds write-only secret values read from config.
type writeOnlySecrets struct {
	AWSSecretAccessKey      string
	OCIPrivateKey           string
	OCIPrivateKeyPassphrase string
}

// readWriteOnlySecrets reads write-only attribute values from the config.
func (r *RaftSnapshotAgentConfigResource) readWriteOnlySecrets(ctx context.Context, config tfsdk.Config, diags *diag.Diagnostics) writeOnlySecrets {
	var s writeOnlySecrets
	var awsSecretWO, ociPrivateKeyWO, ociPassphraseWO *string
	diags.Append(config.GetAttribute(ctx, path.Root(consts.FieldAWSSecretAccessKeyWO), &awsSecretWO)...)
	diags.Append(config.GetAttribute(ctx, path.Root(consts.FieldOCIPrivateKeyWO), &ociPrivateKeyWO)...)
	diags.Append(config.GetAttribute(ctx, path.Root(consts.FieldOCIPrivateKeyPassphraseWO), &ociPassphraseWO)...)
	if awsSecretWO != nil {
		s.AWSSecretAccessKey = *awsSecretWO
	}
	if ociPrivateKeyWO != nil {
		s.OCIPrivateKey = *ociPrivateKeyWO
	}
	if ociPassphraseWO != nil {
		s.OCIPrivateKeyPassphrase = *ociPassphraseWO
	}
	return s
}

// storeSecretsHash calculates and stores the hash of write-only secrets in private state.
func (r *RaftSnapshotAgentConfigResource) storeSecretsHash(ctx context.Context, config tfsdk.Config, private privateStateSetter, diags *diag.Diagnostics) {
	// Check if user manually set the version (manual mode = no hash storage)
	var configVersion *int64
	diags.Append(config.GetAttribute(ctx, path.Root(consts.FieldSecretsWOVersion), &configVersion)...)
	if diags.HasError() || configVersion != nil {
		return
	}

	hash := r.calculateSecretsHash(ctx, config)
	if hash != "" {
		hashJSON, err := json.Marshal(hash)
		if err != nil {
			diags.AddError("Failed to encode secrets hash", err.Error())
			return
		}
		diags.Append(private.SetKey(ctx, privateStateKeySecretsHash, hashJSON)...)
	}
}

// privateStateSetter is an interface for setting private state keys,
// satisfied by both resource.CreateResponse.Private and resource.UpdateResponse.Private.
type privateStateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

var writeOnlySecretFields = []string{
	consts.FieldAWSSecretAccessKeyWO,
	consts.FieldOCIPrivateKeyWO,
	consts.FieldOCIPrivateKeyPassphraseWO,
}

// secretsWOVersionValidator requires at least one write-only secret when secrets_wo_version is set.
type secretsWOVersionValidator struct{}

func (v secretsWOVersionValidator) Description(_ context.Context) string {
	return fmt.Sprintf("Ensure that at least one of %q is set when this attribute is set", writeOnlySecretFields)
}

func (v secretsWOVersionValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v secretsWOVersionValidator) ValidateInt64(ctx context.Context, req fwvalidator.Int64Request, resp *fwvalidator.Int64Response) {
	if req.ConfigValue.IsNull() {
		return
	}

	for _, field := range writeOnlySecretFields {
		var val types.String
		diags := req.Config.GetAttribute(ctx, path.Root(field), &val)
		resp.Diagnostics.Append(diags...)
		if diags.HasError() {
			return
		}
		if !val.IsNull() {
			return
		}
	}

	resp.Diagnostics.AddAttributeError(
		req.Path,
		"Invalid Attribute Combination",
		fmt.Sprintf("At least one of %q must be specified when %q is specified", writeOnlySecretFields, req.Path),
	)
}

// buildConfig constructs the Vault API request payload from the model
func (r *RaftSnapshotAgentConfigResource) buildConfig(data RaftSnapshotAgentConfigModel, wo writeOnlySecrets) (map[string]interface{}, diag.Diagnostics) {
	var diags diag.Diagnostics
	storageType := data.StorageType.ValueString()

	config := map[string]interface{}{
		consts.FieldInterval:    data.IntervalSeconds.ValueInt64(),
		consts.FieldRetain:      data.Retain.ValueInt64(),
		consts.FieldPathPrefix:  data.PathPrefix.ValueString(),
		consts.FieldFilePrefix:  data.FilePrefix.ValueString(),
		consts.FieldStorageType: storageType,
	}

	// Add autoload_enabled if set and version is supported (Vault 1.21.0+)
	if provider.IsAPISupported(r.Meta(), provider.VaultVersion121) {
		if !data.AutoloadEnabled.IsNull() && !data.AutoloadEnabled.IsUnknown() {
			config[consts.FieldAutoloadEnabled] = data.AutoloadEnabled.ValueBool()
		}
	}

	if storageType == "local" {
		if !data.LocalMaxSpace.IsNull() && !data.LocalMaxSpace.IsUnknown() && data.LocalMaxSpace.ValueInt64() != 0 {
			config[consts.FieldLocalMaxSpace] = data.LocalMaxSpace.ValueInt64()
		} else {
			diags.AddError("Invalid Configuration", "specified local storage without setting local_max_space")
			return nil, diags
		}
	}

	if storageType == "aws-s3" {
		if !data.AWSS3Bucket.IsNull() && data.AWSS3Bucket.ValueString() != "" {
			config[consts.FieldAWSS3Bucket] = data.AWSS3Bucket.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified aws-s3 storage without setting aws_s3_bucket")
			return nil, diags
		}
		if !data.AWSS3Region.IsNull() && data.AWSS3Region.ValueString() != "" {
			config[consts.FieldAWSS3Region] = data.AWSS3Region.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified aws-s3 storage without setting aws_s3_region")
			return nil, diags
		}
		setStringIfSet(config, consts.FieldAWSAccessKeyID, data.AWSAccessKeyID)
		// Prefer write-only secret, fall back to legacy field
		if wo.AWSSecretAccessKey != "" {
			config[consts.FieldAWSSecretAccessKey] = wo.AWSSecretAccessKey
		} else {
			setStringIfSet(config, consts.FieldAWSSecretAccessKey, data.AWSSecretAccessKey)
		}
		setStringIfSet(config, consts.FieldAWSSessionToken, data.AWSSessionToken)
		setStringIfSet(config, consts.FieldAWSS3Endpoint, data.AWSS3Endpoint)
		setBoolIfSet(config, consts.FieldAWSS3DisableTLS, data.AWSS3DisableTLS)
		setBoolIfSet(config, consts.FieldAWSS3ForcePathStyle, data.AWSS3ForcePathStyle)
		setBoolIfSet(config, consts.FieldAWSS3EnableKMS, data.AWSS3EnableKMS)
		setBoolIfSet(config, consts.FieldAWSS3ServerSideEncryption, data.AWSS3ServerSideEncryption)
		setStringIfSet(config, consts.FieldAWSS3KMSKey, data.AWSS3KMSKey)
	}

	if storageType == "google-gcs" {
		if !data.GoogleGCSBucket.IsNull() && data.GoogleGCSBucket.ValueString() != "" {
			config[consts.FieldGoogleGCSBucket] = data.GoogleGCSBucket.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified google-gcs storage without setting google_gcs_bucket")
			return nil, diags
		}
		setStringIfSet(config, consts.FieldGoogleServiceAccountKey, data.GoogleServiceAccountKey)
		setStringIfSet(config, consts.FieldGoogleEndpoint, data.GoogleEndpoint)
		setBoolIfSet(config, consts.FieldGoogleDisableTLS, data.GoogleDisableTLS)
	}

	if storageType == "azure-blob" {
		if !data.AzureContainerName.IsNull() && data.AzureContainerName.ValueString() != "" {
			config[consts.FieldAzureContainerName] = data.AzureContainerName.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified azure-blob storage without setting azure_container_name")
			return nil, diags
		}
		setStringIfSet(config, consts.FieldAzureAccountName, data.AzureAccountName)
		setStringIfSet(config, consts.FieldAzureAccountKey, data.AzureAccountKey)
		setStringIfSet(config, consts.FieldAzureBlobEnvironment, data.AzureBlobEnvironment)
		setStringIfSet(config, consts.FieldAzureEndpoint, data.AzureEndpoint)

		// Add azure_client_id and azure_auth_mode if version is supported (Vault 1.18.0+)
		if provider.IsAPISupported(r.Meta(), provider.VaultVersion118) {
			setStringIfSet(config, consts.FieldAzureClientID, data.AzureClientID)
			setStringIfSet(config, consts.FieldAzureAuthMode, data.AzureAuthMode)
		}
	}

	// Oracle OCI configuration requires Vault 2.3.0+
	if storageType == "oracle-oci" && provider.IsAPISupported(r.Meta(), provider.VaultVersion230) {
		if !data.OCIBucket.IsNull() && data.OCIBucket.ValueString() != "" {
			config[consts.FieldOCIBucket] = data.OCIBucket.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified oracle-oci storage without setting oci_bucket")
			return nil, diags
		}
		if !data.OCIRegion.IsNull() && data.OCIRegion.ValueString() != "" {
			config[consts.FieldOCIRegion] = data.OCIRegion.ValueString()
		} else {
			diags.AddError("Invalid Configuration", "specified oracle-oci storage without setting oci_region")
			return nil, diags
		}
		setStringIfSet(config, consts.FieldOCIAuthMode, data.OCIAuthMode)
		setStringIfSet(config, consts.FieldOCINamespace, data.OCINamespace)
		setStringIfSet(config, consts.FieldOCIEndpoint, data.OCIEndpoint)
		setStringIfSet(config, consts.FieldOCIKMSKeyID, data.OCIKMSKeyID)
		setStringIfSet(config, consts.FieldOCITenancyOCID, data.OCITenancyOCID)
		setStringIfSet(config, consts.FieldOCIUserOCID, data.OCIUserOCID)
		setStringIfSet(config, consts.FieldOCIFingerprint, data.OCIFingerprint)
		if wo.OCIPrivateKey != "" {
			config[consts.FieldOCIPrivateKey] = wo.OCIPrivateKey
		}
		if wo.OCIPrivateKeyPassphrase != "" {
			config[consts.FieldOCIPrivateKeyPassphrase] = wo.OCIPrivateKeyPassphrase
		}
	}

	return config, diags
}

// readIntoModel reads the config from Vault and populates the data model.
// If the resource is not found, the ID is cleared to signal removal from state.
func (r *RaftSnapshotAgentConfigResource) readIntoModel(ctx context.Context, vaultClient *api.Client, data *RaftSnapshotAgentConfigModel) diag.Diagnostics {
	var diags diag.Diagnostics

	name := data.ID.ValueString()
	configPath := fmt.Sprintf(raftSnapshotAutoPath, name)
	tflog.Debug(ctx, fmt.Sprintf("Reading %q", configPath))

	resp, err := vaultClient.Logical().ReadWithContext(ctx, configPath)
	if resp == nil || (err != nil && util.Is404(err)) {
		tflog.Warn(ctx, fmt.Sprintf("%q not found, removing from state", name))
		data.ID = types.StringValue("")
		return diags
	}
	if err != nil {
		diags.AddError(errutil.VaultReadErr(fmt.Errorf("error reading %q: %s", configPath, err)))
		return diags
	}

	data.Name = types.StringValue(name)
	data.ID = types.StringValue(name)

	readStringField(resp.Data, consts.FieldStorageType, &data.StorageType)
	readStringField(resp.Data, consts.FieldPathPrefix, &data.PathPrefix)
	readStringField(resp.Data, consts.FieldFilePrefix, &data.FilePrefix)
	readInt64Field(resp.Data, consts.FieldInterval, &data.IntervalSeconds)
	readInt64Field(resp.Data, consts.FieldRetain, &data.Retain)

	// Only read autoload_enabled if version is supported (Vault 1.21.0+)
	if provider.IsAPISupported(r.Meta(), provider.VaultVersion121) {
		readBoolField(resp.Data, consts.FieldAutoloadEnabled, &data.AutoloadEnabled)
	}

	readInt64Field(resp.Data, consts.FieldLocalMaxSpace, &data.LocalMaxSpace)

	// AWS fields
	readStringField(resp.Data, consts.FieldAWSS3Bucket, &data.AWSS3Bucket)
	readStringField(resp.Data, consts.FieldAWSS3Region, &data.AWSS3Region)
	readStringField(resp.Data, consts.FieldAWSAccessKeyID, &data.AWSAccessKeyID)
	// Only read the legacy secret field from API if the user set it in config.
	// When using aws_secret_access_key_wo, this field is null in plan and must stay null.
	if !data.AWSSecretAccessKey.IsNull() {
		readStringField(resp.Data, consts.FieldAWSSecretAccessKey, &data.AWSSecretAccessKey)
	}
	readStringField(resp.Data, consts.FieldAWSSessionToken, &data.AWSSessionToken)
	readStringField(resp.Data, consts.FieldAWSS3Endpoint, &data.AWSS3Endpoint)
	readBoolField(resp.Data, consts.FieldAWSS3DisableTLS, &data.AWSS3DisableTLS)
	readBoolField(resp.Data, consts.FieldAWSS3ForcePathStyle, &data.AWSS3ForcePathStyle)
	readBoolField(resp.Data, consts.FieldAWSS3EnableKMS, &data.AWSS3EnableKMS)
	readBoolField(resp.Data, consts.FieldAWSS3ServerSideEncryption, &data.AWSS3ServerSideEncryption)
	readStringField(resp.Data, consts.FieldAWSS3KMSKey, &data.AWSS3KMSKey)

	// Google fields
	readStringField(resp.Data, consts.FieldGoogleGCSBucket, &data.GoogleGCSBucket)
	readStringField(resp.Data, consts.FieldGoogleServiceAccountKey, &data.GoogleServiceAccountKey)

	// Vault returns 'false' for google_endpoint instead of null
	if val, ok := resp.Data[consts.FieldGoogleEndpoint]; ok && val != false {
		if s, ok := val.(string); ok {
			data.GoogleEndpoint = types.StringValue(s)
		}
	}

	readBoolField(resp.Data, consts.FieldGoogleDisableTLS, &data.GoogleDisableTLS)

	// Azure fields
	readStringField(resp.Data, consts.FieldAzureContainerName, &data.AzureContainerName)
	readStringField(resp.Data, consts.FieldAzureAccountName, &data.AzureAccountName)
	readStringField(resp.Data, consts.FieldAzureAccountKey, &data.AzureAccountKey)
	readStringField(resp.Data, consts.FieldAzureBlobEnvironment, &data.AzureBlobEnvironment)
	readStringField(resp.Data, consts.FieldAzureEndpoint, &data.AzureEndpoint)

	// Only read azure_client_id and azure_auth_mode if version is supported (Vault 1.18.0+)
	if provider.IsAPISupported(r.Meta(), provider.VaultVersion118) {
		readStringField(resp.Data, consts.FieldAzureClientID, &data.AzureClientID)
		readStringField(resp.Data, consts.FieldAzureAuthMode, &data.AzureAuthMode)
	}

	// The OCI private key and passphrase are never returned by Vault.
	if provider.IsAPISupported(r.Meta(), provider.VaultVersion230) {
		readStringField(resp.Data, consts.FieldOCIAuthMode, &data.OCIAuthMode)
		readStringField(resp.Data, consts.FieldOCIRegion, &data.OCIRegion)
		readStringField(resp.Data, consts.FieldOCINamespace, &data.OCINamespace)
		readStringField(resp.Data, consts.FieldOCIBucket, &data.OCIBucket)
		readStringField(resp.Data, consts.FieldOCIEndpoint, &data.OCIEndpoint)
		readStringField(resp.Data, consts.FieldOCIKMSKeyID, &data.OCIKMSKeyID)
		readStringField(resp.Data, consts.FieldOCITenancyOCID, &data.OCITenancyOCID)
		readStringField(resp.Data, consts.FieldOCIUserOCID, &data.OCIUserOCID)
		readStringField(resp.Data, consts.FieldOCIFingerprint, &data.OCIFingerprint)
	}

	return diags
}

// readStringField reads a string value from a Vault response data map into a types.String.
// If the target is currently null and the API returns an empty string, the null is preserved
// to avoid "inconsistent result after apply" errors for optional fields.
func readStringField(data map[string]interface{}, key string, target *types.String) {
	if val, ok := data[key]; ok {
		if s, ok := val.(string); ok {
			if s == "" && target.IsNull() {
				return
			}
			*target = types.StringValue(s)
		}
	}
}

// readInt64Field reads a numeric value from a Vault response data map into a types.Int64.
// Vault API returns json.Number for numeric fields.
// If the target is currently null and the API returns zero, the null is preserved.
func readInt64Field(data map[string]interface{}, key string, target *types.Int64) {
	if val, ok := data[key]; ok {
		switch v := val.(type) {
		case json.Number:
			if i, err := v.Int64(); err == nil {
				if i == 0 && target.IsNull() {
					return
				}
				*target = types.Int64Value(i)
			}
		case float64:
			if int64(v) == 0 && target.IsNull() {
				return
			}
			*target = types.Int64Value(int64(v))
		}
	}
}

// readBoolField reads a bool value from a Vault response data map into a types.Bool.
// If the target is currently null and the API returns false, the null is preserved
// to avoid "inconsistent result after apply" errors for optional-only bool fields.
func readBoolField(data map[string]interface{}, key string, target *types.Bool) {
	if val, ok := data[key]; ok {
		if b, ok := val.(bool); ok {
			if !b && target.IsNull() {
				return
			}
			*target = types.BoolValue(b)
		}
	}
}

// setStringIfSet adds a string value to the config map if it's set (not null/unknown)
func setStringIfSet(config map[string]interface{}, key string, val types.String) {
	if !val.IsNull() && !val.IsUnknown() {
		config[key] = val.ValueString()
	}
}

// setBoolIfSet adds a bool value to the config map if it's set (not null/unknown)
func setBoolIfSet(config map[string]interface{}, key string, val types.Bool) {
	if !val.IsNull() && !val.IsUnknown() {
		config[key] = val.ValueBool()
	}
}
