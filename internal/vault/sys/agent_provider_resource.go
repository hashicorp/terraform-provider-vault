// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/validators"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/util"
	"github.com/hashicorp/vault/api"
)

const (
	agentProviderPath               = "agent-registry/providers/%s/%s"
	agentProviderCredentialsHashKey = "agent_provider_credentials_hash"
	agentProviderDeleteTimeout      = 10 * time.Minute
	agentProviderDeletePollPeriod   = 2 * time.Second
)

var (
	_ resource.ResourceWithConfigure   = &AgentProviderResource{}
	_ resource.ResourceWithImportState = &AgentProviderResource{}
	_ resource.ResourceWithModifyPlan  = &AgentProviderResource{}
)

type AgentProviderResource struct {
	base.ResourceWithConfigure
	base.WithImportByID
}

type AgentProviderResourceModel struct {
	base.BaseModel

	ID                    types.String `tfsdk:"id"`
	Type                  types.String `tfsdk:"type"`
	Name                  types.String `tfsdk:"name"`
	Enabled               types.Bool   `tfsdk:"enabled"`
	SyncFrequency         types.String `tfsdk:"sync_frequency"`
	VerifyConnection      types.Bool   `tfsdk:"verify_connection"`
	AccessKeyID           types.String `tfsdk:"access_key_id"`
	SecretAccessKey       types.String `tfsdk:"secret_access_key"`
	RoleARN               types.String `tfsdk:"role_arn"`
	ExternalID            types.String `tfsdk:"external_id"`
	Region                types.String `tfsdk:"region"`
	IdentityTokenAudience types.String `tfsdk:"identity_token_audience"`
	IdentityTokenKey      types.String `tfsdk:"identity_token_key"`
	IdentityTokenTTL      types.String `tfsdk:"identity_token_ttl"`
	CreatedAt             types.String `tfsdk:"created_at"`
	LastUpdatedAt         types.String `tfsdk:"last_updated_at"`
	CredentialsWOVersion  types.Int64  `tfsdk:"credentials_wo_version"`
}

func NewAgentProviderResource() resource.Resource {
	return &AgentProviderResource{}
}

func (r *AgentProviderResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_provider"
}

func (r *AgentProviderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	writeOnlyString := func(description string) schema.StringAttribute {
		return schema.StringAttribute{
			Optional:            true,
			WriteOnly:           true,
			Sensitive:           true,
			MarkdownDescription: description + " This value is write-only and is never stored in Terraform state.",
		}
	}

	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldID: schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Provider identifier in the format `<type>/<name>`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"type": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The external provider type. Currently only `aws` is supported.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.OneOf("aws")},
			},
			consts.FieldName: schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The name of the provider configuration.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Whether Vault synchronizes agents from this provider. Defaults to `false`.",
			},
			"sync_frequency": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("24h"),
				MarkdownDescription: "How often Vault synchronizes agents from this provider. Must be at least `1h`. Defaults to `24h`.",
				Validators:          []validator.String{providerSyncFrequencyValidator{}},
			},
			"verify_connection": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether to verify provider authentication before saving each create or update. Defaults to `true`; set to `false` to skip verification.",
			},
			"access_key_id":           writeOnlyString("AWS access key ID."),
			"secret_access_key":       writeOnlyString("AWS secret access key."),
			"role_arn":                writeOnlyString("AWS role ARN used for workload identity federation or external ID credentials."),
			"external_id":             writeOnlyString("External ID used when assuming the configured AWS role."),
			"region":                  writeOnlyString("AWS region for provider API requests."),
			"identity_token_audience": writeOnlyString("Audience for Vault-issued workload identity tokens used with AWS workload identity federation."),
			"identity_token_key":      writeOnlyString("Signing key for Vault-issued workload identity tokens. Defaults to the Vault-selected key."),
			"identity_token_ttl": schema.StringAttribute{
				Optional:            true,
				WriteOnly:           true,
				Sensitive:           true,
				MarkdownDescription: "Lifetime of Vault-issued workload identity tokens as a duration such as `1h`. This value is write-only and is never stored in Terraform state.",
				Validators:          []validator.String{validators.DurationValidator()},
			},
			"credentials_wo_version": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Provider-managed version that detects changes to write-only credentials.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Timestamp when the provider configuration was created.",
			},
			"last_updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Timestamp when the provider configuration was last updated.",
			},
		},
		MarkdownDescription: "Manages an agent provider configuration in Vault Enterprise.",
	}

	base.MustAddBaseSchema(&resp.Schema)
}

func (r *AgentProviderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}

	var configData AgentProviderResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &configData)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if hasUnknownAgentProviderCredentials(configData) {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("credentials_wo_version"), types.Int64Unknown())...)
		return
	}

	newHash := agentProviderCredentialsHash(configData)
	if req.State.Raw.IsNull() {
		if newHash != "" {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("credentials_wo_version"), int64(1))...)
		} else {
			resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("credentials_wo_version"), types.Int64Null())...)
		}
		return
	}

	oldHash, diags := agentProviderCredentialsHashFromPrivate(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if newHash == oldHash {
		return
	}

	var currentVersion types.Int64
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("credentials_wo_version"), &currentVersion)...)
	if resp.Diagnostics.HasError() {
		return
	}
	nextVersion := int64(1)
	if !currentVersion.IsNull() && !currentVersion.IsUnknown() {
		nextVersion = currentVersion.ValueInt64() + 1
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("credentials_wo_version"), nextVersion)...)
}

func (r *AgentProviderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AgentProviderResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !provider.IsEnterpriseSupported(r.Meta()) {
		resp.Diagnostics.AddError("Enterprise Feature Required", "Agent provider configurations are only available in Vault Enterprise")
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}
	var configData AgentProviderResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &configData)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if hasUnknownAgentProviderCredentials(configData) {
		resp.Diagnostics.AddError("Unknown Provider Credentials", "Provider credentials must be known before creating the agent provider.")
		return
	}

	providerType, name := data.Type.ValueString(), data.Name.ValueString()
	apiPath := fmt.Sprintf(agentProviderPath, providerType, name)
	if _, err := vaultClient.Logical().WriteWithContext(ctx, apiPath, agentProviderPayload(data, configData, true)); err != nil {
		resp.Diagnostics.AddError(errutil.VaultCreateErr(err))
		return
	}

	data.ID = types.StringValue(providerType + "/" + name)
	hash := agentProviderCredentialsHash(configData)
	if hash == "" {
		data.CredentialsWOVersion = types.Int64Null()
	} else {
		data.CredentialsWOVersion = types.Int64Value(1)
	}
	if !storeAgentProviderCredentialsHash(ctx, hash, resp.Private, &resp.Diagnostics) {
		return
	}
	if !r.readFromVault(ctx, vaultClient, &data, &resp.Diagnostics) {
		if !resp.Diagnostics.HasError() {
			resp.Diagnostics.AddError(errutil.VaultReadResponseNil())
		}
		return
	}
	clearAgentProviderWriteOnlyFields(&data)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentProviderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data AgentProviderResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	found := r.readFromVault(ctx, vaultClient, &data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !found {
		tflog.Warn(ctx, "Agent provider configuration not found, removing from state")
		resp.State.RemoveResource(ctx)
		return
	}
	clearAgentProviderWriteOnlyFields(&data)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentProviderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data AgentProviderResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}
	var configData AgentProviderResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &configData)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if hasUnknownAgentProviderCredentials(configData) {
		resp.Diagnostics.AddError("Unknown Provider Credentials", "Provider credentials must be known before updating the agent provider.")
		return
	}

	var priorState AgentProviderResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &priorState)...)
	if resp.Diagnostics.HasError() {
		return
	}
	oldHash, diags := agentProviderCredentialsHashFromPrivate(ctx, req.Private)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	newHash := agentProviderCredentialsHash(configData)
	updateCredentials := newHash != oldHash

	apiPath := fmt.Sprintf(agentProviderPath, data.Type.ValueString(), data.Name.ValueString())
	if _, err := vaultClient.Logical().WriteWithContext(ctx, apiPath, agentProviderPayload(data, configData, updateCredentials)); err != nil {
		resp.Diagnostics.AddError(errutil.VaultUpdateErr(err))
		return
	}
	if !storeAgentProviderCredentialsHash(ctx, newHash, resp.Private, &resp.Diagnostics) {
		return
	}
	if updateCredentials && !priorState.CredentialsWOVersion.IsNull() && !priorState.CredentialsWOVersion.IsUnknown() {
		data.CredentialsWOVersion = types.Int64Value(priorState.CredentialsWOVersion.ValueInt64() + 1)
	} else if updateCredentials {
		data.CredentialsWOVersion = types.Int64Value(1)
	} else {
		data.CredentialsWOVersion = priorState.CredentialsWOVersion
	}
	if !r.readFromVault(ctx, vaultClient, &data, &resp.Diagnostics) {
		if !resp.Diagnostics.HasError() {
			resp.Diagnostics.AddError(errutil.VaultReadResponseNil())
		}
		return
	}
	clearAgentProviderWriteOnlyFields(&data)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgentProviderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data AgentProviderResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	apiPath := fmt.Sprintf(agentProviderPath, data.Type.ValueString(), data.Name.ValueString())
	if err := waitForAgentProviderDeletion(ctx, vaultClient, apiPath); err != nil {
		resp.Diagnostics.AddError(errutil.VaultDeleteErr(err))
	}
}

func (r *AgentProviderResource) readFromVault(ctx context.Context, vaultClient *api.Client, data *AgentProviderResourceModel, diags *diag.Diagnostics) bool {
	providerType, name, err := agentProviderIDParts(data.ID.ValueString())
	if err != nil {
		diags.AddError("Invalid Agent Provider ID", err.Error())
		return false
	}
	apiPath := fmt.Sprintf(agentProviderPath, providerType, name)
	vaultResp, err := vaultClient.Logical().ReadWithContext(ctx, apiPath)
	if err != nil {
		if util.Is404(err) {
			return false
		}
		diags.AddError(errutil.VaultReadErr(err))
		return false
	}
	if vaultResp == nil || vaultResp.Data == nil {
		return false
	}

	data.ID = types.StringValue(providerType + "/" + name)
	data.Type = types.StringValue(providerType)
	data.Name = types.StringValue(name)
	if value, ok := vaultResp.Data["enabled"].(bool); ok {
		data.Enabled = types.BoolValue(value)
	}
	if value, ok := agentProviderResponseString(vaultResp.Data["created_at"]); ok {
		data.CreatedAt = types.StringValue(value)
	}
	if value, ok := agentProviderResponseString(vaultResp.Data["last_updated_at"]); ok {
		data.LastUpdatedAt = types.StringValue(value)
	}
	if value, ok := vaultResp.Data["sync_frequency"]; ok {
		frequency, err := agentProviderFrequency(value, data.SyncFrequency)
		if err != nil {
			diags.AddError("Unable to parse provider sync frequency", err.Error())
			return false
		}
		data.SyncFrequency = types.StringValue(frequency)
	}
	return true
}

func agentProviderPayload(data, config AgentProviderResourceModel, includeCredentials bool) map[string]interface{} {
	payload := map[string]interface{}{
		"verify_connection": data.VerifyConnection.ValueBool(),
	}
	if !data.Enabled.IsNull() && !data.Enabled.IsUnknown() {
		payload["enabled"] = data.Enabled.ValueBool()
	}
	if !data.SyncFrequency.IsNull() && !data.SyncFrequency.IsUnknown() {
		payload["sync_frequency"] = data.SyncFrequency.ValueString()
	}
	if includeCredentials {
		for name, value := range map[string]types.String{
			"access_key_id":           config.AccessKeyID,
			"secret_access_key":       config.SecretAccessKey,
			"role_arn":                config.RoleARN,
			"external_id":             config.ExternalID,
			"region":                  config.Region,
			"identity_token_audience": config.IdentityTokenAudience,
			"identity_token_key":      config.IdentityTokenKey,
			"identity_token_ttl":      config.IdentityTokenTTL,
		} {
			if !value.IsNull() && !value.IsUnknown() {
				payload[name] = value.ValueString()
			}
		}
	}
	return payload
}

func hasUnknownAgentProviderCredentials(data AgentProviderResourceModel) bool {
	for _, field := range []types.String{
		data.AccessKeyID, data.SecretAccessKey, data.RoleARN, data.ExternalID,
		data.Region, data.IdentityTokenAudience, data.IdentityTokenKey, data.IdentityTokenTTL,
	} {
		if field.IsUnknown() {
			return true
		}
	}
	return false
}

func clearAgentProviderWriteOnlyFields(data *AgentProviderResourceModel) {
	for _, field := range []*types.String{
		&data.AccessKeyID, &data.SecretAccessKey, &data.RoleARN, &data.ExternalID,
		&data.Region, &data.IdentityTokenAudience, &data.IdentityTokenKey, &data.IdentityTokenTTL,
	} {
		*field = types.StringNull()
	}
}

func agentProviderCredentialsHash(data AgentProviderResourceModel) string {
	hash := sha256.New()
	hasValues := false
	for _, field := range []types.String{
		data.AccessKeyID, data.SecretAccessKey, data.RoleARN, data.ExternalID,
		data.Region, data.IdentityTokenAudience, data.IdentityTokenKey, data.IdentityTokenTTL,
	} {
		if field.IsUnknown() {
			return ""
		}
		if field.IsNull() {
			_, _ = fmt.Fprint(hash, "-;")
			continue
		}
		hasValues = true
		value := field.ValueString()
		_, _ = fmt.Fprintf(hash, "%d:%s;", len(value), value)
	}
	if !hasValues {
		return ""
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func agentProviderCredentialsHashFromPrivate(ctx context.Context, private agentProviderPrivateStateReader) (string, diag.Diagnostics) {
	var diags diag.Diagnostics
	hash, readDiags := private.GetKey(ctx, agentProviderCredentialsHashKey)
	diags.Append(readDiags...)
	if diags.HasError() || hash == nil {
		return "", diags
	}
	var value string
	if err := json.Unmarshal(hash, &value); err != nil {
		diags.AddError("Unable to read provider credential hash", err.Error())
		return "", diags
	}
	return value, diags
}

type agentProviderPrivateStateSetter interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

type agentProviderPrivateStateReader interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}

func storeAgentProviderCredentialsHash(ctx context.Context, hash string, private agentProviderPrivateStateSetter, diags *diag.Diagnostics) bool {
	encoded, err := json.Marshal(hash)
	if err != nil {
		diags.AddError("Unable to encode provider credential hash", err.Error())
		return false
	}
	diags.Append(private.SetKey(ctx, agentProviderCredentialsHashKey, encoded)...)
	return !diags.HasError()
}

func agentProviderIDParts(id string) (string, string, error) {
	parts := strings.SplitN(id, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("provider ID must be in the format <type>/<name>, got %q", id)
	}
	return parts[0], parts[1], nil
}

func agentProviderFrequency(value interface{}, configured types.String) (string, error) {
	var seconds int64
	var duration time.Duration
	secondsValue := true
	switch typed := value.(type) {
	case int:
		seconds = int64(typed)
	case int64:
		seconds = typed
	case float64:
		if math.Trunc(typed) != typed {
			return "", fmt.Errorf("sync_frequency must be a whole number of seconds, got %v", typed)
		}
		seconds = int64(typed)
	case json.Number:
		parsed, err := typed.Int64()
		if err != nil {
			return "", fmt.Errorf("sync_frequency must be an integer number of seconds: %w", err)
		}
		seconds = parsed
	case string:
		if parsed, err := strconv.ParseInt(typed, 10, 64); err == nil {
			seconds = parsed
		} else {
			var err error
			duration, err = time.ParseDuration(typed)
			if err != nil {
				return "", fmt.Errorf("sync_frequency must be seconds or a duration: %w", err)
			}
			if duration < 0 {
				return "", fmt.Errorf("sync_frequency cannot be negative: %s", typed)
			}
			secondsValue = false
		}
	default:
		return "", fmt.Errorf("unexpected sync_frequency type %T", value)
	}
	if secondsValue {
		if seconds < 0 || seconds > math.MaxInt64/int64(time.Second) {
			return "", fmt.Errorf("sync_frequency seconds are out of range: %d", seconds)
		}
		duration = time.Duration(seconds) * time.Second
	}
	if !configured.IsNull() && !configured.IsUnknown() {
		if current, err := time.ParseDuration(configured.ValueString()); err == nil && current == duration {
			return configured.ValueString(), nil
		}
	}
	return duration.String(), nil
}

func agentProviderResponseString(value interface{}) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case time.Time:
		return typed.Format(time.RFC3339Nano), true
	case fmt.Stringer:
		return typed.String(), true
	default:
		return "", false
	}
}

func waitForAgentProviderDeletion(ctx context.Context, vaultClient *api.Client, apiPath string) error {
	deleteCtx, cancel := context.WithTimeout(ctx, agentProviderDeleteTimeout)
	defer cancel()
	if _, err := vaultClient.Logical().DeleteWithContext(deleteCtx, apiPath); err != nil && !util.Is404(err) {
		return err
	}

	ticker := time.NewTicker(agentProviderDeletePollPeriod)
	defer ticker.Stop()
	for {
		resp, err := vaultClient.Logical().ReadWithContext(deleteCtx, apiPath)
		if err != nil {
			if util.Is404(err) {
				return nil
			}
			return err
		}
		if resp == nil || resp.Data == nil {
			return nil
		}
		select {
		case <-deleteCtx.Done():
			return fmt.Errorf("timed out waiting for provider deletion: %w", deleteCtx.Err())
		case <-ticker.C:
		}
	}
}

type providerSyncFrequencyValidator struct{}

func (providerSyncFrequencyValidator) Description(context.Context) string {
	return "Sync frequency must be a duration of at least one hour"
}

func (providerSyncFrequencyValidator) MarkdownDescription(ctx context.Context) string {
	return (providerSyncFrequencyValidator{}).Description(ctx)
}

func (providerSyncFrequencyValidator) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	duration, err := time.ParseDuration(req.ConfigValue.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid Sync Frequency", fmt.Sprintf("Expected a duration string: %s", err))
		return
	}
	if duration < time.Hour || duration%time.Second != 0 {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid Sync Frequency", "Sync frequency must be at least one hour and use whole seconds.")
	}
}
