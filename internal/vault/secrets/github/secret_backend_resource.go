// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
)

const defaultBaseURL = "https://api.github.com"

var _ resource.ResourceWithConfigure = &GitHubSecretBackendResource{}
var _ resource.ResourceWithImportState = &GitHubSecretBackendResource{}

// NewGitHubSecretBackendResource returns the implementation for this resource.
func NewGitHubSecretBackendResource() resource.Resource {
	return &GitHubSecretBackendResource{}
}

// GitHubSecretBackendResource configures the GitHub secrets engine's config endpoint.
type GitHubSecretBackendResource struct {
	base.ResourceWithConfigure
}

// GitHubSecretBackendModel describes the Terraform resource data model.
type GitHubSecretBackendModel struct {
	base.BaseModel

	Mount               types.String `tfsdk:"mount"`
	AppID               types.Int64  `tfsdk:"app_id"`
	BaseURL             types.String `tfsdk:"base_url"`
	CACert              types.String `tfsdk:"ca_cert"`
	VerifyConnection    types.Bool   `tfsdk:"verify_connection"`
	PrivateKeyWO        types.String `tfsdk:"private_key_wo"`
	PrivateKeyWOVersion types.Int64  `tfsdk:"private_key_wo_version"`
}

func (r *GitHubSecretBackendResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_github_secret_backend"
}

func (r *GitHubSecretBackendResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldMount: schema.StringAttribute{
				MarkdownDescription: "Path of the GitHub secrets engine mount. Must match the `path` " +
					"of a `vault_mount` resource with `type = \"github\"`. Use `vault_mount.github.path` here.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			consts.FieldAppID: schema.Int64Attribute{
				MarkdownDescription: "ID of the GitHub App that issues installation tokens.",
				Required:            true,
			},
			consts.FieldBaseURL: schema.StringAttribute{
				MarkdownDescription: "HTTPS root of the GitHub REST API, such as `https://github.example.com/api/v3` " +
					"for GitHub Enterprise Server. Defaults to `https://api.github.com`.",
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(defaultBaseURL),
			},
			consts.FieldCACert: schema.StringAttribute{
				MarkdownDescription: "PEM-encoded CA certificates trusted for `base_url` in addition to the system roots.",
				Optional:            true,
			},
			consts.FieldVerifyConnection: schema.BoolAttribute{
				MarkdownDescription: "Whether Vault checks the App credentials against GitHub before saving. " +
					"Sent on every create and update and never read back from Vault. Defaults to `true`.",
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(true),
			},
			consts.FieldPrivateKeyWO: schema.StringAttribute{
				MarkdownDescription: "Write-only PEM-encoded RSA private key of the GitHub App. " +
					"It is sent to Vault on every create and update and is never stored in state or read back.",
				Required:  true,
				Sensitive: true,
				WriteOnly: true,
			},
			consts.FieldPrivateKeyWOVersion: schema.Int64Attribute{
				MarkdownDescription: "A version counter for the write-only `private_key_wo` field. " +
					"Incrementing it triggers an update, which sends the key to Vault again.",
				Optional: true,
			},
		},
		MarkdownDescription: "Configures the Vault GitHub secrets engine with a GitHub App. " +
			"The mount itself must be created first using a `vault_mount` resource with `type = \"github\"`. " +
			"Requires Vault Enterprise.",
	}
	base.MustAddBaseSchema(&resp.Schema)
}

func configPath(mount string) string {
	return mount + "/config"
}

// configRequestData builds the body of a write to <mount>/config. The key is
// sent on every create and update, so a base_url change satisfies the engine's
// rule that the key must accompany it.
func configRequestData(plan GitHubSecretBackendModel, keyPEM string) map[string]any {
	data := map[string]any{
		consts.FieldAppID:            plan.AppID.ValueInt64(),
		consts.FieldVerifyConnection: true,
	}
	if keyPEM != "" {
		data[consts.FieldPrivateKey] = keyPEM
	}
	if !plan.VerifyConnection.IsNull() && !plan.VerifyConnection.IsUnknown() {
		data[consts.FieldVerifyConnection] = plan.VerifyConnection.ValueBool()
	}
	if !plan.BaseURL.IsNull() && !plan.BaseURL.IsUnknown() && plan.BaseURL.ValueString() != "" {
		data[consts.FieldBaseURL] = plan.BaseURL.ValueString()
	}
	// The engine merges submitted fields over the stored config, so an empty
	// value is how an absent ca_cert is cleared, also on create over a config
	// that already exists.
	data[consts.FieldCACert] = plan.CACert.ValueString()
	return data
}

// write sends the plan to Vault and refreshes the model from Vault.
func (r *GitHubSecretBackendResource) write(ctx context.Context, plan *GitHubSecretBackendModel, config tfConfigReader, isCreate bool) diag.Diagnostics {
	var diags diag.Diagnostics

	var keyPEM types.String
	diags.Append(config.GetAttribute(ctx, path.Root(consts.FieldPrivateKeyWO), &keyPEM)...)
	if diags.HasError() {
		return diags
	}

	cli, err := client.GetClient(ctx, r.Meta(), plan.Namespace.ValueString())
	if err != nil {
		diags.AddError(errutil.ClientConfigureErr(err))
		return diags
	}

	p := configPath(plan.Mount.ValueString())
	tflog.Debug(ctx, "Writing GitHub backend config", map[string]any{"config_path": p})
	if _, err := cli.Logical().WriteWithContext(ctx, p, configRequestData(*plan, keyPEM.ValueString())); err != nil {
		if isCreate {
			diags.AddError(errutil.VaultCreateErr(err))
		} else {
			diags.AddError(errutil.VaultUpdateErr(err))
		}
		return diags
	}

	found, readDiags := r.refresh(ctx, cli, plan)
	diags.Append(readDiags...)
	if !diags.HasError() && !found {
		diags.AddError(errutil.VaultReadResponseNil())
	}
	return diags
}

// tfConfigReader is the part of tfsdk.Config the resource needs.
type tfConfigReader interface {
	GetAttribute(ctx context.Context, path path.Path, target any) diag.Diagnostics
}

// refresh reads <mount>/config into data and reports whether it exists. It
// never touches the write-only key, verify_connection or the key version.
func (r *GitHubSecretBackendResource) refresh(ctx context.Context, cli *api.Client, data *GitHubSecretBackendModel) (bool, diag.Diagnostics) {
	var diags diag.Diagnostics

	p := configPath(data.Mount.ValueString())
	secret, err := cli.Logical().ReadWithContext(ctx, p)
	if err != nil {
		diags.AddError(errutil.VaultReadErr(err))
		return false, diags
	}
	if secret == nil {
		return false, diags
	}

	if v, ok := secret.Data[consts.FieldAppID].(json.Number); ok {
		id, err := v.Int64()
		if err != nil {
			diags.AddError("Unexpected app_id", fmt.Sprintf("Vault returned an app_id that is not an integer: %s", err))
			return false, diags
		}
		data.AppID = types.Int64Value(id)
	}
	if v, ok := secret.Data[consts.FieldBaseURL].(string); ok {
		data.BaseURL = types.StringValue(v)
	}
	if v, ok := secret.Data[consts.FieldCACert].(string); ok && v != "" {
		data.CACert = types.StringValue(v)
	} else {
		data.CACert = types.StringNull()
	}
	if data.VerifyConnection.IsNull() || data.VerifyConnection.IsUnknown() {
		data.VerifyConnection = types.BoolValue(true)
	}
	data.PrivateKeyWO = types.StringNull()
	return true, diags
}

func (r *GitHubSecretBackendResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data GitHubSecretBackendModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(r.write(ctx, &data, req.Config, true)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data GitHubSecretBackendModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cli, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	found, diags := r.refresh(ctx, cli, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !found {
		tflog.Warn(ctx, "GitHub backend config not found, removing from state", map[string]any{
			"config_path": configPath(data.Mount.ValueString()),
		})
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data GitHubSecretBackendModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(r.write(ctx, &data, req.Config, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data GitHubSecretBackendModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cli, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	// The mount stays: it is owned by vault_mount. Deleting the config removes
	// the App key from Vault.
	if _, err := cli.Logical().DeleteWithContext(ctx, configPath(data.Mount.ValueString())); err != nil {
		var respErr *api.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return
		}
		resp.Diagnostics.AddError(errutil.VaultDeleteErr(err))
	}
}

func (r *GitHubSecretBackendResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// The import ID is the mount path.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldMount), req.ID)...)

	if ns := os.Getenv(consts.EnvVarVaultNamespaceImport); ns != "" {
		tflog.Info(
			ctx,
			fmt.Sprintf("Environment variable %s set, attempting TF state import with namespace", consts.EnvVarVaultNamespaceImport),
			map[string]any{consts.FieldNamespace: ns},
		)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldNamespace), ns)...)
	}
}
