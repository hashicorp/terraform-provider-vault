// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/model"
)

// privateDataKey holds what Close needs to revoke the token and its lease.
const privateDataKey = "github_token"

var _ ephemeral.EphemeralResource = &GitHubAccessTokenEphemeralResource{}
var _ ephemeral.EphemeralResourceWithClose = &GitHubAccessTokenEphemeralResource{}

// NewGitHubAccessTokenEphemeralResource returns the implementation for this resource.
var NewGitHubAccessTokenEphemeralResource = func() ephemeral.EphemeralResource {
	return &GitHubAccessTokenEphemeralResource{}
}

// GitHubAccessTokenEphemeralResource reads a GitHub installation token from a
// role and revokes the token and its lease when Terraform closes the resource.
type GitHubAccessTokenEphemeralResource struct {
	base.EphemeralResourceWithConfigure
}

// GitHubAccessTokenModel describes the Terraform resource data model.
type GitHubAccessTokenModel struct {
	base.BaseModelEphemeral

	Mount              types.String `tfsdk:"mount"`
	Role               types.String `tfsdk:"role"`
	Token              types.String `tfsdk:"token"`
	ExpiresAt          types.String `tfsdk:"expires_at"`
	HashedToken        types.String `tfsdk:"hashed_token"`
	Repositories       types.List   `tfsdk:"repositories"`
	Permissions        types.Map    `tfsdk:"permissions"`
	RateLimitRemaining types.Int64  `tfsdk:"rate_limit_remaining"`
	RateLimitReset     types.Int64  `tfsdk:"rate_limit_reset"`
	LeaseID            types.String `tfsdk:"lease_id"`
	LeaseDuration      types.Int64  `tfsdk:"lease_duration"`
	LeaseStartTime     types.String `tfsdk:"lease_start_time"`
	LeaseRenewable     types.Bool   `tfsdk:"lease_renewable"`
}

// accessTokenAPIModel is the data of a creds read. The rate-limit fields are
// pointers because the engine omits them when GitHub sent no header.
type accessTokenAPIModel struct {
	Token              string            `json:"token"`
	ExpiresAt          string            `json:"expires_at"`
	HashedToken        string            `json:"hashed_token"`
	Repositories       []string          `json:"repositories"`
	Permissions        map[string]string `json:"permissions"`
	RateLimitRemaining *int64            `json:"rate_limit_remaining"`
	RateLimitReset     *int64            `json:"rate_limit_reset"`
}

// accessTokenPrivateData is kept in private data, never in the result.
type accessTokenPrivateData struct {
	Token     string `json:"token"`
	LeaseID   string `json:"lease_id"`
	Namespace string `json:"namespace"`
	Mount     string `json:"mount"`
}

func (r *GitHubAccessTokenEphemeralResource) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_github_access_token"
}

func (r *GitHubAccessTokenEphemeralResource) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldMount: schema.StringAttribute{
				MarkdownDescription: "Mount path of the GitHub secrets engine in Vault.",
				Required:            true,
			},
			consts.FieldRole: schema.StringAttribute{
				MarkdownDescription: "Role to read a token from. The token carries the role's scope; it cannot be narrowed here.",
				Required:            true,
			},
			consts.FieldToken: schema.StringAttribute{
				MarkdownDescription: "GitHub installation access token.",
				Computed:            true,
				Sensitive:           true,
			},
			consts.FieldExpiresAt: schema.StringAttribute{
				MarkdownDescription: "Time the token expires at GitHub, in RFC 3339 UTC.",
				Computed:            true,
			},
			consts.FieldHashedToken: schema.StringAttribute{
				MarkdownDescription: "Hash of the token, as Vault writes it to its audit log.",
				Computed:            true,
			},
			consts.FieldRepositories: schema.ListAttribute{
				MarkdownDescription: "Names of the repositories the token can access, as GitHub reports them.",
				Computed:            true,
				ElementType:         types.StringType,
			},
			consts.FieldPermissions: schema.MapAttribute{
				MarkdownDescription: "Permissions the token carries, as GitHub reports them. May include `metadata = \"read\"`.",
				Computed:            true,
				ElementType:         types.StringType,
			},
			consts.FieldRateLimitRemaining: schema.Int64Attribute{
				MarkdownDescription: "Requests left in GitHub's rate-limit window. Null when GitHub did not report it.",
				Computed:            true,
			},
			consts.FieldRateLimitReset: schema.Int64Attribute{
				MarkdownDescription: "Unix time at which GitHub's rate-limit window resets. Null when GitHub did not report it.",
				Computed:            true,
			},
			consts.FieldLeaseID: schema.StringAttribute{
				MarkdownDescription: "Lease identifier assigned by Vault.",
				Computed:            true,
			},
			consts.FieldLeaseDuration: schema.Int64Attribute{
				MarkdownDescription: "Lease duration in seconds relative to the time in `lease_start_time`.",
				Computed:            true,
			},
			consts.FieldLeaseStartTime: schema.StringAttribute{
				MarkdownDescription: "Time at which the lease was read, using the clock of the system where Terraform was running.",
				Computed:            true,
			},
			consts.FieldLeaseRenewable: schema.BoolAttribute{
				MarkdownDescription: "Always `false`: installation tokens cannot be renewed.",
				Computed:            true,
			},
		},
		MarkdownDescription: "Reads a GitHub installation access token from a Vault GitHub secrets engine role. " +
			"The token is never stored in state or plan. When Terraform closes the resource, the token is " +
			"invalidated at GitHub through the mount's `revoke` path, which works from any cluster, and its lease " +
			"is then revoked; a failure of either is a warning. " +
			"Requires Vault Enterprise.",
	}
	base.MustAddBaseEphemeralSchema(&resp.Schema)
}

// readAccessToken reads <mount>/creds/<role>. The read takes no parameters:
// the engine rejects any.
func readAccessToken(ctx context.Context, c *api.Client, mount, role string) (accessTokenAPIModel, *api.Secret, diag.Diagnostics) {
	var diags diag.Diagnostics
	var out accessTokenAPIModel

	secret, err := c.Logical().ReadWithContext(ctx, fmt.Sprintf("%s/creds/%s", mount, role))
	if err != nil {
		diags.AddError(errutil.VaultReadErr(err))
		return out, nil, diags
	}
	if secret == nil {
		diags.AddError(errutil.VaultReadResponseNil())
		return out, nil, diags
	}
	if err := model.ToAPIModel(secret.Data, &out); err != nil {
		diags.AddError("Unable to translate Vault response data", err.Error())
		return out, nil, diags
	}
	return out, secret, diags
}

func (r *GitHubAccessTokenEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data GitHubAccessTokenModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	c, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	mount := data.Mount.ValueString()
	apiResp, secret, diags := readAccessToken(ctx, c, mount, data.Role.ValueString())
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Without private data Close cannot revoke the token or its lease, so a failure here
	// fails the Open.
	pd, err := json.Marshal(accessTokenPrivateData{
		Token:     apiResp.Token,
		LeaseID:   secret.LeaseID,
		Namespace: data.Namespace.ValueString(),
		Mount:     mount,
	})
	if err != nil {
		resp.Diagnostics.AddError("Unable to store the token cleanup data", "The token would not be revoked when Terraform finishes.")
		return
	}
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, privateDataKey, pd)...)

	data.Token = types.StringValue(apiResp.Token)
	data.ExpiresAt = types.StringValue(apiResp.ExpiresAt)
	data.HashedToken = types.StringValue(apiResp.HashedToken)

	repos, d := types.ListValueFrom(ctx, types.StringType, nonNil(apiResp.Repositories))
	resp.Diagnostics.Append(d...)
	data.Repositories = repos
	perms, d := types.MapValueFrom(ctx, types.StringType, apiResp.Permissions)
	resp.Diagnostics.Append(d...)
	data.Permissions = perms

	data.RateLimitRemaining = types.Int64PointerValue(apiResp.RateLimitRemaining)
	data.RateLimitReset = types.Int64PointerValue(apiResp.RateLimitReset)

	data.LeaseID = types.StringValue(secret.LeaseID)
	data.LeaseDuration = types.Int64Value(int64(secret.LeaseDuration))
	data.LeaseStartTime = types.StringValue(time.Now().Format(time.RFC3339))
	data.LeaseRenewable = types.BoolValue(secret.Renewable)

	resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Close invalidates the token at GitHub through the mount's revoke path, which
// any cluster can serve, and then revokes the token's lease. A failure of
// either call does not fail the run: the token expires at GitHub within an
// hour regardless.
func (r *GitHubAccessTokenEphemeralResource) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	raw, diags := req.Private.GetKey(ctx, privateDataKey)
	if diags.HasError() {
		resp.Diagnostics.AddWarning("GitHub token not revoked", "The cleanup data for the token could not be read, so Vault was not asked to revoke it. It expires at GitHub within one hour.")
		return
	}
	if len(raw) == 0 {
		return
	}

	var pd accessTokenPrivateData
	if err := json.Unmarshal(raw, &pd); err != nil {
		resp.Diagnostics.AddWarning("GitHub token not revoked", "The cleanup data for the token could not be decoded, so Vault was not asked to revoke it. It expires at GitHub within one hour.")
		return
	}

	c, err := client.GetClient(ctx, r.Meta(), pd.Namespace)
	if err != nil {
		resp.Diagnostics.AddWarning("GitHub token not revoked", "The Vault client could not be configured to revoke the token: "+redact(err.Error(), pd)+". It expires at GitHub within one hour.")
		return
	}

	resp.Diagnostics.Append(closeAccessToken(ctx, c, pd)...)
}

// closeAccessToken invalidates the token through <mount>/revoke and then
// requests a synchronous revoke of its lease. The first works from any
// cluster, so Close still invalidates the token when the configured address
// reaches a cluster other than the one that issued it; the second only
// succeeds on the issuing cluster. Each is attempted even if the other fails.
// It never adds an error: a failure is a warning.
func closeAccessToken(ctx context.Context, c *api.Client, pd accessTokenPrivateData) diag.Diagnostics {
	var diags diag.Diagnostics

	if pd.Token == "" && pd.LeaseID == "" {
		diags.AddWarning("GitHub token not revoked", "Vault returned no token or lease, so there is nothing to revoke. It expires at GitHub within one hour.")
		return diags
	}

	tokenRevoked := false
	if pd.Token != "" {
		if _, err := c.Logical().WriteWithContext(ctx, pd.Mount+"/revoke", map[string]any{"token": pd.Token}); err != nil {
			diags.AddWarning("GitHub token not revoked",
				fmt.Sprintf("Revoking the token through %s/revoke failed: %s. The token stays valid at GitHub until it expires, unless its lease is revoked on its issuing cluster.", pd.Mount, redact(err.Error(), pd)))
		} else {
			tokenRevoked = true
			tflog.Debug(ctx, "Revoked GitHub token", map[string]any{"mount": pd.Mount})
		}
	}

	if pd.LeaseID == "" {
		diags.AddWarning("GitHub token lease not revoked", "Vault returned no lease for the token, so there is no lease to revoke.")
		return diags
	}
	if err := c.Sys().RevokeWithContext(ctx, pd.LeaseID); err != nil {
		consequence := "The lease stays until it expires or is revoked on its issuing cluster, and the token stays valid at GitHub until it expires."
		if tokenRevoked {
			consequence = "The token was invalidated at GitHub; the lease stays until it expires or is revoked on its issuing cluster."
		}
		diags.AddWarning("GitHub token lease not revoked",
			fmt.Sprintf("Revoking the lease for %s/creds failed: %s. %s", pd.Mount, redact(err.Error(), pd), consequence))
		return diags
	}
	tflog.Debug(ctx, "Revoked GitHub token lease", map[string]any{"mount": pd.Mount})
	return diags
}

// redact removes the token and lease ID from text that may echo them.
func redact(msg string, pd accessTokenPrivateData) string {
	for _, secret := range []string{pd.Token, pd.LeaseID} {
		if secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[redacted]")
		}
	}
	return msg
}
