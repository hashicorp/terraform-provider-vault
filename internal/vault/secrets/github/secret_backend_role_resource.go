// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
)

const rolesAffix = "role"

var roleIDRegex = regexp.MustCompile(`^(.+)/` + rolesAffix + `/(\w(?:[\w-.]*\w)?)$`)

var _ resource.ResourceWithConfigure = &GitHubSecretBackendRoleResource{}
var _ resource.ResourceWithImportState = &GitHubSecretBackendRoleResource{}

// NewGitHubSecretBackendRoleResource returns the implementation for this resource.
func NewGitHubSecretBackendRoleResource() resource.Resource {
	return &GitHubSecretBackendRoleResource{}
}

// GitHubSecretBackendRoleResource manages a role of the GitHub secrets engine.
type GitHubSecretBackendRoleResource struct {
	base.ResourceWithConfigure
}

// GitHubSecretBackendRoleModel describes the Terraform resource data model.
type GitHubSecretBackendRoleModel struct {
	base.BaseModel

	Mount          types.String `tfsdk:"mount"`
	Name           types.String `tfsdk:"name"`
	InstallationID types.Int64  `tfsdk:"installation_id"`
	Repositories   types.List   `tfsdk:"repositories"`
	RepositoryIDs  types.List   `tfsdk:"repository_ids"`
	Permissions    types.Map    `tfsdk:"permissions"`
	TTL            types.Int64  `tfsdk:"ttl"`
}

func (r *GitHubSecretBackendRoleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_github_secret_backend_role"
}

func (r *GitHubSecretBackendRoleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldMount: schema.StringAttribute{
				MarkdownDescription: "Path of the GitHub secrets engine mount. Must match the `path` " +
					"of a `vault_mount` resource with `type = \"github\"`.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			consts.FieldName: schema.StringAttribute{
				MarkdownDescription: "Name of the role.",
				Required:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			consts.FieldInstallationID: schema.Int64Attribute{
				MarkdownDescription: "ID of the GitHub App installation that tokens are issued from.",
				Required:            true,
			},
			consts.FieldRepositories: schema.ListAttribute{
				MarkdownDescription: "Names of the repositories tokens may access. At least one of `repositories` " +
					"and `repository_ids` is required; together they may name at most 500.",
				Optional:    true,
				ElementType: types.StringType,
			},
			consts.FieldRepositoryIDs: schema.ListAttribute{
				MarkdownDescription: "IDs of the repositories tokens may access. At least one of `repositories` " +
					"and `repository_ids` is required; together they may name at most 500.",
				Optional:    true,
				ElementType: types.Int64Type,
			},
			consts.FieldPermissions: schema.MapAttribute{
				MarkdownDescription: "Permissions tokens carry, as a map of permission name to level " +
					"(`read`, `write` or `admin`).",
				Required:    true,
				ElementType: types.StringType,
			},
			consts.FieldTTL: schema.Int64Attribute{
				MarkdownDescription: "Lease lifetime of issued tokens in seconds, at most 3600. " +
					"`0` uses GitHub's token expiry.",
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(0),
			},
		},
		MarkdownDescription: "Manages a role of the Vault GitHub secrets engine. Vault checks every write " +
			"against GitHub, so the apply fails when the installation does not grant the requested scope. " +
			"Requires Vault Enterprise.",
	}
	base.MustAddBaseSchema(&resp.Schema)
}

func rolePath(data *GitHubSecretBackendRoleModel) string {
	return fmt.Sprintf("%s/%s/%s", strings.Trim(data.Mount.ValueString(), "/"), rolesAffix, strings.Trim(data.Name.ValueString(), "/"))
}

// roleRequestData builds the body of a role write. All fields are sent every
// time: the engine merges submitted fields over the stored role, so a removed
// list is cleared by sending it empty.
func roleRequestData(m GitHubSecretBackendRoleModel) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics

	repositories := []string{}
	if !m.Repositories.IsNull() && !m.Repositories.IsUnknown() {
		diags.Append(m.Repositories.ElementsAs(context.Background(), &repositories, false)...)
	}
	repositoryIDs := []int64{}
	if !m.RepositoryIDs.IsNull() && !m.RepositoryIDs.IsUnknown() {
		diags.Append(m.RepositoryIDs.ElementsAs(context.Background(), &repositoryIDs, false)...)
	}
	permissions := map[string]string{}
	if !m.Permissions.IsNull() && !m.Permissions.IsUnknown() {
		diags.Append(m.Permissions.ElementsAs(context.Background(), &permissions, false)...)
	}

	return map[string]any{
		consts.FieldInstallationID: m.InstallationID.ValueInt64(),
		consts.FieldRepositories:   repositories,
		consts.FieldRepositoryIDs:  repositoryIDs,
		consts.FieldPermissions:    permissions,
		consts.FieldTTL:            m.TTL.ValueInt64(),
	}, diags
}

func (r *GitHubSecretBackendRoleResource) write(ctx context.Context, data *GitHubSecretBackendRoleModel, isCreate bool) diag.Diagnostics {
	var diags diag.Diagnostics

	body, d := roleRequestData(*data)
	diags.Append(d...)
	if diags.HasError() {
		return diags
	}

	cli, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		diags.AddError(errutil.ClientConfigureErr(err))
		return diags
	}

	p := rolePath(data)
	tflog.Debug(ctx, "Writing GitHub role", map[string]any{"role_path": p})
	if _, err := cli.Logical().WriteWithContext(ctx, p, body); err != nil {
		if isCreate {
			diags.AddError(errutil.VaultCreateErr(err))
		} else {
			diags.AddError(errutil.VaultUpdateErr(err))
		}
		return diags
	}

	found, d := r.refresh(ctx, cli, data)
	diags.Append(d...)
	if !diags.HasError() && !found {
		diags.AddError(errutil.VaultReadResponseNil())
	}
	return diags
}

// refresh reads the role into data and reports whether it exists. An empty
// list reads back as null unless the model already holds an empty list.
func (r *GitHubSecretBackendRoleResource) refresh(ctx context.Context, cli *api.Client, data *GitHubSecretBackendRoleModel) (bool, diag.Diagnostics) {
	var diags diag.Diagnostics

	secret, err := cli.Logical().ReadWithContext(ctx, rolePath(data))
	if err != nil {
		diags.AddError(errutil.VaultReadErr(err))
		return false, diags
	}
	if secret == nil {
		return false, diags
	}

	if n, ok := secret.Data[consts.FieldInstallationID].(json.Number); ok {
		v, err := n.Int64()
		if err != nil {
			diags.AddError("Unexpected installation_id", fmt.Sprintf("Vault returned an installation_id that is not an integer: %s", err))
			return false, diags
		}
		data.InstallationID = types.Int64Value(v)
	}
	if n, ok := secret.Data[consts.FieldTTL].(json.Number); ok {
		v, err := n.Int64()
		if err != nil {
			diags.AddError("Unexpected ttl", fmt.Sprintf("Vault returned a ttl that is not an integer: %s", err))
			return false, diags
		}
		data.TTL = types.Int64Value(v)
	}

	names, _ := secret.Data[consts.FieldRepositories].([]any)
	repos := make([]string, 0, len(names))
	for _, n := range names {
		if s, ok := n.(string); ok {
			repos = append(repos, s)
		}
	}
	data.Repositories = listOrNull(ctx, data.Repositories, types.StringType, repos, &diags)

	rawIDs, _ := secret.Data[consts.FieldRepositoryIDs].([]any)
	ids := make([]int64, 0, len(rawIDs))
	for _, n := range rawIDs {
		num, ok := n.(json.Number)
		if !ok {
			continue
		}
		v, err := num.Int64()
		if err != nil {
			diags.AddError("Unexpected repository_ids", fmt.Sprintf("Vault returned a repository ID that is not an integer: %s", err))
			return false, diags
		}
		ids = append(ids, v)
	}
	data.RepositoryIDs = listOrNull(ctx, data.RepositoryIDs, types.Int64Type, ids, &diags)

	perms := map[string]string{}
	if raw, ok := secret.Data[consts.FieldPermissions].(map[string]any); ok {
		for k, v := range raw {
			if s, ok := v.(string); ok {
				perms[k] = s
			}
		}
	}
	m, d := types.MapValueFrom(ctx, types.StringType, perms)
	diags.Append(d...)
	data.Permissions = m

	return true, diags
}

// listOrNull converts values to a list. Empty values become null, unless the
// current value is already an empty list, which is kept to avoid a diff.
func listOrNull[T any](ctx context.Context, current types.List, elemType attr.Type, values []T, diags *diag.Diagnostics) types.List {
	if len(values) == 0 {
		if !current.IsNull() && !current.IsUnknown() && len(current.Elements()) == 0 {
			return current
		}
		return types.ListNull(elemType)
	}
	l, d := types.ListValueFrom(ctx, elemType, values)
	diags.Append(d...)
	return l
}

func (r *GitHubSecretBackendRoleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data GitHubSecretBackendRoleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(r.write(ctx, &data, true)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendRoleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data GitHubSecretBackendRoleModel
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
		tflog.Warn(ctx, "GitHub role not found, removing from state", map[string]any{"role_path": rolePath(&data)})
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendRoleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data GitHubSecretBackendRoleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(r.write(ctx, &data, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GitHubSecretBackendRoleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data GitHubSecretBackendRoleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cli, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	if _, err := cli.Logical().DeleteWithContext(ctx, rolePath(&data)); err != nil {
		resp.Diagnostics.AddError(errutil.VaultDeleteErr(err))
	}
}

func (r *GitHubSecretBackendRoleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	matches := roleIDRegex.FindStringSubmatch(req.ID)
	if len(matches) != 3 {
		resp.Diagnostics.AddError(
			"Invalid Import ID",
			fmt.Sprintf("Expected format: <mount>/%s/<name>, got: %s", rolesAffix, req.ID),
		)
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldMount), matches[1])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldName), matches[2])...)

	if ns := os.Getenv(consts.EnvVarVaultNamespaceImport); ns != "" {
		tflog.Info(
			ctx,
			fmt.Sprintf("Environment variable %s set, attempting TF state import with namespace", consts.EnvVarVaultNamespaceImport),
			map[string]any{consts.FieldNamespace: ns},
		)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldNamespace), ns)...)
	}
}
