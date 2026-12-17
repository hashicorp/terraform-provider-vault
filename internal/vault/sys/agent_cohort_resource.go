// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"fmt"
	"regexp"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/model"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/util"
)

const cohortBindingRemoval = "Removing this entire binding forces Terraform to destroy and recreate the cohort. Vault also deletes and recreates the cohort's identity group. Editing values within a binding updates the cohort in place."

type agentCohortResource struct {
	base.ResourceWithConfigure
}

type agentCohortModel struct {
	base.BaseModel
	ID           types.String `tfsdk:"id"`
	ProviderType types.String `tfsdk:"provider_type"`
	ProviderName types.String `tfsdk:"provider_name"`
	Name         types.String `tfsdk:"name"`

	// At least one of BoundIAMRoleARN or BoundTags must be specified for the cohort to be valid
	BoundIAMRoleARN types.Set `tfsdk:"bound_iam_role_arn"`
	CeilingPolicies types.Set `tfsdk:"ceiling_policies"`
	BoundTags       types.Map `tfsdk:"bound_tags"`

	GroupPolicies                types.Set  `tfsdk:"group_policies"`
	NoDefaultCeilingPolicy       types.Bool `tfsdk:"no_default_ceiling_policy"`
	OptionalAuthorizationDetails types.Bool `tfsdk:"optional_authorization_details"`
}

// NewAgentCohortResource returns the Agent Registry cohort resource.
func NewAgentCohortResource() resource.Resource {
	return &agentCohortResource{}
}

// Metadata return metadata for the cohort, the provider type
func (r *agentCohortResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_cohort"
}

// agentCohortNameRegex mirrors the Vault pattern for agent cohort names
var agentCohortNameRegex = regexp.MustCompile(`^\w([\w.-]*\w)?$`)

func (r *agentCohortResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	nameValidator := stringvalidator.RegexMatches(agentCohortNameRegex, "need to start and end with a letter, digit or underscore and contain only those characters, dots or dashes")
	identifier := func(description string, check validator.String) schema.StringAttribute {
		return schema.StringAttribute{
			Required:            true,
			MarkdownDescription: description,
			Validators:          []validator.String{check},
			PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
		}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a cohort under an existing Vault Enterprise Agent Registry provider.",
		Attributes: map[string]schema.Attribute{
			consts.FieldID: schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Cohort identifier in the format `<provider_type>/<provider_name>/<name>`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"provider_type":  identifier("Agent provider type. Currently only `aws` is supported.", stringvalidator.OneOf("aws")),
			"provider_name":  identifier("Name of the existing agent provider.", nameValidator),
			consts.FieldName: identifier("Name of the cohort within the provider.", nameValidator),
			"bound_tags": schema.MapAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Agents need to match all specified AWS tags. " + cohortBindingRemoval,
				Validators: []validator.Map{
					mapvalidator.AtLeastOneOf(path.MatchRoot("bound_iam_role_arn")),
					mapvalidator.SizeAtLeast(1),
					mapvalidator.KeysAre(stringvalidator.RegexMatches(regexp.MustCompile(`\S`), "can't be blank")),
				},
				PlanModifiers: []planmodifier.Map{
					// Requires replacement when removing all bound tags. Vault will silently keep the removed binding and cause inconsistent result error
					mapplanmodifier.RequiresReplaceIf(func(_ context.Context, req planmodifier.MapRequest, resp *mapplanmodifier.RequiresReplaceIfFuncResponse) {
						if !req.StateValue.IsNull() && req.PlanValue.IsNull() {
							resp.RequiresReplace = true
							resp.Diagnostics.AddAttributeWarning(req.Path, "Removing bound_tags replaces the cohort", cohortBindingRemoval)
						}
					}, cohortBindingRemoval, cohortBindingRemoval),
				},
			},
			"bound_iam_role_arn": schema.SetAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Agents need to match one of these AWS IAM role ARNs. A trailing `*` matches a prefix. " + cohortBindingRemoval,
				Validators: []validator.Set{
					setvalidator.AtLeastOneOf(path.MatchRoot("bound_tags")),
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.NoneOf("*"), stringvalidator.RegexMatches(regexp.MustCompile(`\S`), "can't be blank")),
				},
				PlanModifiers: []planmodifier.Set{
					// Requires replacement when removing bound IAM role ARNs. Vault will silently keep the removed binding and cause inconsistent result error
					setplanmodifier.RequiresReplaceIf(func(_ context.Context, req planmodifier.SetRequest, resp *setplanmodifier.RequiresReplaceIfFuncResponse) {
						if !req.StateValue.IsNull() && req.PlanValue.IsNull() {
							resp.RequiresReplace = true
							resp.Diagnostics.AddAttributeWarning(req.Path, "Removing bound_iam_role_arn replaces the cohort", cohortBindingRemoval)
						}
					}, cohortBindingRemoval, cohortBindingRemoval),
				},
			},
			consts.FieldCeilingPolicies: schema.SetAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Policies that limit agent permissions. Each policy must exist in the namespace of the provider config.",
			},
			"group_policies": schema.SetAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Policies granted through the cohort's identity group. Each policy must exist in the namespace of the provider config.",
			},
			consts.FieldNoDefaultCeilingPolicy: schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Disable automatic addition of the default ceiling policies.",
			},
			consts.FieldOptionalAuthorizationDetails: schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Allow agent JWTs to omit authorization_details.",
			},
		},
	}
	base.MustAddBaseSchema(&resp.Schema)
}

func (d agentCohortModel) apiPath() string {
	return fmt.Sprintf("agent-registry/providers/%s/%s/cohorts/%s", d.ProviderType.ValueString(), d.ProviderName.ValueString(), d.Name.ValueString())
}

// Create handles the creation of an agent cohort in Vault, if success it will read the cohort back and update the state
func (r *agentCohortResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !provider.IsEnterpriseSupported(r.Meta()) {
		resp.Diagnostics.AddError("Enterprise Feature Required", "Agent Registry cohorts require Vault Enterprise.")
		return
	}
	r.write(ctx, req.Plan, &resp.State, &resp.Diagnostics, errutil.VaultCreateErr)
}

// Update handles the update of an agent cohort in Vault, if success it will read the cohort back and update the state
func (r *agentCohortResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.write(ctx, req.Plan, &resp.State, &resp.Diagnostics, errutil.VaultUpdateErr)
}

// write handles both the creation and update of an agent cohort in Vault.
// It writes the cohort using the provided plan, updates the state, and appends any diagnostics.
func (r *agentCohortResource) write(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diags *diag.Diagnostics, writeErr func(error) (string, string)) {
	var data agentCohortModel
	diags.Append(plan.Get(ctx, &data)...)
	if diags.HasError() {
		return
	}
	c, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		diags.AddError(errutil.ClientConfigureErr(err))
		return
	}
	payload := data.payload(ctx, diags)
	if diags.HasError() {
		return
	}
	if _, err := c.Logical().WriteWithContext(ctx, data.apiPath(), payload); err != nil {
		diags.AddError(writeErr(err))
		return
	}
	data.ID = types.StringValue(data.ProviderType.ValueString() + "/" + data.ProviderName.ValueString() + "/" + data.Name.ValueString())
	if !data.read(ctx, c, diags) {
		if !diags.HasError() {
			diags.AddError(errutil.VaultReadResponseNil())
		}
		return
	}
	diags.Append(state.Set(ctx, &data)...)
}

// payload constructs the payload for creating or updating an agent cohort in Vault.
// It converts the model fields into the appropriate format expected by the Vault API.
func (d agentCohortModel) payload(ctx context.Context, diags *diag.Diagnostics) map[string]any {
	payload := map[string]any{
		consts.FieldNoDefaultCeilingPolicy:       d.NoDefaultCeilingPolicy.ValueBool(),
		consts.FieldOptionalAuthorizationDetails: d.OptionalAuthorizationDetails.ValueBool(),
	}
	// Vault merges omitted fields. Empty policy lists clear policies, but empty bindings are invalid.
	for key, set := range map[string]types.Set{consts.FieldCeilingPolicies: d.CeilingPolicies, "group_policies": d.GroupPolicies} {
		values := []string{}
		if !set.IsNull() {
			diags.Append(set.ElementsAs(ctx, &values, false)...)
		}
		payload[key] = values
	}
	if !d.BoundIAMRoleARN.IsNull() {
		var roles []string
		diags.Append(d.BoundIAMRoleARN.ElementsAs(ctx, &roles, false)...)
		payload["bound_iam_role_arn"] = roles
	}
	if !d.BoundTags.IsNull() {
		var tags map[string]string
		diags.Append(d.BoundTags.ElementsAs(ctx, &tags, false)...)
		payload["bound_tags"] = tags
	}
	return payload
}

func (r *agentCohortResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data agentCohortModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}
	if !data.read(ctx, c, &resp.Diagnostics) {
		if !resp.Diagnostics.HasError() {
			resp.State.RemoveResource(ctx)
		}
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// read retrieves the current state of the agent cohort from Vault and updates the model accordingly
// It returns true if the read was successful and the model was updated, false otherwise
// Removes the default and default ceiling from Vault's responses only when they weren't explicitly configured in the model
// making sure ceiling_policies only reflect what was explicitly configured in the model
func (d *agentCohortModel) read(ctx context.Context, c *api.Client, diags *diag.Diagnostics) bool {
	secret, err := c.Logical().ReadWithContext(ctx, d.apiPath())
	if err != nil {
		if !util.Is404(err) {
			diags.AddError(errutil.VaultReadErr(err))
		}
		return false
	}
	if secret == nil || secret.Data == nil {
		return false
	}

	var result struct {
		Ceiling []string `json:"ceiling_policies"`
		Group   []string `json:"group_policies"`

		Tags  map[string]string `json:"bound_tags"`
		Roles []string          `json:"bound_iam_role_arn"`

		NoDefault       bool `json:"no_default_ceiling_policy"`
		OptionalDetails bool `json:"optional_authorization_details"`
	}
	if err := model.ToAPIModel(secret.Data, &result); err != nil {
		diags.AddError(errutil.VaultReadErr(err))
		return false
	}
	if !result.NoDefault {
		// Keep explicitly configured defaults while ignoring those added by Vault to prevent drifting the configured state
		var configured []string
		if !d.CeilingPolicies.IsNull() {
			diags.Append(d.CeilingPolicies.ElementsAs(ctx, &configured, false)...)
		}
		result.Ceiling = slices.DeleteFunc(result.Ceiling, func(p string) bool {
			return (p == "default" || p == "default-ceiling") && !slices.Contains(configured, p)
		})
	}
	d.NoDefaultCeilingPolicy = types.BoolValue(result.NoDefault)
	d.OptionalAuthorizationDetails = types.BoolValue(result.OptionalDetails)
	var diagnostics diag.Diagnostics
	if len(result.Tags) == 0 && d.BoundTags.IsNull() {
		d.BoundTags = types.MapNull(types.StringType)
	} else {
		d.BoundTags, diagnostics = types.MapValueFrom(ctx, types.StringType, result.Tags)
		diags.Append(diagnostics...)
	}
	setValue := func(values []string, prior types.Set) types.Set {
		if len(values) == 0 && prior.IsNull() {
			return types.SetNull(types.StringType)
		}
		value, ds := types.SetValueFrom(ctx, types.StringType, values)
		diags.Append(ds...)
		return value
	}
	d.BoundIAMRoleARN = setValue(result.Roles, d.BoundIAMRoleARN)
	d.CeilingPolicies = setValue(result.Ceiling, d.CeilingPolicies)
	d.GroupPolicies = setValue(result.Group, d.GroupPolicies)
	return !diags.HasError()
}

func (r *agentCohortResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data agentCohortModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}
	if _, err := c.Logical().DeleteWithContext(ctx, data.apiPath()); err != nil && !util.Is404(err) {
		resp.Diagnostics.AddError(errutil.VaultDeleteErr(err))
	}
}
