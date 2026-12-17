// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/require"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
)

// TestAgentCohortUnit_SchemaValidators verifies that binding and identifier validation rejects inputs the Vault cohort API cannot accept.
func TestAgentCohortUnit_SchemaValidators(t *testing.T) {
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	NewAgentCohortResource().Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	validateString := func(attrName, val string) diag.Diagnostics {
		attrSchema := schemaResp.Schema.Attributes[attrName].(schema.StringAttribute)
		var diags diag.Diagnostics
		for _, v := range attrSchema.Validators {
			var resp validator.StringResponse
			v.ValidateString(ctx, validator.StringRequest{
				Path:        path.Root(attrName),
				ConfigValue: types.StringValue(val),
			}, &resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}

	require.Empty(t, validateString("provider_type", "aws"))
	require.NotEmpty(t, validateString("provider_type", "gcp"))
	require.NotEmpty(t, validateString("provider_type", ""))

	for _, validName := range []string{"a", "prod_1", "prod-1.east"} {
		require.Empty(t, validateString("provider_name", validName))
		require.Empty(t, validateString(consts.FieldName, validName))
	}
	for _, invalidName := range []string{"", "-leading", "trailing-", "has/slash", "has space"} {
		require.NotEmpty(t, validateString("provider_name", invalidName), "expected %q to fail", invalidName)
		require.NotEmpty(t, validateString(consts.FieldName, invalidName), "expected %q to fail", invalidName)
	}

	baseConfig := func(tags types.Map, roles types.Set) tfsdk.Config {
		plan := tfsdk.Plan{Schema: schemaResp.Schema}
		require.Empty(t, plan.Set(ctx, agentCohortModel{
			ProviderType:    types.StringValue("aws"),
			ProviderName:    types.StringValue("production"),
			Name:            types.StringValue("payments"),
			BoundTags:       tags,
			BoundIAMRoleARN: roles,
			CeilingPolicies: types.SetNull(types.StringType),
			GroupPolicies:   types.SetNull(types.StringType),
		}))
		return tfsdk.Config{Schema: schemaResp.Schema, Raw: plan.Raw}
	}

	validateTags := func(tags types.Map, roles types.Set) diag.Diagnostics {
		cfg := baseConfig(tags, roles)
		attrSchema := schemaResp.Schema.Attributes["bound_tags"].(schema.MapAttribute)
		var diags diag.Diagnostics
		for _, v := range attrSchema.Validators {
			var resp validator.MapResponse
			v.ValidateMap(ctx, validator.MapRequest{
				Path:        path.Root("bound_tags"),
				Config:      cfg,
				ConfigValue: tags,
			}, &resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}

	validateRoles := func(tags types.Map, roles types.Set) diag.Diagnostics {
		cfg := baseConfig(tags, roles)
		attrSchema := schemaResp.Schema.Attributes["bound_iam_role_arn"].(schema.SetAttribute)
		var diags diag.Diagnostics
		for _, v := range attrSchema.Validators {
			var resp validator.SetResponse
			v.ValidateSet(ctx, validator.SetRequest{
				Path:        path.Root("bound_iam_role_arn"),
				Config:      cfg,
				ConfigValue: roles,
			}, &resp)
			diags.Append(resp.Diagnostics...)
		}
		return diags
	}

	validTags := types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue("payments")})
	validRoles := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("arn:aws:iam::123456789012:role/agent-*")})

	// asserts exactly one diagnostic fired and it names the expected rule,
	// so a case can't pass because a different validator rejected it.
	requireRejected := func(diags diag.Diagnostics, wantRule string) {
		t.Helper()
		require.Len(t, diags, 1)
		require.Contains(t, diags[0].Summary()+" "+diags[0].Detail(), wantRule)
	}

	// At least one binding required; each supplied binding must be nonempty and valid per Vault
	requireRejected(validateTags(types.MapNull(types.StringType), types.SetNull(types.StringType)), "At least one attribute out of [bound_iam_role_arn]")
	requireRejected(validateRoles(types.MapNull(types.StringType), types.SetNull(types.StringType)), "At least one attribute out of [bound_tags]")

	require.Empty(t, validateTags(validTags, types.SetNull(types.StringType)))
	require.Empty(t, validateRoles(types.MapNull(types.StringType), validRoles))

	requireRejected(validateTags(types.MapValueMust(types.StringType, map[string]attr.Value{}), validRoles), "at least 1 elements")
	requireRejected(validateTags(types.MapValueMust(types.StringType, map[string]attr.Value{"   ": types.StringValue("v")}), types.SetNull(types.StringType)), "can't be blank")

	requireRejected(validateRoles(validTags, types.SetValueMust(types.StringType, []attr.Value{})), "at least 1 elements")
	requireRejected(validateRoles(types.MapNull(types.StringType), types.SetValueMust(types.StringType, []attr.Value{types.StringValue("*")})), "value must be none of")
	requireRejected(validateRoles(types.MapNull(types.StringType), types.SetValueMust(types.StringType, []attr.Value{types.StringValue("   ")})), "can't be blank")
}

// TestAgentCohortUnit_BindingReplacement verifies that removing an entire binding plans replacement while edits and additions remain in place
func TestAgentCohortUnit_BindingReplacement(t *testing.T) {
	ctx := context.Background()
	var resp resource.SchemaResponse
	NewAgentCohortResource().Schema(ctx, resource.SchemaRequest{}, &resp)

	tags := func(team string) types.Map {
		return types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue(team)})
	}
	roles := func(role string) types.Set {
		return types.SetValueMust(types.StringType, []attr.Value{types.StringValue(role)})
	}
	old := agentCohortModel{
		ProviderType:    types.StringValue("aws"),
		ProviderName:    types.StringValue("production"),
		Name:            types.StringValue("payments"),
		BoundTags:       tags("payments"),
		BoundIAMRoleARN: roles("arn:aws:iam::123456789012:role/agent"),
		CeilingPolicies: types.SetNull(types.StringType),
		GroupPolicies:   types.SetNull(types.StringType),
	}

	for _, tc := range []struct {
		name      string
		stateTags types.Map
		stateRole types.Set
		planTags  types.Map
		planRole  types.Set
		replace   string
	}{
		{
			name:      "create with tags only",
			stateTags: types.MapNull(types.StringType),
			stateRole: types.SetNull(types.StringType),
			planTags:  tags("payments"),
			planRole:  types.SetNull(types.StringType),
		},
		{
			name:      "edit tags in place",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  tags("billing"),
			planRole:  old.BoundIAMRoleARN,
		},
		{
			name:      "edit roles in place",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  old.BoundTags,
			planRole:  roles("arn:aws:iam::123456789012:role/billing"),
		},
		{
			name:      "add roles to tag-only cohort in place",
			stateTags: old.BoundTags,
			stateRole: types.SetNull(types.StringType),
			planTags:  old.BoundTags,
			planRole:  old.BoundIAMRoleARN,
		},
		{
			name:      "add tags to role-only cohort in place",
			stateTags: types.MapNull(types.StringType),
			stateRole: old.BoundIAMRoleARN,
			planTags:  old.BoundTags,
			planRole:  old.BoundIAMRoleARN,
		},
		{
			name:      "remove all tags triggers replacement",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  types.MapNull(types.StringType),
			planRole:  old.BoundIAMRoleARN,
			replace:   "bound_tags",
		},
		{
			name:      "remove all roles triggers replacement",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  old.BoundTags,
			planRole:  types.SetNull(types.StringType),
			replace:   "bound_iam_role_arn",
		},
		{
			name:      "unknown tags does not replace",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  types.MapUnknown(types.StringType),
			planRole:  old.BoundIAMRoleARN,
		},
		{
			name:      "unknown roles does not replace",
			stateTags: old.BoundTags,
			stateRole: old.BoundIAMRoleARN,
			planTags:  old.BoundTags,
			planRole:  types.SetUnknown(types.StringType),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := old
			prior.BoundTags, prior.BoundIAMRoleARN = tc.stateTags, tc.stateRole
			state := tfsdk.State{Schema: resp.Schema}
			require.Empty(t, state.Set(ctx, &prior))

			next := old
			next.BoundTags, next.BoundIAMRoleARN = tc.planTags, tc.planRole
			plan := tfsdk.Plan{Schema: resp.Schema}
			require.Empty(t, plan.Set(ctx, &next))

			var tagResp planmodifier.MapResponse
			for _, mod := range resp.Schema.Attributes["bound_tags"].(schema.MapAttribute).PlanModifiers {
				mod.PlanModifyMap(ctx, planmodifier.MapRequest{
					State:      state,
					Plan:       plan,
					Path:       path.Root("bound_tags"),
					StateValue: tc.stateTags,
					PlanValue:  tc.planTags,
				}, &tagResp)
			}
			var roleResp planmodifier.SetResponse
			for _, mod := range resp.Schema.Attributes["bound_iam_role_arn"].(schema.SetAttribute).PlanModifiers {
				mod.PlanModifySet(ctx, planmodifier.SetRequest{
					State:      state,
					Plan:       plan,
					Path:       path.Root("bound_iam_role_arn"),
					StateValue: tc.stateRole,
					PlanValue:  tc.planRole,
				}, &roleResp)
			}

			require.Equal(t, tc.replace == "bound_tags", tagResp.RequiresReplace)
			require.Equal(t, tc.replace == "bound_iam_role_arn", roleResp.RequiresReplace)

			diagnostics := append(tagResp.Diagnostics, roleResp.Diagnostics...)
			if tc.replace == "" {
				require.Empty(t, diagnostics)
				return
			}
			require.Len(t, diagnostics, 1)
			require.Equal(t, diag.SeverityWarning, diagnostics[0].Severity())
			require.Contains(t, diagnostics[0].Summary(), tc.replace)
			require.Contains(t, diagnostics[0].Detail(), "destroy and recreate the cohort")
			require.Contains(t, diagnostics[0].Detail(), "identity group")
		})
	}
}

// TestAgentCohortUnit_ReadResponse verifies handling of Vault-added ceiling policies, absent bindings, and read errors.
func TestAgentCohortUnit_ReadResponse(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/agent-registry/providers/aws/production/cohorts/payments":
			fmt.Fprint(w, `{"data":{"name":"payments","bound_tags":{"team":"payments"},
				"ceiling_policies":["default","default-ceiling","limit"],"group_policies":[],
				"optional_authorization_details":true,"no_default_ceiling_policy":false}}`)
		case "/v1/agent-registry/providers/aws/production/cohorts/roles-only":
			fmt.Fprint(w, `{"data":{"name":"roles-only","bound_iam_role_arn":["arn:aws:iam::123456789012:role/agent"],
				"ceiling_policies":[],"group_policies":[],"optional_authorization_details":false,"no_default_ceiling_policy":false}}`)
		case "/v1/agent-registry/providers/aws/production/cohorts/no-default":
			fmt.Fprint(w, `{"data":{"name":"no-default","bound_tags":{"team":"core"},
				"ceiling_policies":["default","limit"],"group_policies":["readers"],
				"optional_authorization_details":false,"no_default_ceiling_policy":true}}`)
		case "/v1/agent-registry/providers/aws/production/cohorts/error":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errors":["internal error"]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[]}`)
		}
	}))
	defer server.Close()

	c, err := api.NewClient(&api.Config{Address: server.URL})
	require.NoError(t, err)

	// Explicitly configured "default" is preserved while Vault-added "default-ceiling" is filtered out
	data := agentCohortModel{
		ProviderType:    types.StringValue("aws"),
		ProviderName:    types.StringValue("production"),
		Name:            types.StringValue("payments"),
		CeilingPolicies: types.SetValueMust(types.StringType, []attr.Value{types.StringValue("default"), types.StringValue("limit")}),
		GroupPolicies:   types.SetNull(types.StringType),
	}
	var diags diag.Diagnostics
	require.True(t, data.read(ctx, c, &diags), "%v", diags)
	require.Empty(t, diags)
	require.True(t, data.GroupPolicies.IsNull())
	require.True(t, data.BoundIAMRoleARN.IsNull())
	var ceilings []string
	require.Empty(t, data.CeilingPolicies.ElementsAs(ctx, &ceilings, false))
	require.ElementsMatch(t, []string{"default", "limit"}, ceilings)

	// Role only cohort keeps bound_tags as null rather than an empty map
	roleOnly := agentCohortModel{
		ProviderType:    types.StringValue("aws"),
		ProviderName:    types.StringValue("production"),
		Name:            types.StringValue("roles-only"),
		BoundTags:       types.MapNull(types.StringType),
		BoundIAMRoleARN: types.SetNull(types.StringType),
		CeilingPolicies: types.SetNull(types.StringType),
		GroupPolicies:   types.SetNull(types.StringType),
	}
	require.True(t, roleOnly.read(ctx, c, &diags), "%v", diags)
	require.Empty(t, diags)
	require.True(t, roleOnly.BoundTags.IsNull())
	var roles []string
	require.Empty(t, roleOnly.BoundIAMRoleARN.ElementsAs(ctx, &roles, false))
	require.Equal(t, []string{"arn:aws:iam::123456789012:role/agent"}, roles)

	// When no_default_ceiling_policy is true, Vault-returned defaults are not stripped
	noDefault := agentCohortModel{
		ProviderType:    types.StringValue("aws"),
		ProviderName:    types.StringValue("production"),
		Name:            types.StringValue("no-default"),
		CeilingPolicies: types.SetNull(types.StringType),
		GroupPolicies:   types.SetNull(types.StringType),
	}
	require.True(t, noDefault.read(ctx, c, &diags), "%v", diags)
	require.Empty(t, diags)
	require.Empty(t, noDefault.CeilingPolicies.ElementsAs(ctx, &ceilings, false))
	require.ElementsMatch(t, []string{"default", "limit"}, ceilings)

	// 404 returns false without error diagnostics
	data.Name = types.StringValue("missing")
	require.False(t, data.read(ctx, c, &diags))
	require.Empty(t, diags)

	// Non-404 error returns false with an error diagnostic
	data.Name = types.StringValue("error")
	require.False(t, data.read(ctx, c, &diags))
	require.True(t, diags.HasError())
}
