// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"context"
	"fmt"
	"os"

	"github.com/go-viper/mapstructure/v2"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/vault/api"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/base"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/client"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/errutil"
	"github.com/hashicorp/terraform-provider-vault/internal/framework/model"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	"github.com/hashicorp/terraform-provider-vault/util"
)

var _ resource.ResourceWithImportState = &IdentityTPMGroupResource{}

func NewIdentityTPMGroupResource() resource.Resource {
	return &IdentityTPMGroupResource{}
}

type IdentityTPMGroupResource struct {
	base.ResourceWithConfigure
}

type IdentityTPMGroupModel struct {
	base.BaseModel

	Name           types.String `tfsdk:"name"`
	MemberTPMIDs   types.Set    `tfsdk:"member_tpm_ids"`
	MemberTPMNames types.Set    `tfsdk:"member_tpm_names"`
	Metadata       types.Map    `tfsdk:"metadata"`
	TPMGroupID     types.String `tfsdk:"tpm_group_id"`
}

type identityTPMGroupAPIModel struct {
	Name         string            `json:"name" mapstructure:"name"`
	MemberTPMIDs []string          `json:"member_tpm_ids,omitempty" mapstructure:"member_tpm_ids,omitempty"`
	Metadata     map[string]string `json:"metadata" mapstructure:"metadata"`
	TPMGroupID   string            `json:"id" mapstructure:"id"`
}

func (r *IdentityTPMGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_identity_tpm_group"
}

func (r *IdentityTPMGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			consts.FieldName: schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Name of the TPM group. Vault generates a name if one is not specified.",
			},
			consts.FieldMemberTPMIDs: schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.ConflictsWith(path.MatchRoot(consts.FieldMemberTPMNames)),
				},
				Description: "Set of TPM IDs that are members of this TPM group.",
			},
			consts.FieldMetadata: schema.MapAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Description: "Metadata to associate with the TPM group.",
			},
			consts.FieldTPMGroupID: schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "The unique ID Vault assigns to this TPM group.",
			},
			consts.FieldMemberTPMNames: schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.ConflictsWith(path.MatchRoot(consts.FieldMemberTPMIDs)),
				},
				Description: "Set of TPM names that are members of this TPM group. " +
					"Alternative to member_tpm_ids; Vault resolves names to IDs server-side. " +
					"Cannot be used together with member_tpm_ids. Requires Vault 2.2.3 or later.",
			},
		},
	}

	base.MustAddBaseSchema(&resp.Schema)
}

func (r *IdentityTPMGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data IdentityTPMGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !provider.IsEnterpriseSupported(r.Meta()) {
		resp.Diagnostics.AddError("Unsupported Vault edition", "TPM auth backend requires Vault Enterprise.")
		return
	}
	// Check if Vault version supports TPM auth (requires 2.2.0+)
	if !r.Meta().IsAPISupported(provider.VaultVersion220) {
		resp.Diagnostics.AddError(
			"Feature Not Supported",
			fmt.Sprintf("TPM group requires Vault version %s or later.", provider.VaultVersion220),
		)
		return
	}
	resp.Diagnostics.Append(r.checkNamesSupported(&data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	requestBody, diags := r.getAPIModel(ctx, vaultClient, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Create uses the collection path with name in the body; read/update/delete use /name/{name}.
	secret, err := vaultClient.Logical().WriteWithContext(ctx, "identity/tpmgroup", requestBody)
	if err != nil {
		resp.Diagnostics.AddError(errutil.VaultCreateErr(err))
		return
	}

	if secret == nil || secret.Data == nil {
		resp.Diagnostics.AddError(errutil.VaultReadResponseNil())
		return
	}

	id, ok := secret.Data["id"].(string)
	if !ok || id == "" {
		resp.Diagnostics.AddError("Unexpected API response", "Expected string 'id' field in create response.")
		return
	}
	data.TPMGroupID = types.StringValue(id)

	secret, err = vaultClient.Logical().ReadWithContext(ctx, r.path(&data))
	if err != nil {
		resp.Diagnostics.AddError(errutil.VaultReadErr(err))
		return
	}
	if secret == nil {
		resp.Diagnostics.AddError(errutil.VaultReadResponseNil())
		return
	}

	resp.Diagnostics.Append(r.populateDataModelFromAPI(ctx, vaultClient, &data, secret)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IdentityTPMGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data IdentityTPMGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	secret, err := vaultClient.Logical().ReadWithContext(ctx, r.path(&data))
	if err != nil {
		resp.Diagnostics.AddError(errutil.VaultReadErr(err))
		return
	}
	if secret == nil {
		tflog.Warn(ctx, "TPM group not found, removing from state")
		resp.State.RemoveResource(ctx)
		return
	}

	resp.Diagnostics.Append(r.populateDataModelFromAPI(ctx, vaultClient, &data, secret)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IdentityTPMGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data IdentityTPMGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var stateData IdentityTPMGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &stateData)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if data.TPMGroupID.IsNull() || data.TPMGroupID.IsUnknown() {
		data.TPMGroupID = stateData.TPMGroupID
	}

	resp.Diagnostics.Append(r.checkNamesSupported(&data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	requestBody, diags := r.getAPIModel(ctx, vaultClient, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resourcePath := r.path(&data)
	if _, err := vaultClient.Logical().WriteWithContext(ctx, resourcePath, requestBody); err != nil {
		resp.Diagnostics.AddError(errutil.VaultUpdateErr(err))
		return
	}

	secret, err := vaultClient.Logical().ReadWithContext(ctx, resourcePath)
	if err != nil {
		resp.Diagnostics.AddError(errutil.VaultReadErr(err))
		return
	}
	if secret == nil {
		resp.Diagnostics.AddError(errutil.VaultReadResponseNil())
		return
	}

	resp.Diagnostics.Append(r.populateDataModelFromAPI(ctx, vaultClient, &data, secret)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IdentityTPMGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data IdentityTPMGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	vaultClient, err := client.GetClient(ctx, r.Meta(), data.Namespace.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(errutil.ClientConfigureErr(err))
		return
	}

	if _, err := vaultClient.Logical().DeleteWithContext(ctx, r.path(&data)); err != nil {
		if util.Is404(err) {
			return
		}
		resp.Diagnostics.AddError(errutil.VaultDeleteErr(err))
	}
}

func (r *IdentityTPMGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	tpmGroupID := req.ID
	if tpmGroupID == "" {
		resp.Diagnostics.AddError("Invalid import identifier", "import identifier cannot be empty")
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldTPMGroupID), tpmGroupID)...)

	ns := os.Getenv(consts.EnvVarVaultNamespaceImport)
	if ns != "" {
		tflog.Info(
			ctx,
			fmt.Sprintf("Environment variable %s set, attempting TF state import", consts.EnvVarVaultNamespaceImport),
			map[string]any{consts.FieldNamespace: ns},
		)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(consts.FieldNamespace), ns)...)
	}
}

func (r *IdentityTPMGroupResource) path(data *IdentityTPMGroupModel) string {
	if !data.TPMGroupID.IsNull() && !data.TPMGroupID.IsUnknown() && data.TPMGroupID.ValueString() != "" {
		return fmt.Sprintf("identity/tpmgroup/id/%s", data.TPMGroupID.ValueString())
	}
	return fmt.Sprintf("identity/tpmgroup/name/%s", data.Name.ValueString())
}

// checkNamesSupported returns an error diagnostic when member_tpm_names is
// configured against a Vault version that does not support resolving identity names.
func (r *IdentityTPMGroupResource) checkNamesSupported(data *IdentityTPMGroupModel) diag.Diagnostics {
	var diags diag.Diagnostics

	hasMemberTPMNames := !data.MemberTPMNames.IsNull() && !data.MemberTPMNames.IsUnknown()

	if hasMemberTPMNames && !r.Meta().IsAPISupported(provider.VaultVersion223) {
		diags.AddError(
			"Feature Not Supported",
			fmt.Sprintf("Specifying member TPM names (member_tpm_names) instead of IDs requires Vault version %s or later.", provider.VaultVersion223),
		)
	}
	return diags
}

func (r *IdentityTPMGroupResource) resolveTPMNamesToIDs(ctx context.Context, vaultClient *api.Client, names []string) ([]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	ids := make([]string, 0, len(names))
	for _, name := range names {
		secret, err := vaultClient.Logical().ReadWithContext(ctx, fmt.Sprintf("identity/tpm/name/%s", name))
		if err != nil {
			diags.AddError(
				"Failed to read TPM by name",
				fmt.Sprintf("Error reading TPM name %q to resolve ID: %s", name, err.Error()),
			)
			return nil, diags
		}
		if secret == nil || secret.Data == nil {
			diags.AddError(
				"TPM not found",
				fmt.Sprintf("TPM with name %q was not found in Vault.", name),
			)
			return nil, diags
		}
		var tpmResp identityTPMAPIModel
		if err := model.ToAPIModel(secret.Data, &tpmResp); err != nil {
			diags.AddError(
				"Unable to translate TPM response data",
				fmt.Sprintf("Error decoding TPM data for name %q: %s", name, err.Error()),
			)
			return nil, diags
		}
		ids = append(ids, tpmResp.TPMID)
	}
	return ids, diags
}

func (r *IdentityTPMGroupResource) getAPIModel(ctx context.Context, vaultClient *api.Client, data *IdentityTPMGroupModel) (map[string]any, diag.Diagnostics) {
	apiModel := identityTPMGroupAPIModel{
		Name: data.Name.ValueString(),
	}

	if diags := data.MemberTPMIDs.ElementsAs(ctx, &apiModel.MemberTPMIDs, false); diags.HasError() {
		return nil, diags
	}

	var memberTPMNames []string
	if diags := data.MemberTPMNames.ElementsAs(ctx, &memberTPMNames, false); diags.HasError() {
		return nil, diags
	}

	if len(memberTPMNames) > 0 {
		ids, idDiags := r.resolveTPMNamesToIDs(ctx, vaultClient, memberTPMNames)
		if idDiags.HasError() {
			return nil, idDiags
		}
		apiModel.MemberTPMIDs = ids
	}

	if diags := data.Metadata.ElementsAs(ctx, &apiModel.Metadata, false); diags.HasError() {
		return nil, diags
	}

	var requestBody map[string]any
	if err := mapstructure.Decode(apiModel, &requestBody); err != nil {
		return nil, diag.Diagnostics{
			diag.NewErrorDiagnostic("Failed to decode TPM group API model to map", err.Error()),
		}
	}

	// When neither member TPM names nor member TPM IDs are configured (or both are omitted/cleared),
	// explicitly send an empty member_tpm_ids list so Vault clears any previously configured members.
	if len(memberTPMNames) == 0 && len(apiModel.MemberTPMIDs) == 0 {
		requestBody[consts.FieldMemberTPMIDs] = []string{}
	}

	return requestBody, nil
}

func (r *IdentityTPMGroupResource) resolveTPMIDsToNames(ctx context.Context, vaultClient *api.Client, ids []string) ([]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		secret, err := vaultClient.Logical().ReadWithContext(ctx, fmt.Sprintf("identity/tpm/id/%s", id))
		if err != nil {
			diags.AddError(
				"Failed to read TPM by ID",
				fmt.Sprintf("Error reading TPM ID %q to resolve name: %s", id, err.Error()),
			)
			return nil, diags
		}
		if secret == nil || secret.Data == nil {
			tflog.Warn(
				ctx,
				fmt.Sprintf("TPM with ID %q was not found in Vault; skipping member from state", id),
			)
			continue
		}
		var tpmResp identityTPMAPIModel
		if err := model.ToAPIModel(secret.Data, &tpmResp); err != nil {
			diags.AddError(
				"Unable to translate TPM response data",
				fmt.Sprintf("Error decoding TPM data for ID %q: %s", id, err.Error()),
			)
			return nil, diags
		}
		names = append(names, tpmResp.Name)
	}
	return names, diags
}

func (r *IdentityTPMGroupResource) populateDataModelFromAPI(ctx context.Context, vaultClient *api.Client, data *IdentityTPMGroupModel, resp *api.Secret) diag.Diagnostics {
	if resp == nil || resp.Data == nil {
		return diag.Diagnostics{
			diag.NewErrorDiagnostic("Missing data in API response", "The API response or response data was nil."),
		}
	}

	var readResp identityTPMGroupAPIModel
	if err := model.ToAPIModel(resp.Data, &readResp); err != nil {
		return diag.Diagnostics{
			diag.NewErrorDiagnostic("Unable to translate Vault response data", err.Error()),
		}
	}

	// Update data model with values from Vault
	data.Name = types.StringValue(readResp.Name)
	data.TPMGroupID = types.StringValue(readResp.TPMGroupID)

	// member_tpm_names and member_tpm_ids are mutually exclusive. Vault always stores and
	// returns member_tpm_ids (it resolves names to IDs on write). It never returns
	// member_tpm_names in a GET response.
	// When the user configured member_tpm_names: resolve the returned member_tpm_ids to names
	// via Vault's identity/tpm/id/ API and reflect them in MemberTPMNames so drift is detected.
	// When the user configured member_tpm_ids (or neither): populate MemberTPMIDs from the
	// Vault response as usual, and ensure MemberTPMNames is null in state.
	if !data.MemberTPMNames.IsNull() && !data.MemberTPMNames.IsUnknown() {
		data.MemberTPMIDs = types.SetNull(types.StringType)
		if len(readResp.MemberTPMIDs) == 0 {
			data.MemberTPMNames, _ = types.SetValueFrom(ctx, types.StringType, []string{})
		} else {
			names, nameDiags := r.resolveTPMIDsToNames(ctx, vaultClient, readResp.MemberTPMIDs)
			if nameDiags.HasError() {
				return nameDiags
			}
			memberTPMNames, memberDiags := types.SetValueFrom(ctx, types.StringType, names)
			if memberDiags.HasError() {
				return memberDiags
			}
			data.MemberTPMNames = memberTPMNames
		}
	} else {
		if len(readResp.MemberTPMIDs) == 0 {
			if data.MemberTPMIDs.IsNull() {
				data.MemberTPMIDs = types.SetNull(types.StringType)
			} else {
				data.MemberTPMIDs, _ = types.SetValueFrom(ctx, types.StringType, []string{})
			}
		} else {
			memberTPMIDs, memberDiags := types.SetValueFrom(ctx, types.StringType, readResp.MemberTPMIDs)
			if memberDiags.HasError() {
				return memberDiags
			}
			data.MemberTPMIDs = memberTPMIDs
		}
		data.MemberTPMNames = types.SetNull(types.StringType)
	}

	metadata, metaDiags := types.MapValueFrom(ctx, types.StringType, readResp.Metadata)
	if metaDiags.HasError() {
		return metaDiags
	}
	data.Metadata = metadata

	return nil
}
