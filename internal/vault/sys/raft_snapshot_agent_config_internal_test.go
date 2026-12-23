// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	fwvalidator "github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
)

func newRaftSnapshotResourceWithVersion(t *testing.T, vaultVersion string) *RaftSnapshotAgentConfigResource {
	t.Helper()

	d := schema.TestResourceDataRaw(t, map[string]*schema.Schema{
		consts.FieldSkipGetVaultVersion:  {Type: schema.TypeBool, Optional: true},
		consts.FieldVaultVersionOverride: {Type: schema.TypeString, Optional: true},
	}, map[string]interface{}{
		consts.FieldVaultVersionOverride: vaultVersion,
	})
	meta, err := provider.NewProviderMeta(d)
	require.NoError(t, err)

	r := &RaftSnapshotAgentConfigResource{}
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: meta}, &resource.ConfigureResponse{})
	return r
}

func raftSnapshotConfig(t *testing.T, model RaftSnapshotAgentConfigModel) tfsdk.Config {
	t.Helper()
	ctx := context.Background()

	r := &RaftSnapshotAgentConfigResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, schemaResp)
	require.False(t, schemaResp.Diagnostics.HasError(), schemaResp.Diagnostics)

	plan := tfsdk.Plan{
		Schema: schemaResp.Schema,
		Raw:    tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), nil),
	}
	diags := plan.Set(ctx, &model)
	require.False(t, diags.HasError(), diags)

	return tfsdk.Config{Schema: plan.Schema, Raw: plan.Raw}
}

func ociModel() RaftSnapshotAgentConfigModel {
	return RaftSnapshotAgentConfigModel{
		Name:            types.StringValue("oci"),
		IntervalSeconds: types.Int64Value(3600),
		Retain:          types.Int64Value(7),
		PathPrefix:      types.StringValue("vault"),
		FilePrefix:      types.StringValue("vault-snapshot"),
		StorageType:     types.StringValue("oracle-oci"),
		OCIAuthMode:     types.StringValue("api_key"),
		OCIRegion:       types.StringValue("us-ashburn-1"),
		OCINamespace:    types.StringValue("mytenancyns"),
		OCIBucket:       types.StringValue("vault-snapshots"),
		OCIEndpoint:     types.StringValue("https://objectstorage.us-ashburn-1.oraclecloud.com"),
		OCIKMSKeyID:     types.StringValue("ocid1.key.oc1..aaaa"),
		OCITenancyOCID:  types.StringValue("ocid1.tenancy.oc1..aaaa"),
		OCIUserOCID:     types.StringValue("ocid1.user.oc1..aaaa"),
		OCIFingerprint:  types.StringValue("12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"),
	}
}

func TestRaftSnapshotAgentConfig_buildConfigOCI(t *testing.T) {
	t.Parallel()

	wo := writeOnlySecrets{
		OCIPrivateKey:           "pem",
		OCIPrivateKeyPassphrase: "passphrase",
	}

	t.Run("all fields sent on 2.3.0", func(t *testing.T) {
		t.Parallel()
		r := newRaftSnapshotResourceWithVersion(t, "2.3.0+ent")
		config, diags := r.buildConfig(ociModel(), wo)
		require.False(t, diags.HasError(), diags)

		assert.Equal(t, map[string]interface{}{
			consts.FieldInterval:                int64(3600),
			consts.FieldRetain:                  int64(7),
			consts.FieldPathPrefix:              "vault",
			consts.FieldFilePrefix:              "vault-snapshot",
			consts.FieldStorageType:             "oracle-oci",
			consts.FieldOCIAuthMode:             "api_key",
			consts.FieldOCIRegion:               "us-ashburn-1",
			consts.FieldOCINamespace:            "mytenancyns",
			consts.FieldOCIBucket:               "vault-snapshots",
			consts.FieldOCIEndpoint:             "https://objectstorage.us-ashburn-1.oraclecloud.com",
			consts.FieldOCIKMSKeyID:             "ocid1.key.oc1..aaaa",
			consts.FieldOCITenancyOCID:          "ocid1.tenancy.oc1..aaaa",
			consts.FieldOCIUserOCID:             "ocid1.user.oc1..aaaa",
			consts.FieldOCIFingerprint:          "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0",
			consts.FieldOCIPrivateKey:           "pem",
			consts.FieldOCIPrivateKeyPassphrase: "passphrase",
		}, config)
	})

	t.Run("unset optional fields omitted", func(t *testing.T) {
		t.Parallel()
		r := newRaftSnapshotResourceWithVersion(t, "2.3.0+ent")
		m := ociModel()
		m.OCIAuthMode = types.StringValue("oke_workload_identity")
		m.OCIEndpoint = types.StringNull()
		m.OCIKMSKeyID = types.StringNull()
		m.OCITenancyOCID = types.StringNull()
		m.OCIUserOCID = types.StringNull()
		m.OCIFingerprint = types.StringNull()

		config, diags := r.buildConfig(m, writeOnlySecrets{})
		require.False(t, diags.HasError(), diags)

		for _, k := range []string{
			consts.FieldOCIEndpoint, consts.FieldOCIKMSKeyID, consts.FieldOCITenancyOCID,
			consts.FieldOCIUserOCID, consts.FieldOCIFingerprint, consts.FieldOCIPrivateKey,
			consts.FieldOCIPrivateKeyPassphrase,
		} {
			assert.NotContains(t, config, k)
		}
		assert.Equal(t, "oke_workload_identity", config[consts.FieldOCIAuthMode])
	})

	t.Run("missing bucket", func(t *testing.T) {
		t.Parallel()
		r := newRaftSnapshotResourceWithVersion(t, "2.3.0+ent")
		m := ociModel()
		m.OCIBucket = types.StringNull()

		_, diags := r.buildConfig(m, wo)
		require.True(t, diags.HasError())
		assert.Contains(t, diags.Errors()[0].Detail(), "specified oracle-oci storage without setting oci_bucket")
	})

	t.Run("missing region", func(t *testing.T) {
		t.Parallel()
		r := newRaftSnapshotResourceWithVersion(t, "2.3.0+ent")
		m := ociModel()
		m.OCIRegion = types.StringValue("")

		_, diags := r.buildConfig(m, wo)
		require.True(t, diags.HasError())
		assert.Contains(t, diags.Errors()[0].Detail(), "specified oracle-oci storage without setting oci_region")
	})

	t.Run("OCI fields not sent before 2.3.0", func(t *testing.T) {
		t.Parallel()
		r := newRaftSnapshotResourceWithVersion(t, "2.2.0+ent")
		config, diags := r.buildConfig(ociModel(), wo)
		require.False(t, diags.HasError(), diags)

		assert.Equal(t, "oracle-oci", config[consts.FieldStorageType])
		for k := range config {
			assert.NotContains(t, k, "oci_")
		}
	})
}

func TestRaftSnapshotAgentConfig_calculateSecretsHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := &RaftSnapshotAgentConfigResource{}

	t.Run("no secrets", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, r.calculateSecretsHash(ctx, raftSnapshotConfig(t, ociModel())))
	})

	t.Run("AWS-only hash unchanged", func(t *testing.T) {
		t.Parallel()
		m := RaftSnapshotAgentConfigModel{AWSSecretAccessKeyWO: types.StringValue("secret")}
		sum := sha256.Sum256([]byte("aws_secret_access_key_wo:secret"))
		assert.Equal(t, hex.EncodeToString(sum[:]), r.calculateSecretsHash(ctx, raftSnapshotConfig(t, m)))
	})

	t.Run("OCI secrets change the hash", func(t *testing.T) {
		t.Parallel()
		m := ociModel()
		m.OCIPrivateKeyWO = types.StringValue("pem-v1")
		h1 := r.calculateSecretsHash(ctx, raftSnapshotConfig(t, m))
		require.NotEmpty(t, h1)

		m.OCIPrivateKeyWO = types.StringValue("pem-v2")
		h2 := r.calculateSecretsHash(ctx, raftSnapshotConfig(t, m))
		assert.NotEqual(t, h1, h2)

		m.OCIPrivateKeyPassphraseWO = types.StringValue("passphrase")
		h3 := r.calculateSecretsHash(ctx, raftSnapshotConfig(t, m))
		assert.NotEqual(t, h2, h3)
	})
}

func TestRaftSnapshotAgentConfig_secretsWOVersionValidator(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tests := []struct {
		name    string
		version types.Int64
		model   RaftSnapshotAgentConfigModel
		wantErr bool
	}{
		{
			name:    "version unset",
			version: types.Int64Null(),
		},
		{
			name:    "version without secrets",
			version: types.Int64Value(1),
			wantErr: true,
		},
		{
			name:    "version with AWS secret",
			version: types.Int64Value(1),
			model:   RaftSnapshotAgentConfigModel{AWSSecretAccessKeyWO: types.StringValue("secret")},
		},
		{
			name:    "version with OCI private key",
			version: types.Int64Value(1),
			model:   RaftSnapshotAgentConfigModel{OCIPrivateKeyWO: types.StringValue("pem")},
		},
		{
			name:    "version with OCI passphrase",
			version: types.Int64Value(1),
			model:   RaftSnapshotAgentConfigModel{OCIPrivateKeyPassphraseWO: types.StringValue("passphrase")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.model.SecretsWOVersion = tt.version
			req := fwvalidator.Int64Request{
				Path:        path.Root(consts.FieldSecretsWOVersion),
				ConfigValue: tt.version,
				Config:      raftSnapshotConfig(t, tt.model),
			}
			resp := &fwvalidator.Int64Response{}
			secretsWOVersionValidator{}.ValidateInt64(ctx, req, resp)
			assert.Equal(t, tt.wantErr, resp.Diagnostics.HasError(), resp.Diagnostics)
		})
	}
}
