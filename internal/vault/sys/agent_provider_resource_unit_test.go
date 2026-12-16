// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestAgentProviderResourceSchema(t *testing.T) {
	ctx := context.Background()
	response := &resource.SchemaResponse{}
	NewAgentProviderResource().Schema(ctx, resource.SchemaRequest{}, response)
	if response.Diagnostics.HasError() {
		t.Fatalf("Schema method diagnostics: %+v", response.Diagnostics)
	}
	if diagnostics := response.Schema.ValidateImplementation(ctx); diagnostics.HasError() {
		t.Fatalf("Schema validation diagnostics: %+v", diagnostics)
	}

	for _, field := range []string{
		"access_key_id",
		"secret_access_key",
		"role_arn",
		"external_id",
		"region",
		"identity_token_audience",
		"identity_token_key",
		"identity_token_ttl",
	} {
		attr, ok := response.Schema.Attributes[field]
		if !ok {
			t.Fatalf("schema is missing write-only field %q", field)
		}
		switch typed := attr.(type) {
		case schema.StringAttribute:
			if !typed.WriteOnly {
				t.Errorf("schema field %q must be write-only", field)
			}
		default:
			t.Errorf("schema field %q has unexpected type %T", field, attr)
		}
	}
}

func TestAgentProviderNameRejectsEmptyString(t *testing.T) {
	ctx := context.Background()
	response := &resource.SchemaResponse{}
	NewAgentProviderResource().Schema(ctx, resource.SchemaRequest{}, response)
	if response.Diagnostics.HasError() {
		t.Fatalf("Schema method diagnostics: %+v", response.Diagnostics)
	}

	name := response.Schema.Attributes["name"].(schema.StringAttribute)
	if len(name.Validators) == 0 {
		t.Fatal("name attribute has no validators")
	}
	for _, nameValidator := range name.Validators {
		var validation validator.StringResponse
		nameValidator.ValidateString(ctx, validator.StringRequest{
			ConfigValue: types.StringValue(""),
		}, &validation)
		if validation.Diagnostics.HasError() {
			return
		}
	}
	t.Fatal("empty name was accepted")
}

func TestAgentProviderPayload(t *testing.T) {
	accessKeyID := "AKIAEXAMPLE"
	emptyRegion := ""
	payload := agentProviderPayload(AgentProviderResourceModel{
		Enabled:          types.BoolValue(false),
		SyncFrequency:    types.StringValue("24h"),
		VerifyConnection: types.BoolValue(false),
	}, AgentProviderResourceModel{
		AccessKeyID: types.StringValue(accessKeyID),
		Region:      types.StringValue(emptyRegion),
	}, true)

	if payload["enabled"] != false {
		t.Fatalf("enabled = %v, want false", payload["enabled"])
	}
	if payload["sync_frequency"] != "24h" {
		t.Fatalf("sync_frequency = %v, want 24h", payload["sync_frequency"])
	}
	if payload["verify_connection"] != false {
		t.Fatalf("verify_connection = %v, want false", payload["verify_connection"])
	}
	if payload["access_key_id"] != accessKeyID {
		t.Fatalf("access_key_id = %v, want %q", payload["access_key_id"], accessKeyID)
	}
	if value, ok := payload["region"]; !ok || value != "" {
		t.Fatalf("region = %v, present = %t; want explicitly empty", value, ok)
	}
	if _, ok := payload["secret_access_key"]; ok {
		t.Fatal("secret_access_key should be omitted when unset")
	}

	payload = agentProviderPayload(AgentProviderResourceModel{}, AgentProviderResourceModel{
		AccessKeyID: types.StringValue(accessKeyID),
	}, false)
	if _, ok := payload["access_key_id"]; ok {
		t.Fatal("write-only credential should be omitted when unchanged")
	}
}

func TestAgentProviderCredentialsHash(t *testing.T) {
	if got := agentProviderCredentialsHash(AgentProviderResourceModel{}); got != "" {
		t.Fatalf("empty credentials hash = %q, want empty", got)
	}
	firstSecret := "not-for-state-v1"
	secondSecret := "not-for-state-v2"
	firstHash := agentProviderCredentialsHash(AgentProviderResourceModel{SecretAccessKey: types.StringValue(firstSecret)})
	secondHash := agentProviderCredentialsHash(AgentProviderResourceModel{SecretAccessKey: types.StringValue(secondSecret)})
	if firstHash == "" || firstHash == firstSecret {
		t.Fatalf("unexpected credentials hash %q", firstHash)
	}
	if firstHash == secondHash {
		t.Fatal("changing a credential did not change its hash")
	}
}

func TestAgentProviderIDParts(t *testing.T) {
	providerType, name, err := agentProviderIDParts("aws/example")
	if err != nil {
		t.Fatal(err)
	}
	if providerType != "aws" || name != "example" {
		t.Fatalf("ID parts = %q, %q; want aws, example", providerType, name)
	}
	for _, invalidID := range []string{"", "aws", "/example", "aws/"} {
		if _, _, err := agentProviderIDParts(invalidID); err == nil {
			t.Errorf("agentProviderIDParts(%q) succeeded, want error", invalidID)
		}
	}
}

func TestAgentProviderFrequency(t *testing.T) {
	tests := []struct {
		name       string
		value      interface{}
		configured types.String
		want       string
	}{
		{name: "seconds", value: int64(86400), configured: types.StringValue("24h"), want: "24h"},
		{name: "json number", value: json.Number("3600"), want: "1h0m0s"},
		{name: "duration string", value: "90m", configured: types.StringValue("90m"), want: "90m"},
		{name: "duration with seconds", value: "1h0m10s", configured: types.StringValue("1h10s"), want: "1h10s"},
		{name: "configured duration differs", value: "1h10s", configured: types.StringValue("90m"), want: "1h0m10s"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := agentProviderFrequency(test.value, test.configured)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("frequency = %q, want %q", got, test.want)
			}
		})
	}

	for _, invalid := range []interface{}{float64(1.5), int64(-1), "not-a-duration"} {
		if _, err := agentProviderFrequency(invalid, types.StringNull()); err == nil {
			t.Errorf("agentProviderFrequency(%v) succeeded, want error", invalid)
		}
	}
}
