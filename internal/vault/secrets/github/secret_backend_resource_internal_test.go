// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestGitHubSecretBackend_configRequestData(t *testing.T) {
	base := GitHubSecretBackendModel{
		AppID:            types.Int64Value(42),
		BaseURL:          types.StringUnknown(),
		CACert:           types.StringNull(),
		VerifyConnection: types.BoolNull(),
	}

	t.Run("absent ca_cert is sent empty so the engine clears it", func(t *testing.T) {
		if v, ok := configRequestData(base, "KEY")["ca_cert"]; !ok || v != "" {
			t.Fatalf("ca_cert: got %v, %t; want an empty string", v, ok)
		}
	})

	t.Run("ca_cert is sent when set", func(t *testing.T) {
		m := base
		m.CACert = types.StringValue("PEM")
		if got := configRequestData(m, "KEY")["ca_cert"]; got != "PEM" {
			t.Fatalf("ca_cert %v", got)
		}
	})

	t.Run("verify_connection defaults to true", func(t *testing.T) {
		if got := configRequestData(base, "KEY")["verify_connection"]; got != true {
			t.Fatalf("null: got %v", got)
		}
		m := base
		m.VerifyConnection = types.BoolValue(false)
		if got := configRequestData(m, "KEY")["verify_connection"]; got != false {
			t.Fatalf("false: got %v", got)
		}
	})

	t.Run("the key is sent", func(t *testing.T) {
		if got := configRequestData(base, "KEY")["private_key"]; got != "KEY" {
			t.Fatalf("private_key %v", got)
		}
	})

	t.Run("base_url is omitted when unknown", func(t *testing.T) {
		if _, ok := configRequestData(base, "KEY")["base_url"]; ok {
			t.Fatal("base_url present while unknown")
		}
		m := base
		m.BaseURL = types.StringValue("https://ghe.example.com/api/v3")
		if got := configRequestData(m, "KEY")["base_url"]; got != "https://ghe.example.com/api/v3" {
			t.Fatalf("base_url: got %v", got)
		}
	})
}
