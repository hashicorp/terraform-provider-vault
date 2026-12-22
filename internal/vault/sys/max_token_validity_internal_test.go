// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
)

func TestSetMaxTokenValidity(t *testing.T) {
	tests := []struct {
		name             string
		maxTokenValidity types.Int64
		supported        bool
		wantRequest      map[string]interface{}
		wantErrContains  string
	}{
		{
			name:             "supported Vault receives the limit",
			maxTokenValidity: types.Int64Value(900),
			supported:        true,
			wantRequest:      map[string]interface{}{consts.FieldMaxTokenValidity: int64(900)},
		},
		{
			name:             "supported Vault receives 0 so an existing limit is cleared",
			maxTokenValidity: types.Int64Value(0),
			supported:        true,
			wantRequest:      map[string]interface{}{consts.FieldMaxTokenValidity: int64(0)},
		},
		{
			name:             "older Vault omits 0",
			maxTokenValidity: types.Int64Value(0),
			supported:        false,
			wantRequest:      map[string]interface{}{},
		},
		{
			name:             "older Vault rejects a limit",
			maxTokenValidity: types.Int64Value(900),
			supported:        false,
			wantRequest:      map[string]interface{}{},
			wantErrContains:  "max_token_validity requires Vault version 2.3.0 or later",
		},
		{
			name:             "unknown value is omitted",
			maxTokenValidity: types.Int64Unknown(),
			supported:        true,
			wantRequest:      map[string]interface{}{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vaultRequest := map[string]interface{}{}
			err := setMaxTokenValidity(vaultRequest, tt.maxTokenValidity, tt.supported)

			switch {
			case tt.wantErrContains == "" && err != nil:
				t.Fatalf("setMaxTokenValidity() unexpected error: %v", err)
			case tt.wantErrContains != "" && err == nil:
				t.Fatalf("setMaxTokenValidity() expected error containing %q, got nil", tt.wantErrContains)
			case tt.wantErrContains != "" && !strings.Contains(err.Error(), tt.wantErrContains):
				t.Fatalf("setMaxTokenValidity() error = %q, want substring %q", err.Error(), tt.wantErrContains)
			}

			if !reflect.DeepEqual(vaultRequest, tt.wantRequest) {
				t.Fatalf("setMaxTokenValidity() request = %#v, want %#v", vaultRequest, tt.wantRequest)
			}
		})
	}
}
