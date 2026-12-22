// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
)

// setMaxTokenValidity adds max_token_validity to a Vault write request.
// Vault keeps the stored value when a write leaves the field out, so Vault 2.3.0
// and later always receive it, including 0, which clears an existing limit.
// Older Vault versions silently ignore the field, so 0 is left out and any other
// value returns an error.
func setMaxTokenValidity(vaultRequest map[string]interface{}, maxTokenValidity types.Int64, supported bool) error {
	if maxTokenValidity.IsNull() || maxTokenValidity.IsUnknown() {
		return nil
	}

	if supported {
		vaultRequest[consts.FieldMaxTokenValidity] = maxTokenValidity.ValueInt64()
		return nil
	}

	if maxTokenValidity.ValueInt64() != 0 {
		return fmt.Errorf("%s requires Vault version %s or later", consts.FieldMaxTokenValidity, provider.VaultVersion230)
	}

	return nil
}
