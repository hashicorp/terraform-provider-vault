// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// suppressEquivalentRoleTTL compares the API's integer seconds with the
// duration strings accepted in role configurations.
func suppressEquivalentRoleTTL(_, oldValue, newValue string, _ *schema.ResourceData) bool {
	oldSeconds, oldOK := roleTTLSeconds(oldValue)
	newSeconds, newOK := roleTTLSeconds(newValue)
	return oldOK && newOK && oldSeconds == newSeconds
}

func roleTTLSeconds(value string) (int64, bool) {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return seconds, true
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration%time.Second != 0 {
		return 0, false
	}
	return int64(duration / time.Second), true
}
