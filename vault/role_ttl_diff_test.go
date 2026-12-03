// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import "testing"

func TestSuppressEquivalentRoleTTL(t *testing.T) {
	for _, tc := range []struct {
		name, oldValue, newValue string
		want                     bool
	}{
		{"PKI TTL", "86400", "24h", true},
		{"PKI max TTL", "172800", "48h", true},
		{"SSH TTL", "3600", "1h", true},
		{"SSH max TTL", "7200", "2h", true},
		{"seconds", "3600", "3600", true},
		{"changed duration", "3600", "2h", false},
		{"invalid duration", "3600", "invalid", false},
		{"subsecond duration", "3600", "3600s1ms", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := suppressEquivalentRoleTTL("ttl", tc.oldValue, tc.newValue, nil); got != tc.want {
				t.Errorf("suppressEquivalentRoleTTL(%q, %q) = %t, want %t", tc.oldValue, tc.newValue, got, tc.want)
			}
		})
	}
}
