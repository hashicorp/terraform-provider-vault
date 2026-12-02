// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"testing"

	"github.com/hashicorp/go-version"
)

func TestPkiRoleCsrExtraNamesOIDsSupportedBy(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		enterprise bool
		want       bool
	}{
		// Not in 1.20.x or 2.0.x.
		{"ent 1.20.17", "1.20.17", true, false},
		{"ent 1.21.10", "1.21.10", true, false},
		{"ent 2.0.4", "2.0.4", true, false},
		{"ent 2.1.1", "2.1.1", true, false},

		// Enterprise backports.
		{"ent 1.21.11", "1.21.11", true, true},
		{"ent 1.21.14", "1.21.14", true, true},
		{"ent 2.1.2", "2.1.2", true, true},
		{"ent 2.1.5", "2.1.5", true, true},

		// 2.2.0+ for both editions.
		{"ent 2.2.0", "2.2.0", true, true},
		{"ent 2.3.0", "2.3.0", true, true},
		{"ce 2.2.0", "2.2.0", false, true},
		{"ce 2.3.0", "2.3.0", false, true},

		// Backports are Enterprise only.
		{"ce 1.21.11", "1.21.11", false, false},
		{"ce 2.1.2", "2.1.2", false, false},
		{"ce 2.1.9", "2.1.9", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ver := version.Must(version.NewSemver(tt.version))
			if got := pkiRoleCsrExtraNamesOIDsSupportedBy(ver, tt.enterprise); got != tt.want {
				t.Errorf("pkiRoleCsrExtraNamesOIDsSupportedBy(%s, enterprise=%t) = %t, want %t",
					tt.version, tt.enterprise, got, tt.want)
			}
		})
	}

	t.Run("nil version", func(t *testing.T) {
		if pkiRoleCsrExtraNamesOIDsSupportedBy(nil, true) {
			t.Error("expected false for a nil version")
		}
	})
}
