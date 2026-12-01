// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package github

import (
	"context"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestGitHubSecretBackendRole_roleRequestData(t *testing.T) {
	ctx := context.Background()
	perms, _ := types.MapValueFrom(ctx, types.StringType, map[string]string{"contents": "read", "future_thing": "write"})

	t.Run("null lists and ttl are sent as empty and zero", func(t *testing.T) {
		got, diags := roleRequestData(GitHubSecretBackendRoleModel{
			InstallationID: types.Int64Value(7),
			Repositories:   types.ListNull(types.StringType),
			RepositoryIDs:  types.ListNull(types.Int64Type),
			Permissions:    perms,
			TTL:            types.Int64Null(),
		})
		if diags.HasError() {
			t.Fatal(diags)
		}
		if !reflect.DeepEqual(got["repositories"], []string{}) {
			t.Fatalf("repositories: got %#v, want an empty list", got["repositories"])
		}
		if !reflect.DeepEqual(got["repository_ids"], []int64{}) {
			t.Fatalf("repository_ids: got %#v, want an empty list", got["repository_ids"])
		}
		if got["ttl"] != int64(0) {
			t.Fatalf("ttl: got %#v, want 0", got["ttl"])
		}
	})

	t.Run("values and unfamiliar permission names are preserved", func(t *testing.T) {
		repos, _ := types.ListValueFrom(ctx, types.StringType, []string{"a", "b"})
		ids, _ := types.ListValueFrom(ctx, types.Int64Type, []int64{12345})
		got, diags := roleRequestData(GitHubSecretBackendRoleModel{
			InstallationID: types.Int64Value(7),
			Repositories:   repos,
			RepositoryIDs:  ids,
			Permissions:    perms,
			TTL:            types.Int64Value(600),
		})
		if diags.HasError() {
			t.Fatal(diags)
		}
		if !reflect.DeepEqual(got["repositories"], []string{"a", "b"}) ||
			!reflect.DeepEqual(got["repository_ids"], []int64{12345}) ||
			!reflect.DeepEqual(got["permissions"], map[string]string{"contents": "read", "future_thing": "write"}) ||
			got["ttl"] != int64(600) || got["installation_id"] != int64(7) {
			t.Fatalf("unexpected request data: %#v", got)
		}
	})
}

func TestGitHubSecretBackendRole_listOrNull(t *testing.T) {
	ctx := context.Background()
	var elem attr.Type = types.StringType
	empty, _ := types.ListValueFrom(ctx, elem, []string{})

	var diags diag.Diagnostics

	if got := listOrNull(ctx, types.ListNull(elem), elem, []string{}, &diags); !got.IsNull() {
		t.Fatal("empty values with a null current value must be null")
	}
	if got := listOrNull(ctx, empty, elem, []string{}, &diags); got.IsNull() {
		t.Fatal("empty values with an empty current list must stay an empty list")
	}
	got := listOrNull(ctx, types.ListNull(elem), elem, []string{"a"}, &diags)
	if len(got.Elements()) != 1 {
		t.Fatalf("got %v", got)
	}
}
