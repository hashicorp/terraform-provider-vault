// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package sys

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	sdk "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/stretchr/testify/require"

	"github.com/hashicorp/terraform-provider-vault/internal/provider"
)

type cohortRequest struct {
	method, namespace string
	body              map[string]any
}

// newMockCohortVaultServer returns canned cohort responses and records requests
func newMockCohortVaultServer(t *testing.T) (*httptest.Server, *sync.Mutex, *[]cohortRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []cohortRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/v1/auth/token/lookup-self":
			fmt.Fprint(w, `{"data":{"policies":["root"],"ttl":3600,"path":"auth/token/create"}}`)
			return
		case "/v1/auth/token/create":
			fmt.Fprint(w, `{"auth":{"client_token":"mock-child","lease_duration":3600}}`)
			return
		case "/v1/agent-registry/providers/aws/production/cohorts/payments":
		default:
			http.Error(w, `{"errors":["unexpected path"]}`, http.StatusNotFound)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		call := cohortRequest{method: req.Method, namespace: req.Header.Get("X-Vault-Namespace")}
		if req.Method == http.MethodPut || req.Method == http.MethodPost {
			if err := json.NewDecoder(req.Body).Decode(&call.body); err != nil {
				t.Errorf("decode cohort request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		requests = append(requests, call)
		switch len(requests) {
		case 1, 3, 5:
			w.WriteHeader(http.StatusNoContent)
		case 2:
			fmt.Fprint(w, `{"data":{"name":"payments","bound_tags":{"team":"payments"},"ceiling_policies":["default","default-ceiling"],"group_policies":["payments-read"],"no_default_ceiling_policy":false,"optional_authorization_details":false}}`)
		case 4:
			fmt.Fprint(w, `{"data":{"name":"payments","bound_tags":{"team":"billing"},"ceiling_policies":["default","default-ceiling"],"group_policies":[],"no_default_ceiling_policy":false,"optional_authorization_details":false}}`)
		case 6:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[]}`)
		default:
			t.Errorf("unexpected cohort request: %s", req.Method)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)
	return server, &mu, &requests
}

// configureCohortResource creates a resource connected to the test server
func configureCohortResource(t *testing.T, addr, version string) (*agentCohortResource, resource.SchemaResponse) {
	t.Helper()
	ctx := context.Background()
	meta, err := provider.NewProviderMeta(sdk.TestResourceDataRaw(t, provider.NewProvider(nil, nil).Schema, map[string]any{
		"address":                addr,
		"token":                  "test-token",
		"vault_version_override": version,
	}))
	require.NoError(t, err)
	r := &agentCohortResource{}
	var config resource.ConfigureResponse
	r.Configure(ctx, resource.ConfigureRequest{ProviderData: meta}, &config)
	require.Empty(t, config.Diagnostics)
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	return r, schemaResp
}

// TestAgentCohortLifecycle verifies requests and state across create, update, delete, and refresh after Vault reports the cohort missing
func TestAgentCohortLifecycle(t *testing.T) {
	ctx := context.Background()
	server, mu, requests := newMockCohortVaultServer(t)
	r, schemaResp := configureCohortResource(t, server.URL, "2.3.0+ent")
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	data := agentCohortModel{
		ProviderType:                 types.StringValue("aws"),
		ProviderName:                 types.StringValue("production"),
		Name:                         types.StringValue("payments"),
		BoundTags:                    types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue("payments")}),
		BoundIAMRoleARN:              types.SetNull(types.StringType),
		CeilingPolicies:              types.SetNull(types.StringType),
		GroupPolicies:                types.SetValueMust(types.StringType, []attr.Value{types.StringValue("payments-read")}),
		NoDefaultCeilingPolicy:       types.BoolValue(false),
		OptionalAuthorizationDetails: types.BoolValue(false),
	}
	data.Namespace = types.StringValue("ns1")
	require.Empty(t, plan.Set(ctx, &data))
	created := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	require.Empty(t, created.Diagnostics)
	data.ID = types.StringValue("aws/production/payments")
	require.Empty(t, plan.Set(ctx, &data))
	require.True(t, plan.Raw.Equal(created.State.Raw))

	data.BoundTags = types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue("billing")})
	data.GroupPolicies = types.SetNull(types.StringType)
	require.Empty(t, plan.Set(ctx, &data))
	updated := resource.UpdateResponse{State: created.State}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, State: created.State}, &updated)
	require.Empty(t, updated.Diagnostics)
	require.True(t, plan.Raw.Equal(updated.State.Raw))

	var deleted resource.DeleteResponse
	r.Delete(ctx, resource.DeleteRequest{State: updated.State}, &deleted)
	require.Empty(t, deleted.Diagnostics)
	refreshed := resource.ReadResponse{State: updated.State}
	r.Read(ctx, resource.ReadRequest{State: updated.State}, &refreshed)
	require.Empty(t, refreshed.Diagnostics)
	require.True(t, refreshed.State.Raw.IsNull())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, *requests, 6)
	require.Equal(t, []string{"PUT", "GET", "PUT", "GET", "DELETE", "GET"},
		[]string{(*requests)[0].method, (*requests)[1].method, (*requests)[2].method, (*requests)[3].method, (*requests)[4].method, (*requests)[5].method})
	for _, call := range *requests {
		require.Equal(t, "ns1", call.namespace)
	}
	require.Equal(t, map[string]any{"team": "payments"}, (*requests)[0].body["bound_tags"])
	require.Equal(t, map[string]any{"team": "billing"}, (*requests)[2].body["bound_tags"])
	require.Equal(t, []any{}, (*requests)[2].body["group_policies"])
	require.NotContains(t, (*requests)[0].body, "bound_iam_role_arn")
}

// TestAgentCohortLifecycle_EnterpriseRequired verifies that a non-Enterprise provider cannot create a cohort or send a cohort API request.
func TestAgentCohortLifecycle_EnterpriseRequired(t *testing.T) {
	ctx := context.Background()
	server, mu, requests := newMockCohortVaultServer(t)
	r, schemaResp := configureCohortResource(t, server.URL, "2.3.0")
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	require.Empty(t, plan.Set(ctx, agentCohortModel{
		ProviderType:    types.StringValue("aws"),
		ProviderName:    types.StringValue("production"),
		Name:            types.StringValue("payments"),
		BoundTags:       types.MapValueMust(types.StringType, map[string]attr.Value{"team": types.StringValue("payments")}),
		BoundIAMRoleARN: types.SetNull(types.StringType),
		CeilingPolicies: types.SetNull(types.StringType),
		GroupPolicies:   types.SetNull(types.StringType),
	}))
	created := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &created)
	require.True(t, created.Diagnostics.HasError())
	require.Contains(t, created.Diagnostics[0].Summary(), "Enterprise Feature Required")
	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, *requests)
}
