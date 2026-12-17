---
layout: "vault"
page_title: "Vault: vault_agent_cohort resource"
sidebar_current: "docs-vault-resource-sys-agent-cohort"
description: |-
  Manages an Agent Registry cohort in Vault Enterprise.
---

# vault\_agent\_cohort

Manages a cohort under an existing AWS agent provider in Vault Enterprise.
A cohort selects agents by AWS tags, IAM role ARNs, or both. Vault grants
group policies through an identity group it manages for the cohort. Ceiling
policies limit the permissions agents can obtain.

## Example Usage

This cohort selects agents tagged `team=payments` under the `production`
agent provider. The provider and both policies must already exist in the
same Vault namespace.

```hcl
resource "vault_agent_cohort" "payments" {
  provider_type = "aws"
  provider_name = "production"
  name          = "payments"

  bound_tags = {
    team = "payments"
  }

  ceiling_policies = ["payments-ceiling"]
  group_policies   = ["payments-read"]
}
```

## Changing bindings

~> **Replacement destroys the cohort and its identity group.** Removing the
entire `bound_tags` or `bound_iam_role_arn` argument while keeping the other
forces Terraform to destroy and recreate the cohort. Vault will deletes the old
identity group then creates a new one. The parent agent provider is not replaced.

For example, if a cohort matches both tags and roles, changing `team` from
`payments` to `billing` updates it in place. Removing `bound_tags` altogether
to match only roles requires replacement because Vault keeps omitted bindings
on update. Terraform shows this replacement in the plan. To block destruction
while the resource remains configured, use `lifecycle { prevent_destroy = true }`.

## Argument Reference

* `namespace` - (Optional) Vault namespace. Defaults to the provider's configured namespace.
* `provider_type` - (Required) Agent provider type. Currently only `aws` is supported. Changing this forces replacement.
* `provider_name` - (Required) Existing agent provider name. Changing this forces replacement.
* `name` - (Required) Cohort name within the agent provider. Changing this forces replacement.
* `bound_tags` - (Optional) Nonempty map of tags. Agents must match every tag. Removing this entire argument forces replacement.
* `bound_iam_role_arn` - (Optional) Nonempty set of IAM role ARNs. Agents must match one ARN. A trailing `*` matches a prefix; `*` alone is invalid. Removing this entire argument forces replacement.
* `ceiling_policies` - (Optional) Set of ceiling policy names. Vault adds `default` and `default-ceiling` unless opted out.
* `group_policies` - (Optional) Set of policies granted through the cohort's identity group.
* `no_default_ceiling_policy` - (Optional) Disable automatic addition of default ceiling policies. Defaults to `false`.
* `optional_authorization_details` - (Optional) Allow agent JWTs to omit `authorization_details`. Defaults to `false`.

Specify at least one binding. If both are present, agents must match both.
Neither policy set can include `root`.

When Vault automatically adds `default` and `default-ceiling`, Terraform
filters them from `ceiling_policies` in state unless explicitly configured.
This prevents Terraform from reporting drift; the policies remain in Vault.

## Attributes Reference

* `id` - Cohort identifier in the format `<provider_type>/<provider_name>/<name>`.
