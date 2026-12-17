---
layout: "vault"
page_title: "Vault: vault_agent_provider resource"
sidebar_current: "docs-vault-resource-sys-agent-provider"
description: |-
  Manages an agent provider configuration in Vault Enterprise.
---

# vault\_agent\_provider

Manages a provider configuration used by Vault Enterprise's Agent Registry to synchronize agents from an external provider.

~> **Important** This resource is available only in Vault Enterprise. The provider API currently supports the `aws` provider type.

~> **Important** This resource requires **Terraform 1.11+** for write-only attribute support.

## Example Usage

```hcl
variable "aws_access_key_id" {
  type      = string
  sensitive = true
}

variable "aws_secret_access_key" {
  type      = string
  sensitive = true
}

resource "vault_agent_provider" "aws" {
  type              = "aws"
  name              = "production"
  enabled           = true
  sync_frequency    = "24h"
  access_key_id     = var.aws_access_key_id
  secret_access_key = var.aws_secret_access_key
}
```

## Argument Reference

The following arguments are supported:

* `namespace` - (Optional) The namespace in which to create the provider configuration. Defaults to the provider's configured namespace.

* `type` - (Required) The provider type. Currently only `aws` is supported. Changing this forces a new resource.

* `name` - (Required) The provider configuration name. Changing this forces a new resource.

* `enabled` - (Optional) Whether Vault synchronizes agents from this provider. Defaults to `false`.

* `sync_frequency` - (Optional) The synchronization interval as a duration string with whole-second precision (sub-second values are not supported). Must be at least `1h`. Defaults to `24h`.

* `verify_connection` - (Optional) Verify the provider's authentication before each create or update. Defaults to `true`. This validates authentication, not permissions required for synchronization.

* `access_key_id` - (Optional) AWS access key ID. Must be set together with `secret_access_key`. Write-only.

* `secret_access_key` - (Optional) AWS secret access key. Must be set together with `access_key_id`. Write-only.

* `role_arn` - (Optional) AWS role ARN used for workload identity federation or external ID credentials. Required with `identity_token_audience` or `external_id`. Write-only.

* `external_id` - (Optional) External ID used when assuming the configured AWS role. Write-only.

* `region` - (Optional) AWS region for provider API requests. Write-only.

* `identity_token_audience` - (Optional) Audience for Vault-issued workload identity tokens used with AWS workload identity federation. Cannot be combined with static AWS credentials and requires `role_arn`. Write-only.

* `identity_token_key` - (Optional) Signing key for Vault-issued workload identity tokens. Defaults to the Vault-selected key. Write-only.

* `identity_token_ttl` - (Optional) Lifetime of Vault-issued workload identity tokens as a duration string. Write-only.

All credential arguments are write-only and are not stored in Terraform state. Vault does not return credential values when the provider is read. Credential changes are detected automatically using an opaque hash in Terraform private state. Omitting credential arguments or setting them to `null` on update leaves their stored Vault values unchanged; Terraform cannot infer remote credential values or clear them by omission. Setting a supported string credential to `""` explicitly clears it; for example, clearing `identity_token_key` reverts to the Vault-selected key. This does not apply to the `identity_token_ttl` duration.

## Attributes Reference

In addition to the arguments above, the following attributes are exported:

* `id` - Provider identifier in the format `<type>/<name>`.
* `credentials_wo_version` - Computed version that changes when write-only credentials change.
* `created_at` - Timestamp when the provider configuration was created.
* `last_updated_at` - Timestamp when the provider configuration was last updated.

## Import

Provider configurations can be imported using their `<type>/<name>` identifier:

```shell
terraform import vault_agent_provider.example aws/production
```

Credentials are not returned by Vault and must be provided again in configuration after import if they need to be updated. The `verify_connection` operation flag is not returned by Vault, so import verification ignores it.
