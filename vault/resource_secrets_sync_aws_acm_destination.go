// Copyright IBM Corp. 2016, 2026
// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
	"github.com/hashicorp/vault/sdk/helper/template"

	"github.com/hashicorp/terraform-provider-vault/internal/consts"
	"github.com/hashicorp/terraform-provider-vault/internal/provider"
	syncutil "github.com/hashicorp/terraform-provider-vault/internal/sync"
)

const (
	awsAcmSyncType = "aws-acm"

	// awsAcmDeliveryModeFullBundle delivers the certificate, CA chain and private key.
	// It is the only delivery mode AWS ACM supports.
	awsAcmDeliveryModeFullBundle = "full_bundle"

	// ACM allows 50 tags per certificate, including the tags Vault always applies.
	awsAcmMaxTags           = 50
	awsAcmMaxTagKeyLength   = 128
	awsAcmMaxTagValueLength = 256
)

// awsAcmReservedTags are always applied by Vault when it issues a certificate: "hashicorp:vault"
// and "name" on every import, and "association_id" and "serial_number" for PKI associations.
// They count toward the tag limit unless the user sets a custom tag with the same key.
var awsAcmReservedTags = []string{"hashicorp:vault", "name", "association_id", "serial_number"}

// awsAcmTagCharacters mirrors the characters ACM, and Vault, accept in tag keys and values.
var awsAcmTagCharacters = regexp.MustCompile(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$`)

var (
	awsAcmAccountIDRegex = regexp.MustCompile(`^[0-9]{12}$`)
	awsAcmRoleNameRegex  = regexp.MustCompile(`^[a-zA-Z0-9_+=,.@-]{1,64}$`)
	awsAcmRolePathRegex  = regexp.MustCompile(`^[\x21-\x7e]+/$`)
)

// awsAcmSyncWriteFields excludes the write-only identity token fields, which are read from
// the raw config instead.
var awsAcmSyncWriteFields = []string{
	fieldAccessKeyID,
	fieldSecretAccessKey,
	consts.FieldRegion,
	consts.FieldRoleArn,
	consts.FieldExternalID,
	consts.FieldDeliveryMode,
	consts.FieldCertificateNameTemplate,
	consts.FieldCustomTags,
	consts.FieldAllowedIPv4Addresses,
	consts.FieldAllowedIPv6Addresses,
	consts.FieldAllowedPorts,
	consts.FieldDisableStrictNetworking,
	consts.FieldIdentityTokenTTL,
}

// awsAcmSyncReadFields excludes credentials and identity token key/audience,
// because Vault returns them masked.
var awsAcmSyncReadFields = []string{
	consts.FieldRegion,
	consts.FieldRoleArn,
	consts.FieldExternalID,
	consts.FieldDeliveryMode,
	consts.FieldCertificateNameTemplate,
	consts.FieldCustomTags,
	consts.FieldAllowedIPv4Addresses,
	consts.FieldAllowedIPv6Addresses,
	consts.FieldAllowedPorts,
	consts.FieldDisableStrictNetworking,
	consts.FieldIdentityTokenTTL,
}

// awsAcmSyncWriteOnlyFields maps the Vault field to the write-only schema field holding its value.
var awsAcmSyncWriteOnlyFields = map[string]string{
	consts.FieldIdentityTokenAudience: consts.FieldIdentityTokenAudienceWO,
	consts.FieldIdentityTokenKey:      consts.FieldIdentityTokenKeyWO,
}

func awsAcmSecretsSyncDestinationResource() *schema.Resource {
	r := &schema.Resource{
		CreateContext: provider.MountCreateContextWrapper(awsAcmSecretsSyncDestinationCreateUpdate, provider.VaultVersion230),
		ReadContext:   provider.ReadContextWrapper(awsAcmSecretsSyncDestinationRead),
		UpdateContext: provider.UpdateContextWrapper(awsAcmSecretsSyncDestinationCreateUpdate, provider.VaultVersion230),
		DeleteContext: awsAcmSecretsSyncDestinationDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		ValidateRawResourceConfigFuncs: []schema.ValidateRawResourceConfigFunc{
			validateAwsAcmWIFConfig,
		},
		CustomizeDiff: awsAcmRegionCustomizeDiff,

		Schema: map[string]*schema.Schema{
			consts.FieldName: {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Unique name of the AWS ACM destination.",
				ForceNew:    true,
			},
			consts.FieldType: {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Type of secrets destination.",
			},
			fieldAccessKeyID: {
				Type:          schema.TypeString,
				Optional:      true,
				Description:   "Access key id to authenticate against AWS Certificate Manager.",
				ConflictsWith: []string{consts.FieldIdentityTokenAudienceWO},
				RequiredWith:  []string{fieldSecretAccessKey},
			},
			fieldSecretAccessKey: {
				Type:          schema.TypeString,
				Optional:      true,
				Sensitive:     true,
				Description:   "Secret access key to authenticate against AWS Certificate Manager.",
				ConflictsWith: []string{consts.FieldIdentityTokenAudienceWO},
				RequiredWith:  []string{fieldAccessKeyID},
			},
			consts.FieldRegion: {
				Type:     schema.TypeString,
				Optional: true,
				// Computed so that removing region from the config keeps the current value. Vault does
				// not return the region it resolves when region is omitted. Changing a configured region
				// forces a new resource, see awsAcmRegionCustomizeDiff.
				Computed:    true,
				Description: "Region where certificates are imported into AWS Certificate Manager.",
			},
			consts.FieldRoleArn: {
				Type:         schema.TypeString,
				Optional:     true,
				Description:  "Specifies a role to assume when connecting to AWS.",
				ValidateFunc: validateAwsAcmRoleARN,
			},
			consts.FieldExternalID: {
				Type:          schema.TypeString,
				Optional:      true,
				Description:   "Extra protection that must match the trust policy granting access to the AWS IAM role ARN.",
				ConflictsWith: []string{consts.FieldIdentityTokenAudienceWO},
			},
			consts.FieldDeliveryMode: {
				Type:         schema.TypeString,
				Required:     true,
				Description:  "Controls which parts of a PKI certificate are synced to AWS ACM. Only 'full_bundle' is supported.",
				ValidateFunc: validation.StringInSlice([]string{awsAcmDeliveryModeFullBundle}, false),
			},
			consts.FieldCertificateNameTemplate: {
				Type:         schema.TypeString,
				Optional:     true,
				Computed:     true,
				ValidateFunc: validateAwsAcmCertificateNameTemplate,
				Description: "Template evaluated when a certificate is issued to generate the value of the " +
					"'name' tag applied to the certificate imported into ACM.",
			},
			consts.FieldCustomTags: {
				Type:             schema.TypeMap,
				Optional:         true,
				Description:      "Custom tags to set on the certificates imported into AWS ACM.",
				Elem:             &schema.Schema{Type: schema.TypeString},
				ValidateDiagFunc: validateAwsAcmCustomTags,
			},
		},
	}

	provider.MustAddSchema(r, awsAcmWIFSchema())
	provider.MustAddSchema(r, awsAcmNetworkingSchema())

	return r
}

// awsAcmWIFSchema returns the workload identity federation fields. They are defined
// here rather than shared, so that other sync destinations are not affected.
func awsAcmWIFSchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		consts.FieldIdentityTokenKeyWO: {
			Type:        schema.TypeString,
			Optional:    true,
			WriteOnly:   true,
			Sensitive:   true,
			Description: "The key to use for signing identity tokens. This is a write-only field and will not be read back from Vault.",
		},
		consts.FieldIdentityTokenKeyWOVersion: {
			Type:         schema.TypeInt,
			Optional:     true,
			Description:  "A version counter for the write-only identity_token_key_wo field. Incrementing this value will trigger an update.",
			RequiredWith: []string{consts.FieldIdentityTokenKeyWO},
		},
		consts.FieldIdentityTokenAudienceWO: {
			Type:        schema.TypeString,
			Optional:    true,
			WriteOnly:   true,
			Sensitive:   true,
			Description: "The audience claim value for identity tokens. This is a write-only field and will not be read back from Vault.",
		},
		consts.FieldIdentityTokenAudienceWOVersion: {
			Type:         schema.TypeInt,
			Optional:     true,
			Description:  "A version counter for the write-only identity_token_audience_wo field. Incrementing this value will trigger an update.",
			RequiredWith: []string{consts.FieldIdentityTokenAudienceWO},
		},
		consts.FieldIdentityTokenTTL: {
			Type:         schema.TypeInt,
			Optional:     true,
			Computed:     true,
			Description:  "The TTL of generated tokens.",
			ValidateFunc: validation.IntAtLeast(1),
		},
	}
}

// awsAcmNetworkingSchema returns the outbound networking fields.
func awsAcmNetworkingSchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		consts.FieldAllowedIPv4Addresses: {
			Type:     schema.TypeSet,
			Optional: true,
			Description: "Allowed IPv4 addresses for outbound connections from Vault to AWS ACM. " +
				"Can also be set via an IP address range using CIDR notation.",
			Elem: &schema.Schema{Type: schema.TypeString},
		},
		consts.FieldAllowedIPv6Addresses: {
			Type:     schema.TypeSet,
			Optional: true,
			Description: "Allowed IPv6 addresses for outbound connections from Vault to AWS ACM. " +
				"Can also be set via an IP address range using CIDR notation.",
			Elem: &schema.Schema{Type: schema.TypeString},
		},
		consts.FieldAllowedPorts: {
			Type:        schema.TypeSet,
			Optional:    true,
			Description: "Allowed ports for outbound connections from Vault to AWS ACM.",
			Elem:        &schema.Schema{Type: schema.TypeInt},
		},
		consts.FieldDisableStrictNetworking: {
			Type:     schema.TypeBool,
			Optional: true,
			Default:  false,
			Description: "Disable strict networking mode. When set to true, " +
				"Vault will not enforce allowed IP addresses and ports.",
		},
	}
}

func awsAcmSecretsSyncDestinationCreateUpdate(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client, err := provider.GetClient(d, meta)
	if err != nil {
		return diag.FromErr(err)
	}

	name := d.Get(consts.FieldName).(string)
	path := syncutil.SecretsSyncDestinationPath(name, awsAcmSyncType)

	// A write replaces the whole destination config in Vault: omitted fields are removed, so
	// every configured value, including the write-only ones, must be sent on each write.
	data := map[string]interface{}{}
	for _, k := range awsAcmSyncWriteFields {
		if v, ok := d.GetOk(k); ok {
			if set, isSet := v.(*schema.Set); isSet {
				data[k] = set.List()
			} else {
				data[k] = v
			}
		}
	}
	for k, woField := range awsAcmSyncWriteOnlyFields {
		if v, ok := awsAcmWriteOnlyValue(d, woField); ok {
			data[k] = v
		}
	}

	if _, err := client.Logical().WriteWithContext(ctx, path, data); err != nil {
		return diag.Errorf("error writing sync destination data to %q: %s", path, err)
	}

	if d.IsNewResource() {
		d.SetId(name)
	}

	return awsAcmSecretsSyncDestinationRead(ctx, d, meta)
}

// awsAcmWriteOnlyValue returns the value of a write-only field from the raw config, which is
// available on every apply even though the value is never stored in state.
func awsAcmWriteOnlyValue(d *schema.ResourceData, woField string) (string, bool) {
	v, diags := d.GetRawConfigAt(cty.GetAttrPath(woField))
	if diags.HasError() || v.IsNull() || !v.IsKnown() {
		return "", false
	}
	return v.AsString(), true
}

// awsAcmRegionCustomizeDiff forces a new resource when a configured region changes, because
// Vault cannot change the region of a destination. Setting a region on a destination created
// without one is applied in place: Vault does not return the region it resolved, and rejects
// the write if the new region differs from it.
func awsAcmRegionCustomizeDiff(_ context.Context, d *schema.ResourceDiff, _ interface{}) error {
	if d.Id() == "" || !d.HasChange(consts.FieldRegion) {
		return nil
	}
	o, n := d.GetChange(consts.FieldRegion)
	if o.(string) == "" || n.(string) == "" {
		return nil
	}
	return d.ForceNew(consts.FieldRegion)
}

func awsAcmSecretsSyncDestinationRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return syncutil.SyncDestinationRead(ctx, d, meta, awsAcmSyncType, awsAcmSyncReadFields, nil)
}

func awsAcmSecretsSyncDestinationDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	return syncutil.SyncDestinationDelete(ctx, d, meta, awsAcmSyncType)
}

// validateAwsAcmCertificateNameTemplate checks that the template parses, as Vault does on every
// write. Render errors are only reported by Vault when a certificate is synced.
func validateAwsAcmCertificateNameTemplate(i interface{}, k string) ([]string, []error) {
	v, ok := i.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected type of %q to be string", k)}
	}
	if _, err := template.NewTemplate(template.Template(v)); err != nil {
		return nil, []error{fmt.Errorf("%q is not a valid template: %w", k, err)}
	}
	return nil, nil
}

// validateAwsAcmRoleARN mirrors the IAM role ARN validation of the aws-acm syncer.
func validateAwsAcmRoleARN(i interface{}, k string) ([]string, []error) {
	v, ok := i.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected type of %q to be string", k)}
	}
	if v == "" || awsAcmValidRoleARN(v) {
		return nil, nil
	}
	return nil, []error{fmt.Errorf("%q must be an IAM role ARN with an empty region, a 12-digit "+
		"account ID and a role/<name> resource, got %q", k, v)}
}

func awsAcmValidRoleARN(value string) bool {
	parsed, err := arn.Parse(value)
	if err != nil || parsed.Service != "iam" || parsed.Region != "" || !awsAcmAccountIDRegex.MatchString(parsed.AccountID) {
		return false
	}
	switch parsed.Partition {
	case "aws", "aws-cn", "aws-us-gov", "aws-iso", "aws-iso-b", "aws-iso-e", "aws-iso-f", "aws-eusc":
	default:
		return false
	}
	resource, ok := strings.CutPrefix(parsed.Resource, "role/")
	if !ok {
		return false
	}
	if pathEnd := strings.LastIndex(resource, "/"); pathEnd >= 0 {
		if pathEnd+2 > 512 || !awsAcmRolePathRegex.MatchString(resource[:pathEnd+1]) {
			return false
		}
		resource = resource[pathEnd+1:]
	}
	return awsAcmRoleNameRegex.MatchString(resource)
}

// validateAwsAcmCustomTags enforces the ACM tag rules Vault applies, at plan time.
func validateAwsAcmCustomTags(i interface{}, path cty.Path) diag.Diagnostics {
	tags, ok := i.(map[string]interface{})
	if !ok {
		return diag.Diagnostics{{Severity: diag.Error, Summary: "expected a map of strings", AttributePath: path}}
	}

	var diags diag.Diagnostics
	total := len(tags)
	for _, reserved := range awsAcmReservedTags {
		if _, ok := tags[reserved]; !ok {
			total++
		}
	}
	if total > awsAcmMaxTags {
		diags = append(diags, diag.Diagnostic{
			Severity: diag.Error,
			Summary:  "too many custom tags",
			Detail: fmt.Sprintf("ACM allows at most %d tags per certificate, including the %q tags "+
				"that Vault applies, got %d", awsAcmMaxTags, awsAcmReservedTags, total),
			AttributePath: path,
		})
	}

	for key, val := range tags {
		value, _ := val.(string)
		var summary, detail string
		switch {
		case key == "":
			summary, detail = "invalid custom tag key", "tag keys must not be empty"
		case strings.HasPrefix(strings.ToLower(key), "aws:"):
			summary, detail = "invalid custom tag key", fmt.Sprintf("tag key %q must not start with \"aws:\"", key)
		case utf8.RuneCountInString(key) > awsAcmMaxTagKeyLength:
			summary = "custom tag key too long"
			detail = fmt.Sprintf("tag key %q must be at most %d characters long", key, awsAcmMaxTagKeyLength)
		case utf8.RuneCountInString(value) > awsAcmMaxTagValueLength:
			summary = "custom tag value too long"
			detail = fmt.Sprintf("the value of tag %q must be at most %d characters long", key, awsAcmMaxTagValueLength)
		case !awsAcmTagCharacters.MatchString(key) || !awsAcmTagCharacters.MatchString(value):
			summary = "invalid custom tag characters"
			detail = fmt.Sprintf("tag %q: keys and values may only contain letters, digits, spaces, "+
				"and the characters _ . : / = + - @", key)
		default:
			continue
		}
		diags = append(diags, diag.Diagnostic{
			Severity:      diag.Error,
			Summary:       summary,
			Detail:        detail,
			AttributePath: append(path.Copy(), cty.IndexStep{Key: cty.StringVal(key)}),
		})
	}
	return diags
}

// validateAwsAcmWIFConfig enforces constraints that Vault would otherwise only report on write:
// workload identity federation requires a role to assume, and a write-only value needs a version
// counter, because Terraform only plans an update for a new value when its version changes.
func validateAwsAcmWIFConfig(_ context.Context, req schema.ValidateResourceConfigFuncRequest, resp *schema.ValidateResourceConfigFuncResponse) {
	cfg := req.RawConfig
	if cfg.IsNull() || !cfg.IsKnown() {
		return
	}

	attr := func(name string) cty.Value { return cfg.GetAttr(name) }
	isSet := func(v cty.Value) bool { return !v.IsKnown() || !v.IsNull() }
	addErr := func(name, summary, detail string) {
		resp.Diagnostics = append(resp.Diagnostics, diag.Diagnostic{
			Severity:      diag.Error,
			Summary:       summary,
			Detail:        detail,
			AttributePath: cty.GetAttrPath(name),
		})
	}

	audience := attr(consts.FieldIdentityTokenAudienceWO)
	if isSet(audience) {
		if roleArn := attr(consts.FieldRoleArn); roleArn.IsKnown() &&
			(roleArn.IsNull() || roleArn.AsString() == "") {
			addErr(consts.FieldRoleArn, "Missing required argument",
				fmt.Sprintf("%q is required when %q is set", consts.FieldRoleArn, consts.FieldIdentityTokenAudienceWO))
		}
		if !isSet(attr(consts.FieldIdentityTokenAudienceWOVersion)) {
			addErr(consts.FieldIdentityTokenAudienceWOVersion, "Missing required argument",
				fmt.Sprintf("%q is required when %q is set, because changes to a write-only value are only "+
					"applied when its version changes", consts.FieldIdentityTokenAudienceWOVersion,
					consts.FieldIdentityTokenAudienceWO))
		}
	}

	if isSet(attr(consts.FieldIdentityTokenKeyWO)) && !isSet(attr(consts.FieldIdentityTokenKeyWOVersion)) {
		addErr(consts.FieldIdentityTokenKeyWOVersion, "Missing required argument",
			fmt.Sprintf("%q is required when %q is set, because changes to a write-only value are only "+
				"applied when its version changes", consts.FieldIdentityTokenKeyWOVersion,
				consts.FieldIdentityTokenKeyWO))
	}
}
