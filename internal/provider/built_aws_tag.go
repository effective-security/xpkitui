//go:build xpki_without_aws

package provider

// awsExcluded is why the build has no AWS KMS provider.
const awsExcluded = ExcludedByTag
