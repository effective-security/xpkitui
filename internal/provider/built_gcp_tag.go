//go:build xpki_without_gcp

package provider

// gcpExcluded is why the build has no Google Cloud KMS provider.
const gcpExcluded = ExcludedByTag
