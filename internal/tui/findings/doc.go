// Package findings draws the findings of package pkiconf: what a check of
// a configuration or a profile found, with its severity, its place and
// what to do about it.
//
// Providers and CSR Profiles show findings the same way. The package decides
// nothing: it gets findings and returns lines. Every text of a finding
// comes from a file or an error and is sanitized here.
package findings
