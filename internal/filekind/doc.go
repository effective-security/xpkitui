// Package filekind recognizes what a file is by its content, not its name:
// a token, crypto or CA configuration, a CSR profile, a ceremony plan, a
// certificate, request, CRL or OCSP response, a key reference, or the
// directory of a ceremony session.
//
// It is what the file browser shows next to a name. It reads the beginning
// of a file and decides; it does not validate, and it loads nothing into a
// provider. The packages that use a file parse it again, strictly.
package filekind
