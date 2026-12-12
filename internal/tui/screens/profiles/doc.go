// Package profiles is the CSR Profiles workspace: CSR profiles and CA
// configurations are opened, checked, changed, previewed and saved
// (DESIGN.md, section 7).
//
// A file is picked in the browser of the workspace and checked by package
// pkiconf at once. The workspace shows the findings of the check, each
// with its line, over the text of the file. The file is changed in three
// ways: a form for the usual fields (pkiconf.EditFile changes the line of
// each field and keeps the rest), the text itself in a text area, and the
// editor of the operator ($VISUAL or $EDITOR) on a copy that is read back.
// Every change is in memory until it is saved, and the check runs again
// after each one. Saving shows the difference to the file first.
//
// The preview issues a certificate with the profile as it is in memory,
// with keys pkiconf.Preview makes in the memory of the process, and shows
// it as Inspect shows a certificate. No key of a provider signs, so the
// preview asks for no approval.
//
// The workspace decides nothing about a profile: the kind of a file comes
// from filekind, the findings and the changes from pkiconf, the text of a
// certificate from ops. Everything that comes from a file is sanitized
// where it is drawn. A file with characters that cannot be drawn is shown
// with them escaped and is not put into the text area.
//
// A file a ceremony session depends on is not changed: Options.ReadOnly
// says why, and the workspace shows the file and previews it only.
package profiles
