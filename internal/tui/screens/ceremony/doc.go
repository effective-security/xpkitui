// Package ceremony is the Ceremony workspace: the plans of a key ceremony
// (ceremony.md, section 4). A plan is made from a template by a wizard
// that shows the files it writes and their check before anything is
// written, or opened in the browser; an open plan shows its entries and
// the findings of its lint, and hands a CSR profile or the CA
// configuration it names to the CSR Profiles workspace.
//
// What is decided about a plan is decided in internal/ceremony: the
// workspace turns the answers of the wizard into a request, starts the
// lint and the draft as commands and draws their results.
package ceremony
