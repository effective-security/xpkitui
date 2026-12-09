// Package providers is the Providers workspace: it opens a crypto
// configuration, the configuration of one token or the provider that keeps
// keys in memory, shows the providers that are open with their tokens, and
// closes them.
//
// Nothing is opened at the start. The configuration that was used last is
// shown, and enter opens it. Before a PKCS#11 module is loaded the
// workspace shows its file with owner, mode and SHA-256, and the operator
// confirms it; a confirmation holds for the run and for that digest. A PIN
// the configuration does not have is typed in a form. It is given to
// Options.Redact, then to the provider, and is kept nowhere.
//
// Every call that may wait for a device is a kit.Operation: reading the
// configuration, opening, listing the tokens, closing.
package providers
