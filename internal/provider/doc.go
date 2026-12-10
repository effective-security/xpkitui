// Package provider owns the crypto providers of the program: the
// *cryptoprov.Crypto that every operation works on.
//
// Opening is two calls, with the operator between them. Manager.Inspect
// reads the configuration that was picked and returns a Plan: the token
// configurations, the type of each provider, the file of each PKCS#11 module
// with its owner, mode and SHA-256, and which token asks for a PIN. Nothing
// is loaded by it. Manager.Open loads the providers of a plan with the
// answers of the operator: the PINs that were typed and the module digests
// that were confirmed.
//
// The package enforces what the design asks of a provider session:
//
//   - A PKCS#11 module is loaded only when its digest was confirmed, and
//     only when the file still has that digest (ErrModuleNotConfirmed,
//     ErrModuleChanged). A module path that is not absolute is refused,
//     since the program could not show which file the loader would take.
//     A module the package loads itself (ModuleTokens) is loaded through
//     the open file whose digest was checked, not by its path a second
//     time (heldModule).
//   - A token is logged in to once for each call of Open. A wrong PIN is the
//     error of that call; nothing is tried again.
//   - A PIN, typed or read from a configuration, is given to Options.Redact
//     before a provider gets it, and is not a part of a Plan, an Info or an
//     error of this package.
//   - One session is open at a time. Open closes the session before it, and
//     closes what it loaded when it fails, as cryptoprov.Load does.
//
// A provider is loaded with the exported loader of its type and not through
// the registry of cryptoprov, so that the configuration can be given a typed
// PIN and nothing is registered for the process. A provider that the build
// left out fails with cryptoprov.ErrProviderExcluded.
//
// The package does not import Bubble Tea: a screen starts Inspect and Open
// as operations and draws what they return.
package provider
