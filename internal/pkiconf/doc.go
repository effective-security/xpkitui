// Package pkiconf checks the files a key ceremony depends on, before a key
// is touched: the configuration of a provider (a token configuration, a
// crypto configuration), a CSR profile and a CA configuration.
//
// A check returns findings. A Finding has a severity, the file and the line
// it is about, and a suggestion where the package can make one. An error
// means that the file must not be used as it is: the library refuses it, or
// reads something else than what is written, as it does with a key it does
// not know. A warning is a choice that is allowed and seldom meant. A note
// says what the file leaves to another place.
//
// A file is read the way the library reads it: as JSON when its name ends
// with ".json" and as YAML otherwise, with the decoder and the structure
// of the library, so that a value the checks look at is the value the
// library gets. The file is read a second time as a tree with the line of
// every key, which is where the findings get their lines and where a key
// the library does not know is found. The library ignores such a key in a
// token configuration and in a CA configuration, and refuses it in a
// crypto configuration and in a CSR profile.
//
// The checks of a provider configuration have three levels (DESIGN.md,
// section 6.1): the syntax, the static rules of each kind of provider
// (LintProviderConfig, which loads no provider and reads no PIN), and what
// the providers themselves answer once they are loaded (CheckLive, over a
// session of package provider).
//
// A finding never has a PIN in it. The value of a "pin" is not a part of
// any message, a PIN file is looked at and not read, and a literal PIN is
// given to Options.Redact before anything else is done with the file.
//
// Validate is the three levels together.
//
// A CSR profile and a CA configuration are checked by LintCSRProfile and
// LintCAConfig (DESIGN.md, section 7.1): the keys, what the library
// refuses, and the rules of the values. What a file does not say alone is
// given by the caller: the use of a CSR profile (CSROptions), and the use,
// the key and the issuer of a certificate profile (CAConfigReport.Pair).
// A CA configuration with a value the loader of the library would take
// from another file or from a store of secrets is not loaded: the check
// of a file reads no other.
//
// A Preview shows what a profile makes by issuing with it (DESIGN.md,
// section 7.2): a self-signed certificate, or one under an issuer the
// preview made before, or under the stand-in of an issuer that exists
// (StandIn): a key in memory with the certificate of the real one, which
// signs what the real key would sign. Its keys are made in a provider of
// its own that keeps them in the memory of the process; no key of a
// provider of the operator signs, and nothing is written. The review of a
// signature in ops makes the request of a CSR profile with it (Request).
//
// ParseCAConfig gives the content of a CA configuration to the library,
// which takes no value from a file or a store of secrets then
// (OutsideValueError). The lint and ops read a configuration with it.
//
// EditFile changes a YAML or a JSON file by Edits: a value set, a key or
// a list item removed, a list of texts set (DESIGN.md, section 7.3). A
// change of a YAML file is made in its text where the text allows it, so
// that only the line of the value differs; otherwise the file is written
// from its tree, which keeps the comments and the order of the keys and
// not the layout. A result is taken only when it reads back as the values
// before with the change. Edited.Save writes it through a file next to
// the target and keeps the file that was there with the ending ".bak",
// which has no permission the new file does not have.
//
// Another package checks a file of a kind of its own with the same means:
// a Tree is a file with the line of every key, the keys a type does not
// have, and the finding for what a decoder refuses. The plan of a
// ceremony is checked with it (package ceremony). RedactPIN gives the
// content of a token configuration for a copy others read, with
// PINRedacted in the place of a PIN that is written in the file.
//
// The package also writes the configuration of a provider. A
// NewConfigRequest describes a token configuration and, optionally, the
// crypto configuration that gets it. PlanConfig works out the files and
// checks the result as it will be, without writing; ConfigPlan.Save writes
// them through a file next to each, with mode 0600, never over a file the
// request does not replace, and keeps a file that is replaced with the
// ending ".bak" and no permission others had. The files of a plan are
// written as one: when one can not be put in its place, the ones before
// it are taken back (staged). A YAML file that exists is changed in its
// text, so that its comments and its order stay.
//
// The package does not import Bubble Tea: a screen starts a check as a
// command and draws the findings.
package pkiconf
