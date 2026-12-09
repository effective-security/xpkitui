// Package ops has one typed operation for each command of hsm-tool and
// xpki-tool: a request, a result, and the calls into the xpki packages that
// the command makes. The program never runs the tools and does not import
// their code.
//
// Every operation has the same shape:
//
//   - a request, a struct whose Validate needs no provider, so that a form
//     can show what is wrong while the operator types;
//   - a method of Runner that takes a context and the request and returns a
//     typed result, which a screen draws;
//   - errors wrapped with cockroachdb/errors, with a cause that errors.Is
//     finds (ErrTokenNotFound, ErrNotConfirmed, ErrOutputExists,
//     ErrOutputRequired, ErrOutputIsInput, ErrNotApproved, ErrNotReviewed,
//     ErrInputChanged, ErrKeyMismatch, provider.ErrNoSession and those of
//     cryptoprov).
//
// A Runner works on the provider session of the program (package provider).
// What a screen may not decide is decided here: the key that is destroyed is
// the one whose label was typed, and a private key in plain goes to a file
// with mode 0600 and into no result.
//
// An operation in which a key signs (CreateCSR, CreateRoot, SignCSR) is
// three calls:
//
//   - ReviewCSR, ReviewRoot or ReviewSign reads the files of a request and
//     creates nothing. It returns what the operator approves, and the
//     request as it will run: with the label the key gets and the SHA-256
//     of every file that was read (Inputs);
//   - Approve turns the word the operator typed into the Approval of that
//     request. The approval has the digest of the request and is used
//     once;
//   - the operation takes the approval. Without it, with the approval of
//     another request, or with one that was used, it returns
//     ErrNotApproved before a provider is touched. It reads the files
//     again and refuses one that is not the file that was reviewed
//     (ErrInputChanged).
//
// So a screen cannot start a signature without the typed word, and what is
// signed is what was shown.
//
// A review describes; it does not sign. It says what the library makes of
// the profile and the request (the subject, the names, the extensions, the
// addresses of the CA), and it refuses what it could not describe rightly:
//
//   - a CA configuration that takes a value from another place than its
//     file (file://, secret://), or whose path the library would change;
//   - a profile that sets, as bytes, an extension the review describes in
//     words (the usages, the constraints of a CA, the names, the key
//     identifiers, the addresses of the CA);
//   - a request with an extension the profile does not allow, or with a
//     name that is not valid, which the library would refuse only when it
//     signs;
//   - a request or a path with text that is not UTF-8.
//
// The request of a new key is made once with a key that is thrown away, so
// that a CSR profile the library refuses is found before the key exists.
// The review also decides where the key is made: the request it returns
// has the provider and the serial number of its token, and the operation
// makes the key there or not at all.
//
// A file an operation reads is never a file it writes, whatever Force says
// (ErrOutputIsInput). A certificate that is issued in a row, the request
// first and its signature after it, is reviewed as a whole (ReviewIssue):
// the key of the request is not written over the key of its CA.
//
// A rule of a profile about what it signs (the key algorithms, the
// patterns of names) is not checked by a review: the library refuses such
// a signature after the approval. Nothing is signed then; for a root the
// key exists by then, and the error names its label.
//
// Commands lists where the function of every command, flag and argument of
// the tools is in the operations. The parity test compares it with the
// command line of the tools, so a flag that xpki adds has to get a place
// before the dependency can be updated.
//
// The package does not import Bubble Tea.
package ops
