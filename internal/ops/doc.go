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
//     ErrInputChanged, ErrKeyMismatch, ErrNotInspected, ErrNotVerified,
//     ErrNothingToFetch, ErrTooLarge, provider.ErrNoSession and those of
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
// The review of a certificate shows the certificate (CertPreview). The
// library makes it without a signature: a request with the issuer the
// operation signs with (authority.Issuer.Preview, which takes the public
// key of the CA only), a root with a key that stands for the one that
// does not exist yet (authority.PreviewRoot). No key signs before the
// approval, and what the library refuses is the error of the review,
// before the approval and before the key of a root is made: a rule of the
// profile about the key or the names, an extension of the request the
// profile does not allow, a name that is not valid. The certificate that
// is signed afterwards differs from the one of the review in its serial
// number, its signature and the minute of its dates; a root also in its
// key and the identifiers of that key.
//
// A review refuses what the digest of its files would not stand for:
//
//   - a CA configuration that takes a value from another place than its
//     file (file://, secret://); the library gets the content that was
//     read (pkiconf.ParseCAConfig), not the path;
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
// The operations of xpki-tool need no provider and sign nothing, so they
// take no approval:
//
//   - CSRInfo, CertInfo, CRLInfo and OCSPInfo parse a file or a pasted
//     text (Input) and return the object with its text, which is what
//     x/print gives for it. Inspect tells the kind of an input and calls
//     the one for it. A key is never parsed or returned
//     (ErrNotInspected), and the error does not repeat the input;
//   - ValidateCert builds the chain of a certificate to the roots of a
//     file or of the system. It makes a request to the network only when
//     the request says so (WithAIA, Revocation; Online reports it);
//   - FetchCRL and FetchOCSP ask the addresses a certificate names, and no
//     other: Targets lists them before a request is made, so that a screen
//     shows them first. A CRL is checked against the issuer the request
//     has, and one of another issuer is a problem of the result;
//   - Save writes the documents of a result (certificates, a chain, a CRL,
//     a response), which have no secret in them, with mode 0644.
//
// Every request to the network goes through one client with the context
// of the operation, and the timeout and the proxy of the request. An
// address that is not of HTTP or HTTPS is not asked, and a redirect is
// followed only on the host that was asked. A proxy with a password is
// refused (ErrProxyPassword), because the setting is stored and shown.
//
// Commands lists where the function of every command, flag and argument of
// the tools is in the operations. The parity test compares it with the
// command line of the tools, so a flag that xpki adds has to get a place
// before the dependency can be updated.
//
// The package does not import Bubble Tea.
package ops
