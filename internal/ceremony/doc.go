// Package ceremony has the plan of a key ceremony: the script that is
// reviewed, checked and rehearsed before the day, and that the sessions
// run (Documentation/design/ceremony.md).
//
// A plan is a folder with the file ceremony.yaml (PlanFile) and the files
// it names: the configuration of the providers, the CA configuration with
// the certificate profiles, the CSR profiles, and the request, the
// certificate and the key reference of what is not made by the plan. Plan
// is the schema, version 1: roots, which a request session makes in one
// step, requests, which a request session makes and a signing session
// signs, signings and bundles.
//
// Lint reads a plan and returns a Report with findings of package
// pkiconf, each with its file and line. It is strict: a key the schema
// does not have is an error, with the key that was meant. It checks every
// file the plan names with the rules of pkiconf, and then the plan as a
// whole: that every provider, issuer, profile and file is there, that no
// two entries write one file or give two keys one label, that a
// certificate profile fits what the plan uses it for (a CA, the key, the
// issuer, the path length and the validity along the chain), that the key
// of a CA does not land in a file, and that a provider makes the key that
// is asked of it, as far as that is known without asking the provider.
// Lint loads no provider and no PKCS#11 module and reads no PIN file.
//
// Some findings are about the machine and not about the plan (SiteRule):
// the file of a PKCS#11 module, the file of a PIN. They block a session
// and not a rehearsal, which runs on any machine and loads no provider of
// the plan (Report.BlocksSession, Report.BlocksRehearsal). The key of a
// CA that a request asks for in plain blocks a session too, and not a
// rehearsal, which writes no key.
//
// Every file of a plan is inside its folder, because a session copies the
// plan into its evidence: by its path, and by where a symbolic link on
// the path leads. Lint reads from the folder and from nowhere else.
// Report.Files are the files as they are copied:
// the plan, and what it names, with pkiconf.PINRedacted in the place of a
// PIN that is written in a token configuration. The plan digest
// (evidence.Digest) is the SHA-256 of a listing of these files, a line
// with the digest and the path of each. Lint reads every file once, so the digest of a
// report is of the contents its findings are about. No file of a report
// has a PIN: a plan with one that is not taken out, in a token
// configuration or in the URI of the key of a CA (pin-value), has an
// error, no files and no digest.
//
// A new plan is made from a template (Templates, NewPlan): a root and two
// issuing levels, an issuing CA under a root that exists, a root only, or
// the request of a CA that somebody else signs. A NewPlanRequest has the
// answers of the wizard, and NewDraft makes the files of the plan from
// them without writing one: the plan, a CSR profile for every key and the
// CA configuration, and the copies of what the plan needs from other
// places, the configuration of the providers with its token
// configurations and the certificate and the key reference of a CA that
// is not made by the plan. A file that is not what it is taken for is not
// copied, and a file with a key in plain never, nor a key reference whose
// URI has a PIN. The draft has the check of the plan as it will be
// (Draft.Report), and Draft.Save writes the folder only for a plan a
// rehearsal would take, and only the files that were checked: a draft
// that was changed since is refused. The files are created through the
// new folder, so no path and no link leads a file out of it.
//
// A plan runs in two sessions of different types, each with its evidence
// (package evidence). NewRequestSession opens a request session: its steps
// are the roots, a key and its self-signed certificate in one step, and the
// requests, a key and the request it signs. NewSigningSession opens a
// signing session: its steps sign requests with keys that exist, and write
// bundles. A signing session takes what it signs and signs with from the
// sealed sessions it is given (Options.Inputs): it copies each file it
// needs to its folder in, as the manifest of its session has it, and
// records the session. A request and a key reference come from a request
// session only. A key in plain of an issuer is not copied: it is read
// where its request session wrote it, once it is the file of that
// manifest.
//
// The split is by construction. A session calls the operations of package
// ops with a Runner whose providers are behind a guard: the guard of a
// signing session creates no key (ErrNoKeyCreated), and the one of a
// request session gives, exports and destroys no key it did not create
// (ErrNoKeyLoaded, ErrNoKeyDestroyed). A request session has no operation
// that signs a certificate other than a root, and a signing session none
// that creates a key. The guard tells a request session of a new key as
// soon as the provider returns it, and the session records it before the
// key signs.
//
// A step runs in the order of the plan: Review, then Run with the approval
// of the review (ops.Approve). Without it nothing is recorded and nothing
// runs; an approval is for one run. Run records the approval and the start,
// runs the operation, records each file and the checks after the step, and
// the step is done when they pass. A step that fails is recorded with the
// keys it left over and is reviewed and approved again: a request signs
// with the key it made, a root makes another, and a root whose label is
// fixed waits until its left-over key is destroyed
// (RequestSession.DestroyLeftOver). Abort seals a session as aborted; Close
// checks what the session made once more and seals it.
//
// Rehearse runs the whole plan through the two sessions in memory, with
// providers of its own that write no key, and writes
// RehearsalPath in an output folder: the certificates, ExpectFile and
// DigestFile. A folder there that is not one of a rehearsal is never
// replaced (FindPlace, ErrNotRehearsal). ReadRehearsal returns ExpectFile when it is the rehearsal of the plan as it is now
// (ErrNotRehearsed otherwise), and a session given it (Options.Rehearsal)
// compares each request and certificate with it (the check "rehearsal").
//
// No step of a session runs before its preflight passed (ErrPreflight):
// Survey returns what the operator is shown, and Preflight runs the checks
// of ceremony.md, section 6, with the answers (Answers) and records them.
// A session of a plan without network has a runner that is offline
// (ops.Options.Offline).
//
// ResumeRequestSession and ResumeSigningSession go on with a session that
// was not sealed when the program stopped (evidence.Resume): the steps, the
// keys the session created and the inputs of a signing session are what
// its transcript has, a step that started and has no end fails, and the
// preflight runs again. A session that cannot be resumed is left as it is.
//
// The package does not import Bubble Tea.
package ceremony
