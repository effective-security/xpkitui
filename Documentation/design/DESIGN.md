# xpkitui: design

**Status:** Accepted, 2026-12-08. Built for release 1 (v0.1, M0 to M7 of
[PLAN.md](../../PLAN.md)), and the sections describe the program as it
is. Release 2 (section 13, M8) is built. Not built:
certificate profiles in a
workspace of their own (section 7, F7 of PLAN.md), the search of Logs and
the log pane under other workspaces (section 5), the decision D3 and the key
rollover of D6 (section 15). The operator's view of a ceremony is the
[operator guide](../operator-guide.md).

Facts about `xpki` refer to module `github.com/effective-security/xpki/v2` at
commit `b4ab8ad` (`.VERSION` v2.1), read on 2026-12-08.

## 1. Purpose and scope

`xpkitui` is a terminal UI for `xpki`. It has three jobs:

1. **Key ceremony.** Guide an operator through creating root and CA keys and
   certificates on an HSM or KMS, validate every input before a key is
   touched, and leave an evidence package: the plan, the configuration, the
   `xpki` logs, the transcript of what was done, and the results. The first
   user is `trustyca`, whose Root, Level 1 and Level 2 CAs are created today
   by `.project/gen_certs.sh` around `hsm-tool`. A key and its certificate
   are made in two separate executions, and every signature is approved by a
   typed word. Specified in [ceremony.md](ceremony.md).
2. **Configuration and profiles.** Load, validate, generate and edit the
   files a ceremony depends on: token configurations, the crypto
   configuration of an application, CSR profiles and CA configurations with
   certificate profiles.
3. **Everything `hsm-tool` and `xpki-tool` do**, interactively: keys, CSRs,
   certificates, CRLs and OCSP.

A second release adds a version check and self-upgrade (section 13).

### Why validation is the center of the design

A root certificate cannot be corrected after the ceremony. The development
root of `trustyca` shows the kind of mistake that has to be caught before:
its CSR profile says

```yaml
common_name: "Test Trusty Root CA"
names:
  - C: US
    L: WA
    O: trusty.com
```

and the certificate it produced has the subject `CN=Test Trusty Root CA`.
The keys of `csr.X509Name` are lowercase (`c`, `l`, `o`), and the YAML
decoder ignored the uppercase ones without an error. Since `xpki` v2.1.338
(2026-12-09) the library decodes a profile strictly (`csr.DecodeProfile`),
for `hsm-tool` as well: the file above is refused, with the line of the
key it does not know. `xpkitui` reads the files with that function, and
shows the certificate a profile produces before any key exists (section
7).

### Goals

| ID  | Goal                                                                                                                                                                                       |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| G1  | A ceremony is planned, rehearsed without an HSM, run as separate request and signing sessions, a root in one step, with an approval before every signature, and leaves verifiable evidence |
| G2  | Every command and flag of `hsm-tool` and `xpki-tool` has a place in the UI, and a test fails when `xpki` adds one that has none                                                            |
| G3  | A token or crypto configuration can be written by answering questions and is proven by loading it and listing its keys                                                                     |
| G4  | A CSR profile or CA configuration is checked strictly, edited without losing its comments, and previewed as a certificate                                                                  |
| G5  | Secrets are not displayed, logged or written to evidence                                                                                                                                   |
| G6  | The same binary works on a development machine with the in-memory provider and in a ceremony room on a Linux console                                                                       |
| G7  | Total test coverage stays above the CI gate of 50%. Not every line of a screen can be tested; the packages without UI are tested as library code                                           |

### Non-goals

- A CA service, an RA, or anything that keeps running. `trustyca` is that.
- Scripting. `hsm-tool` and `xpki-tool` stay the interface for automation.
  `xpkitui` is interactive: the operator picks files and answers questions
  instead of composing flags.
- HSM administration: token initialization, M-of-N authentication, key
  backup and cloning belong to the vendor tools.
- Remote or multi-user operation.
- Storing secrets. PINs are typed or referenced, never saved by `xpkitui`.
- Key rollover ceremonies: a next step, listed in section 15. The CRL of an
  offline CA is signed since 2026-12-31 ([ceremony.md](ceremony.md),
  section 4).

## 2. Position

```mermaid
flowchart LR
    op([operator]) --> tui
    subgraph xpkitui
        tui["internal/tui<br/>screens, kit, forms"] --> ops["internal/ops<br/>operations"]
        tui --> cer["internal/ceremony<br/>plan, engine"]
        cer --> ops
        cer --> ev["internal/evidence<br/>transcript, manifest"]
        ops --> prov["internal/provider<br/>sessions, PINs"]
        tui --> conf["internal/pkiconf<br/>configs, profiles, lint"]
        cer --> conf
        log["internal/logcapture"] --> ev
    end
    subgraph lib ["xpki/v2"]
        cp["cryptoprov, loader"]
        csr
        authority
        certutil
        prn["x/print, oid"]
    end
    prov --> lib
    ops --> lib
    conf --> lib
    cp --> hsm[("PKCS#35;11 token")]
    cp --> kms[("AWS KMS, Cloud KMS")]
    xlog["xlog"] --> log
```

`xpkitui` links the `xpki` packages and calls them in its own process. It
does not run `hsm-tool` or `xpki-tool` and does not need them installed.
Nothing under `xpki/v2/cmd` is part of the program; one test reads the
command definitions there (section 4.1).

The framework is Bubble Tea v2 ([framework.md](framework.md)). Command line
parsing is `kong` with `effective-security/x/ctl`, as in the `xpki` CLIs.

## 3. Architecture

### 3.1 Packages

| Package                          | Role                                                                                                                               | Imports Bubble Tea |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `cmd/xpkitui`                    | `main`: parse the command line, call `internal/app`. No logic                                                                      | no                 |
| `internal/app`                   | Wiring: settings, log capture, terminal, the program, shutdown                                                                     | yes                |
| `internal/tui`                   | Root model: workspace routing, global keys, the operation that runs, messages                                                      | yes                |
| `internal/tui/kit`               | Layout, file browser, table and viewer wrappers, theme, key map, `Sanitize`                                                        | yes                |
| `internal/tui/form`              | Form builder; the only importer of huh                                                                                             | yes                |
| `internal/tui/screens/*`         | One package per workspace: `home`, `providers`, `keys`, `certs`, `inspect`, `profiles`, `ceremony`, `logs`, `about`                | yes                |
| `internal/tuitest`               | Test helpers: message pump, golden files, fixed terminal sizes                                                                     | yes (tests)        |
| `internal/tui/screentest`        | Test helper: one workspace driven as the root model drives it, with its operations run to their end                                | yes (tests)        |
| `internal/ops`                   | One typed operation per CLI command: a request, a result, and the calls into the `xpki` packages                                   | no                 |
| `internal/provider`              | Provider sessions: load token configs, supply PINs, open and close `cryptoprov.Crypto`, list tokens; which providers the build has | no                 |
| `internal/provider/providertest` | Test helper: a provider that stands for a PKCS#11 module, with tokens and a PIN and no module to load                              | no (tests)         |
| `internal/pkiconf`               | Token config, crypto config, CSR profile and CA config: load, strict lint, generate, comment-preserving save, preview              | no                 |
| `internal/ceremony`              | Plan schema, templates, validation, preflight, the step engine and its state                                                       | no                 |
| `internal/evidence`              | Session directory, hash-chained transcript, manifest, report, verification                                                         | no                 |
| `internal/logcapture`            | The `xlog` formatter that feeds the log file and the log pane; redirection of file descriptors 1 and 2                             | no                 |
| `internal/state`                 | The state file: remembered selections, recent files and folders, settings                                                          | no                 |
| `internal/filekind`              | What a file is, by its content: the kind and the one-line summary the browser shows. It recognizes and does not validate           | no                 |
| `internal/version`               | Build version (exists)                                                                                                             | no                 |
| `internal/testenv`               | Fixture gating for integration tests (exists, from `xpki`)                                                                         | no                 |
| `internal/upgrade`               | Release 2: version check (exists) and upgrade                                                                                      | no                 |

Dependency direction is one way: `tui` → `ceremony`, `ops`, `pkiconf` →
`provider` → `xpki`. Packages that do not import Bubble Tea never do; a
check in `make lint` enforces it, as `scripts/check-provider-deps.sh` does
for the provider packages of `xpki`.

The rule that follows: **a screen holds no PKI logic.** It turns form values
into a request of `ops`, `pkiconf` or `ceremony`, starts it as a command, and
renders the typed result. Everything that decides something is testable
without a terminal, with `inmemcrypto` and `testca`.

### 3.2 Runtime model

```mermaid
sequenceDiagram
    participant O as operator
    participant U as Update (one goroutine)
    participant C as command (goroutine)
    participant X as xpki
    participant L as logcapture
    O->>U: key press
    U->>C: start operation (request, ctx)
    C->>X: library call
    X-->>L: xlog records
    L-->>U: logLinesMsg (batched)
    X-->>C: result or error
    C-->>U: resultMsg
    U->>O: View
```

- All UI state is changed in `Update`, on one goroutine. No locks in UI code.
- An operation is a `tea.Cmd`: it runs on its own goroutine with a
  `context.Context` and returns one result message. A workspace hands it to
  the root model (`kit.StartOperation`), which keeps the cancel function.
  `esc` in the workspace whose operation runs cancels the context
  (`kit.CancelOperation`); the operation still returns, and its result is
  shown. `xpki` v2 takes a context on every provider call and on the
  signing path.
- One operation runs at a time. A PKCS#11 session and an operator both
  benefit from that, and the transcript stays linear. A second operation is
  refused while one runs, and the header names the one that runs.
- A panic inside an operation (a vendor module, a wrapper) does not end the
  program: it is logged with its trace and shown as the failure of the
  operation, so that a ceremony session can still be closed with its
  evidence.
- `ctrl+c` while an operation runs, or while a request or a signing session
  is open, asks first. The second press cancels the context of the
  operation and quits; it does not wait for a library that does not
  return. A session left open is resumed later (ceremony.md, section 6).
- Log records reach the UI through `Program.Send`, batched (one message per
  50 ms at most), so a burst of DEBUG lines cannot starve key presses.
- The decisions of the operator in an open ceremony session (a result
  confirmed, an approval declined, a question cancelled) go to its
  transcript from the Ceremony workspace, which knows what was asked and
  orders the record before what the decision starts. A message filter
  (`tea.WithFilter`) sees keys, not decisions, and is not used for it
  (ceremony.md, "Decisions").
- While a session of a plan without network is open, the runner of the
  workspaces refuses its fetches too (`ops.NetworkSwitch`), so that no
  workspace reaches the network beside the session.

### 3.3 Provider sessions

`internal/provider` owns the `*cryptoprov.Crypto` of the program.

- **Development token.** When `SOFTHSM2_CONF` is unset, the module at
  `~/.xpkitui/softhsm2pqc/lib/softhsm/libsofthsm2.so` uses the local
  `~/.xpkitui/softhsm2pqc/softhsm2.conf` if present. Module initialization
  is serialized. The variable is set only while opening that module or
  listing its tokens in the wizard and is restored even after failure.
- **Open** takes what the operator picked in the browser (section 5.5): a
  crypto configuration (`loader.CryptoConfig`: `default`, `providers`,
  `pkcs11_manufacturers`), or one token configuration as the default
  provider and any number of additional ones. They are what `--cfg` and
  `--crypto` are to `hsm-tool`. The in-memory provider needs no file.
- **PINs.** A token configuration whose `pin` is empty is asked for
  interactively. To pass a typed PIN, `provider` reads the file with
  `cryptoprov.LoadTokenConfig`, wraps the returned `TokenConfig` with the
  PIN, and calls the exported loader of the provider type:
  `crypto11.LoadProvider`, `awskmscrypto.KmsLoader`,
  `gcpkmscrypto.KmsLoader`, `inmemcrypto.Loader`. `SoftHSM` and the names in
  `pkcs11_manufacturers` are PKCS#11. The providers are then joined with
  `cryptoprov.New` and `Add`. Nothing is written to disk.
  (`cryptoprov.LoadProviderFromConfig` of `xpki` v2.1.338, request U1,
  can replace the type switch by one call; the program does not use it
  yet.) A PIN, typed or read from a
  configuration or from the file a configuration names, is registered for
  redaction before a provider gets it.
- **One login attempt per decision.** A wrong PIN decrements the retry
  counter of a token, and a locked token ends a ceremony. `provider` never
  retries a login by itself; the UI shows the PKCS#11 error and the operator
  starts each further attempt deliberately.
- **Module trust.** Loading a PKCS#11 module runs its code in this process.
  Opening is therefore two calls: `Inspect` reads the configuration and
  describes what would be loaded, and `Open` loads it with the answers of
  the operator. Before the first load of a module path the UI shows the
  path, owner, mode and SHA-256 of the file and asks for confirmation; a
  ceremony records them. A confirmation holds for the run and for that
  digest: `Open` loads a module only while its file has the digest that was
  confirmed. A module path that is not absolute is refused, since the
  loader of the system would search for the file and the UI could not show
  which one it takes. Where `provider` loads the module itself (the tokens
  of a module for the wizard, section 6.2), the file is opened once, read,
  and loaded through that open file: under its name in `/proc` on Linux,
  from a copy of it in a folder of the user elsewhere. So a file or a link
  that is put in the place of the module after the check is not what
  runs, and a file that is written into while it is loaded is found
  afterwards and its answer is dropped. `Open` cannot do that yet: the
  library loads a module by the path of its configuration, so between the
  check and the load the folders of the path have to be ones nobody else
  writes.
- **One session for the program.** A ceremony session loads the providers
  of its plan with the same `Manager` as the Providers workspace, in the
  place of what was open. The manager numbers its changes (its
  generation), and the header shows the providers of the newest change,
  whichever workspace made it.
- **Close** on exit and before another configuration is opened: every
  provider with `Close() error` is closed, as `cryptoprov.Load` does on
  failure.
- **Reduced builds.** A provider the build left out fails with
  `cryptoprov.ErrProviderExcluded`; the message is shown as it is. About
  lists the kinds of providers the build has and, in the warning color, the
  ones it left out with the reason: the build tag (`xpki_without_*`) or no
  cgo (`provider.Built`). `internal/provider` repeats the build constraints
  of `xpki`, and a test of every reduced build compares the answer with
  the loaders. (`loader.Providers` of `xpki` v2.1.338, request U7, tells
  what a build has; the program does not use it yet.)

### 3.4 Terminal, output and logs

- The UI is drawn on the controlling terminal, opened explicitly. File
  descriptors 1 and 2 are redirected to files while the screen is on, so
  that a PKCS#11 module that prints (some vendor libraries do) cannot
  corrupt the screen, and what it printed is kept. The descriptors point at
  the files themselves, with no pipe and no copy in the program: what was
  written is there after a crash, the trace of a panic of Go included. The
  streams are restored before the program prints its last words.
- `xlog` gets its JSON formatter over a writer of `internal/logcapture`.
  The writer appends each line to the log file and keeps the last lines in
  memory for the Logs workspace. The standard `log` package already goes
  through `xlog`.
- In a ceremony session these files are in the session directory. Otherwise
  each run has its own set under `xpkitui/logs` in `os.UserCacheDir()`, and
  the sets of the last ten runs are kept.
- Levels: `INFO` by default, `DEBUG` during a ceremony, selectable in About
  and remembered (the `-D` and `-l` of `hsm-tool`).
- The capture layer replaces every PIN typed in this run by `<redacted>`
  before a line is stored. `xpki` does not log PINs or keys; this is the
  second line of defense, for a vendor library or a future regression. No
  part of a PIN is stored: where two PINs overlap in a line all their
  bytes are replaced, and a line that is too long to be kept whole is
  stored in pieces of which none has a part of a PIN, wherever it is cut.
  A secret shorter than four characters is not replaced, since it cannot
  be told from ordinary text, and the operator is told so.
- What a library writes to file descriptor 1 or 2 does not pass the capture
  layer. A ceremony session scans these two files for the PINs of the run
  before it is sealed, and replaces what it finds.
- Everything that comes from outside the program and is drawn on the screen
  goes through `kit.Sanitize`: file content, certificate fields, key labels,
  error text, log lines. Control characters and escape sequences are shown
  as visible escapes, so a certificate subject cannot move the cursor or
  repaint a confirmation dialog. A value that belongs on one line (a
  subject in a tree, the head of a view, a row of a result, an address
  that is asked) is drawn with `kit.SanitizeLine`: a line feed in it does
  not start a line of its own.

## 4. Operations: parity with the CLIs

### 4.1 Why not run or import the CLIs

| Approach                                                | Problem                                                                                                                                                                                                                       |
| ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Run `hsm-tool` and `xpki-tool` as processes             | Two more binaries to install and trust; text output to parse; a PKCS#11 login per command; the PIN must be in a file                                                                                                          |
| Import `xpki/v2/cmd/*/cli` and call the command structs | Text output only; `Cli.Context()` is always `context.Background()`, so nothing can be cancelled; providers load from file paths only; `AfterApply` replaces the global `xlog` formatter; `cmd` packages are not a library API |
| **Call the library packages through `internal/ops`**    | The orchestration of each command is written again: 20 to 80 lines each, since `authority.NewRoot`, `NewIssuer`, `Issuer.Sign`, `csr.Provider`, `certutil` bundler and `x/print` do the work                                  |

The third is chosen: every operation is a call into `cryptoprov`, `csr`,
`authority`, `certutil` and `x/print`, made in the process of `xpkitui`.

- **The parity test** keeps "every command" true. A test of `internal/ops`
  builds the `kong` model of both CLIs from the exported command structs of
  `xpki/v2/cmd/hsm-tool/cli` and `cmd/xpki-tool/cli`, and compares every
  command and flag with a table in `ops` that names the request field with
  the same function. A command or flag without an entry fails the test, so
  a dependency update that adds `--something` to `hsm-tool` cannot be merged
  until the UI offers it or the table says why not. `Pending` lists the
  commands that are not offered: `softhsm install`, which `xpki` v2.1.362
  brought, since `make hsmconfig` installs the SoftHSM of the tests. The
  import is in a
  `_test.go` file: the test reads Go types and runs no binary, and nothing
  of `cmd` is linked into `xpkitui`.
- **What is shown and recorded is the request:** the operation and its
  parameters, on the review page of a form and in a ceremony transcript. It
  never contains a secret. `xpkitui` does not print command lines of the
  CLIs: none is run, and a line that was not run is not evidence.

### 4.2 Shape of an operation

```go
// Package ops
type GenerateKeyRequest struct {
    Provider provider.Ref // default, or manufacturer and model
    Plain    bool         // no provider keeps the key: --plain-key
    Label    string       // a trailing * adds a time stamp and random suffix
    Algo     string       // RSA, ECDSA, ML-DSA
    Size     int
    Purpose  csr.KeyPurpose
    Output   string       // the file; optional for a key a provider keeps
    Force    bool
}

type GenerateKeyResult struct {
    Provider provider.Ref
    KeyID    string
    Label    string // as created
    URI      string // pkcs11: URI of a key that stays in the provider
    Plain    bool   // the private key was written in plain to Output
    Public   string // PEM
    Output   string // the file that was written
}

func (r *Runner) GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResult, error)
func (req *GenerateKeyRequest) Validate() error  // no provider needed
```

An operation in which a key signs also takes an approval (section 5.6), and
is three calls:

```go
func (r *Runner) ReviewSign(ctx context.Context, req *SignCSRRequest) (*SignReview, error)
func Approve(req Signing, word string) (Approval, error)
func (r *Runner) SignCSR(ctx context.Context, req *SignCSRRequest, a Approval) (*SignCSRResult, error)
```

- The review reads the files of the request and creates nothing. It
  returns what the operator approves (the certificate as the library signs
  it now, the profile, the key that signs, the files that are written, the
  warnings) and the request as it will run: the label of a new key is
  decided, so are the provider and the token the key is made on, and the
  request has the SHA-256 of every file that was read.
- `Approve` turns the typed word into the approval of that request.
- The operation reads the files again. A file whose content is not the one
  that was reviewed is refused (`ErrInputChanged`), and so is a request
  that was not reviewed (`ErrNotReviewed`). What is signed is what was
  shown, also when a file changes between the two. A new key is made in
  the provider and on the token of the review, or not at all
  (`ErrTokenNotFound`).

The review of a signature shows the certificate, not a description of it.
The library makes the certificate without a signature, with the calls the
operation makes (`authority.Issuer.Preview` and `authority.PreviewRoot`,
U9 of section 14), so the library says what it makes of a profile and a
request, and what it refuses:

- **A request that is signed** (`ReviewSign`). The issuer is the one the
  operation signs with, made with the certificate and the key of the CA;
  the library takes the public key of the CA and signs nothing. The
  certificate of the review differs from the one the key of the CA signs
  in its serial number and its signature, which is empty, and in its dates
  when the minute changes in between. The key of the CA is found and
  compared with its certificate, as before; it signs nothing before the
  approval. A CA of any key is reviewed: no key is made for a review.
- **A root** (`ReviewRoot`). `authority.PreviewRoot` says what
  `authority.NewRoot` makes, without a key of the root: its certificate
  has a key of the kind and the size of the CSR profile that nobody has the
  private key of, so the key, the identifiers of the key and the serial
  number are of the review. `CreateRoot` asks once more before it makes
  the key, so that a request no review has seen makes no key either.
- **A certificate that is issued in a row** (`ReviewIssue`). The request
  does not exist at the first review. One is made in memory of the same
  CSR profile, with a key of the kind the profile asks for (the library
  checks the signature of a request), and the issuer is asked about it.
  Its certificate is not shown: the review of the signature that follows
  shows the certificate of the request that was written.
- **What the library refuses is refused at the review:** a rule of a
  profile about what it signs (the key algorithms, the patterns of names),
  an extension of the request the profile does not allow, a name that is
  not valid, an extension whose value does not decode, a key usage an
  ML-DSA key must not have. The error is the one of the library. It comes
  before the approval, before the key of a root or of a request that is
  issued in a row is made, and without a signature.
- **A profile that sets an extension as bytes is signed**, whatever the
  extension: the review shows what the bytes make of the certificate.
- **What a review has** (`CertPreview`): the certificate in PEM, with an
  empty signature, its text as Inspect prints one with every extension,
  and its description (subject, issuer, names, CA, validity). It is shown
  and never written. The library logs the certificates it signs, so a
  review leaves no line of a certificate in the log.
- **A CSR profile the library cannot make a request of** is found at the
  review as well: the request is made once, with a key that is made for
  it and thrown away, before the key exists.
- **A CA configuration is its file.** The digest of the file stands for
  the configuration only when nothing else decides it. The file is read
  once and its content goes to the library (`authority.ParseConfig`, U8 of
  section 14): the path is not given to the library, so nothing replaces
  a variable or a `~` in it, and a value that starts with `file://` or
  `secret://` is refused, not taken from that place. A variable of the
  environment in a value, `${NAME}`, is replaced, with the environment of
  the run, in a CSR profile too (U10), and one that is not set is an error.
- **A file that is read is never written.** A file that exists is
  replaced when the request says so, but not a file the operation reads
  (`ErrOutputIsInput`): the certificate of a CA is not replaced by the
  certificate it signs. Two paths are one file when they are the same, or
  when both lead to one file. A certificate that is issued in a row is
  reviewed as a whole (`ReviewIssue`), since its request is made before
  its signature is reviewed: the files of the request are not files of
  the CA, so the key of the request is never written over the key of the
  CA that was going to sign it.
- **What a review does not show.** The dates of the certificate are those
  of the minute of the review: the library dates a certificate with the
  clock of the machine when it is made. The signature algorithm of a root
  whose key names its own, as a key of a KMS does, is the one of the kind
  and the size of the key: the key does not exist at the review.

The tests sign with profiles of each kind and compare the whole
certificate with its review (`TestReviewIsTheCertificate`: the subject,
the issuer, the key, the algorithms and every extension in its order with
its value), also with the key of the CA on the SoftHSM token
(`TestSoftHSMReview`) and with a key the library makes none of
(`TestCAOfAnyKey`). What is said here about the library is true of `xpki`
v2.1.341, read in its source on 2026-12-11.

`CreateCSR` and `CreateRoot` have the same three calls (`ReviewCSR`,
`ReviewRoot`).

A result never has a private key. A key that no provider keeps (a key in
plain, or a key of the in-memory provider) is written to the output file
with mode 0600 and is nowhere else, so such a request needs an output file
(`ErrOutputRequired`, and `NeedsOutput` for the form).

Every operation follows this pattern: a request that validates without a
provider (so a form can show errors as the operator types), a typed result,
and errors wrapped with `cockroachdb/errors`. Results that the
CLIs print as text (`cert info`, `crl info`) carry the parsed object and
render it with `x/print`, so the text is the same as the CLI's.

### 4.3 Commands

| CLI command               | Operation                            | Workspace and action                                                    | Library calls                                                                          |
| ------------------------- | ------------------------------------ | ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `hsm key list`            | `ListKeys`                           | Keys: the table and its filter bar                                      | `KeyManager.ListKeys` by page, `TokenManager.ListTokens`                               |
| `hsm key info`            | `KeyInfo`                            | Keys: detail pane                                                       | `KeyManager.KeyInfo`                                                                   |
| `hsm key generate`        | `GenerateKey`                        | Keys: Generate                                                          | `csr.KeyRequest.Generate`, `IdentifyKey`, `ExportKey`                                  |
| `hsm key remove`          | `DestroyKey`                         | Keys: Destroy                                                           | `KeyManager.DestroyKey`                                                                |
| `csr create`              | `CreateCSR`                          | Sign: New request                                                       | `csr.KeyRequest.Generate`, `csr.Provider.SignRequest`                                  |
| `csr gen-cert`            | `CreateCSR`, `SignCSR`, `CreateRoot` | Sign: Issue, which runs New request and Sign a request in a row         | The calls of both; `authority.NewRoot` for a self-signed one                           |
| `csr sign`                | `SignCSR`                            | Sign: Sign a request                                                    | `authority.CreateIssuer`, `Issuer.Sign`                                                |
| `xpki-tool csr-info`      | `CSRInfo`                            | Inspect                                                                 | `x509.ParseCertificateRequest`, `print.CertificateRequest`                             |
| `xpki-tool cert info`     | `CertInfo`, `Save`                   | Inspect                                                                 | `certutil.ParseChainFromPEM`, `print.Certificates`                                     |
| `xpki-tool cert validate` | `ValidateCert`, `Save`               | Inspect: Validate                                                       | `certutil.NewBundler`, `Bundler.BundleContext`, `BuildBundle`, `CheckOCSP`, `CheckCRL` |
| `xpki-tool crl info`      | `CRLInfo`                            | Inspect                                                                 | `x509.ParseRevocationList`, `print.CertificateList`                                    |
| `xpki-tool crl fetch`     | `FetchCRL`, `Save`                   | Inspect: Fetch CRL                                                      | `certutil.FetchCRL`, with the client of the operation (context, timeout, proxy)        |
| `xpki-tool ocsp info`     | `OCSPInfo`                           | Inspect                                                                 | `certutil.ParseOCSPResponse`, `VerifyOCSPResponder`, `print.OCSPResponse`              |
| `xpki-tool ocsp fetch`    | `FetchOCSP`, `Save`                  | Inspect: Ask OCSP                                                       | `certutil.CheckOCSP`, `ParseOCSPResponseForCert`                                       |

The flag by flag mapping is in the [appendix](#appendix-flags-to-fields).

Where the UI does more than the CLI:

- **A request and its signature are two operations.** `csr gen-cert` creates
  a key and signs its certificate in one command. Here that is New request
  followed by Sign a request, and Issue runs the two in a row for a
  certificate that needs no ceremony: the request with one approval, then
  the signature of the request file that was written, with another. Issue
  checks the CA (its certificate, its key, the profile, the output file)
  before the key of the request is made. A certificate that signs itself
  is one operation, `CreateRoot`, with one approval. A ceremony does not
  offer Issue: its two halves are separate sessions
  ([ceremony.md](ceremony.md), section 2).
- **The files are written, and never replaced unasked.** `hsm-tool` prints
  what it makes when it has no `--output`. The program needs a folder and
  a name, and writes `<name>.key` with mode 0600 (the URI of the key, or
  the key when no provider keeps it), `<name>.csr` and `<name>.pem` with
  mode 0644. A file that exists stops the operation before a key is made,
  unless the form says that it is replaced. A file the operation reads is
  not replaced in either case (section 4.2).
- **The names of a signature are shown.** Names given to a signature
  replace the names of the request, as `csr sign --san` does; without
  them the certificate has the names of the request, and a CA certificate
  has none. The approval page shows the names the certificate gets.
- **The key of the CA is checked before the approval.** The key file has a
  key in PEM or a `pkcs11:` URI. The library finds the provider of a URI
  by manufacturer and model (`Crypto.LoadPrivateKey`, v2.1.338). `ops`
  also requires that the token the provider is logged in to has the
  serial number of the URI, and that the key is the one of the certificate
  of the CA.
- **Every signature needs a typed approval** (section 5.6).
- **Inspect detects the kind of a file** (certificate or chain, CSR, CRL,
  OCSP response, private key reference) and opens the matching view. Input
  is a file or pasted PEM, which stands for the `-` (stdin) of the CLIs.
  A private key is recognized and never shown, from a file or from a
  paste. A pasted text is written nowhere, is not remembered, and is
  dropped when its view is left.
- **A fetch shows its addresses first.** Fetch CRL and Ask OCSP show the
  addresses the certificate names, the proxy and the timeout, and ask
  nothing before `enter`. Validate makes a request only when its form says
  so (the revocation, a certificate of a CA that is missing), and its
  review page repeats it. An address that is not of HTTP or HTTPS is not
  asked, and a redirect is followed only on the host that was asked (from
  HTTP to HTTPS, for one): a server does not send the program to a host
  the operator has not seen. `xpki-tool` follows every redirect.
- **A CRL that was fetched is checked** against the certificate of the
  issuer when the view has it: a CRL of another issuer, or with a
  signature that is not the one of the issuer, is shown with that said, in
  the color of an error. `xpki-tool` prints it without a check.
- **The proxy and the timeout are settings**, not options of a fetch
  (`--proxy`, `--timeout`): About has them, and the question before a
  fetch shows them. A proxy address with a password is refused, because
  the setting is stored in the state file and shown; a proxy that needs
  one is set in the environment.
- **A result is saved from its page** (`s`), to a folder that is picked:
  the certificates a filter leaves, the chain of a validation without its
  root, a CRL and an OCSP response under the names `xpki-tool` gives them.
  The files have no secret and mode 0644; one that exists is kept unless
  the form says that it is replaced.
- **Destroy asks for the key label to be typed**, after showing the key, its
  token and the certificates of the session that use it.
- **Keys shows a page at a time** and loads the next on demand
  (`ListKeysRequest.PageSize`, `NextPageToken`), so an account with
  thousands of KMS keys does not block the screen. A provider may answer
  with a page that has no key and a token for the next one (a PKCS#11 token
  filters after its search); `ListKeys` goes on to the first page that has
  a key, so the screen never shows an empty page before the end.
- **A CA key in plain is called out.** When the key of a CA is or will be
  in a file in plain (the key of a root, the key of a request that gets a
  CA certificate, the key that signs), the approval page says so before
  the word is typed and the result page after, in the warning color. `ops`
  decides it (`RootReview.Warnings`, `SignReview.Warnings`,
  `ops.Warnings`); a ceremony refuses it outside a rehearsal.

## 5. User interface

### 5.1 Layout

The minimum terminal is 80 by 24. Below that the UI shows a message and
nothing else.

```text
 xpkitui v0.1.42    SoftHSM/xpki_ceremony (pkcs11, local)         INFO  12:04Z
  1 Home    2 Providers   [3 Keys]   4 Inspect    5 Profiles    6 Sign     >
+------------------------------------------------------------------------------+
| Token: xpki_ceremony (serial 5d2c…)   Filter: type=RSA,ECDSA,ML-DSA  state=… |
|                                                                              |
|   ID                 Label                       Type    Size  Usage  State  |
| > 9f3a…c21           prod_root_20261208_ab12     ML-DSA    65  sign   enabled|
|   77b0…e04           prod_l1_ca_20261208_9c1f    ML-DSA    44  sign   enabled|
|                                                                              |
+------------------------------------------------------------------------------+
| ID     9f3a…c21                    URI  pkcs11:manufacturer=SoftHSM;model=…  |
| Meta   parameter_set=ML-DSA-65                                               |
+------------------------------------------------------------------------------+
 enter details  g generate  d destroy  / filter  r reload  ? help  ctrl+c quit
```

- **Header:** version, the default provider (manufacturer, model, type,
  region) or `no provider`, the log level, the time in UTC. During a
  ceremony the header carries, after the version and before the provider,
  a marker that cannot be missed (`REQUEST` or `SIGNING` for a session,
  `REHEARSAL` while a rehearsal runs), in reverse, the name of the plan
  and the step of the session (`step 2 of 3`).
- **Workspace bar:** the names of the workspaces, each with the digit that
  opens it (section 5.3) and the open one in brackets. A bar that is wider
  than the screen shows a part of itself: the open workspace, then the next
  and the previous ones in turns for as long as they fit, with `<` or `>`
  at an end that has more. The nine workspaces of section 5.2 take 110
  cells with their digits and do not fit 80 columns.
  A digit opens its workspace also when the bar does not show it.
- **Body**, and a **footer** with the keys of the focused element and a
  one-line status.
- **Questions** (the confirmation of a module, a PIN, a file picker, the
  label of a key that is destroyed) are drawn in place of the body and not
  over it: one question has the screen, and `esc` leaves it. An error is a
  line in the footer.

### 5.2 Workspaces

The bar follows the table order. On first use Home shows the number and
purpose of each workspace from Providers through Ceremony. Providers and
Ceremony distinguish acting on the displayed file (`enter`) from browsing
for a file (`o`). If crypto11 cannot find a token or SoftHSM fails to initialize,
Providers shows recovery steps in the body so a long path cannot hide them.
When disconnected, Keys and Sign show how to reach Providers. A connection
that completes while Keys is visible triggers its first listing. A hidden
Keys workspace waits until it is shown.

| Workspace    | Content                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Home         | First screen: the selections in use (crypto configuration, CA configuration, ceremony plan) with open and change, recent files and folders, and the common entries: start a ceremony, open a configuration, look at a folder                                                                                                                                                                                                                                                                                                                           |
| Providers    | Loaded providers and their tokens; open a configuration; the configuration wizard; validate; disconnect                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Keys         | Section 5.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Inspect      | The folder browser of section 5.5 with the kind and a summary of every file, and the preview of the file under the cursor on a screen of 100 columns or more. A view for a certificate or a chain, a CSR, a CRL and an OCSP response: the text `x/print` gives, with a search; a chain tree over the certificates of a file, a filter and every extension (`f`, `x`); the issuer of an OCSP response (`i`). Validate (`v`), Fetch CRL (`c`), Ask OCSP (`o`), each with a result page; save (`s`). PEM is pasted with `p`, or while the folder is shown |
| Profiles | CSR profiles and CA configurations (section 7), until certificate profiles have a workspace of their own: the folder browser; a file with the findings of its lint over its text; the form of its fields, its text in a text area or in `$EDITOR`; the preview of its certificate; the difference before a save                                                                                                                                                                                                                                                                                                  |
| Sign         | New request, Sign a request, and Issue, which runs both in a row or creates a root. Each is a form, a review page with the approval of section 5.6, and a result page. It is after the workspaces of the files it takes. Without an open provider, as in Keys, it says so and opens no action: a key in a file in plain needs the provider in memory, opened in Providers (`m`)                                                                                                                                                                                                                                                                                                                                                                                  |
| Ceremony     | Plans (new from a template, open), rehearsal, execution, sessions (resume, verify). [ceremony.md](ceremony.md). Built (PLAN.md, M6.1): the plan in use; a new plan from a template, by a wizard whose answers make a draft that shows every file it writes and their check before anything is written; a plan opened in the browser, with its entries and the findings of its lint. The entries are in groups (M9.2): the request session, with the CSR profile of each key, the signing session, with the certificate profile of each request, and the bundles; a root has both profiles. `enter` on an entry or a finding hands its CSR profile, or its certificate profile in the CA configuration, to Profiles, which opens it with what the certificate is for and at the line. Built (PLAN.md, M6.2): the rehearsal of the open plan, run in an operation, the preview of each step from `expect.json`, what differs from the rehearsal before, and the certificate of a step handed to Inspect. Built (PLAN.md, M6.3): the start of a request or a signing session with the entries of its type, its inputs picked in the browser, the providers of the plan loaded after their modules are confirmed and their PINs typed, and the preflight with its form and its checks; a failed check blocks the session. Built (PLAN.md, M6.4): the steps, reviewed, approved with the typed word and run, with their results, and the marker of the session in the header. Built (PLAN.md, M6.5): retry, abort with a reason, the destroy of a key left over, the list of the sessions of a plan and the resume of one. Built (PLAN.md, M6.6): the close, the head of the transcript and the digest of the manifest on the screen and printed after it, and the verification of a sealed session |
| Logs         | The `xpki` log of this run: level filter, follow, the whole record of a line; search                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| About        | Version, build information, compiled providers, settings (log level, ASCII borders from the next start; the timeout and the proxy of the requests of Inspect and of the check for updates), Forget (delete the remembered state); the check for updates (`u`)                                                                                                                                                                                                                                                                                                                    |

### 5.3 Keys

Headings and the active tab use terminal cyan. Shortcut keys use yellow
and an underline in the footer, Help, menus, inline instructions and
confirmation prompts, including the numbers of inactive tabs. Help lists
enabled shortcuts and omits ordinary workspace navigation while a form
or text input keeps those keys. Its footer shows only back and quit.

Bindings live in one key map (`internal/tui/kit`), are shown in the footer
and on the help screen (`?`), and are the same on every screen:

| Key                               | Action                                                                          |
| --------------------------------- | ------------------------------------------------------------------------------- |
| `tab`, `shift+tab`                | The next and the previous workspace; in a form, the next and the previous field |
| `1` to `9`                        | The workspace at that place on the bar, which shows the digit                   |
| `alt+1` to `alt+9`, `f2` to `f10` | The same, also in a form and while a line is typed                              |
| arrows, `pgup`, `pgdn`            | Move in a list, table, tree or viewer                                           |
| `enter`                           | Open, confirm the focused button                                                |
| `esc`                             | Leave the question or the form, cancel the running operation                    |
| `/`                               | Filter or search in the focused list or viewer                                  |
| `?` (or `f1`)                     | The list of the keys; `f1` while a field is typed in                            |
| `ctrl+l`                          | Toggle the log pane under the body                                              |
| `ctrl+c`                          | Quit, after confirmation when an operation runs or a session is open            |

A workspace is opened by several keys, because a terminal, or a program the
terminal runs in (a multiplexer, an editor, a desktop), may take some of
them for itself. Function keys and `alt` with a digit are often taken; `tab`
and a digit are not. `tab` and `shift+tab` go along the bar and from its end
to its start.

`tab` and a digit are also what a form and a typed line need: `tab` moves
between fields and a digit is text. A workspace says when it keeps them
(`kit.Typist` while a field is typed in, `kit.Modal` while a form or a
question is shown), and then `alt` with the digit and the function keys
still open a workspace. The footer names the keys that work in the state
the screen is in: `tab next workspace`, or `alt+1-5 workspaces`. A list in
which a letter is a command, the file browser included, does not keep the
keys.

The compatibility pass (PLAN, M7.1) checked the keys on `tmux`, `screen`,
and the bytes of the Linux console, a serial `vt220` and `xterm-256color`
([terminals.md](../terminals.md)). The program rewrites what a terminal
sends that Bubble Tea does not read as the key before it reads it: F1 to
F5 and `shift+tab` of the Linux console, and `ctrl+h`, which is
backspace (no key of the program is `ctrl+h`).

No action depends on the mouse or on color alone. With `NO_COLOR` or a
terminal without colors, state is carried by text (`[FAILED]`, `[ok]`);
`--ascii` replaces box drawing characters, and so does a locale that does
not say UTF-8 (`LC_ALL`, `LC_CTYPE`, `LANG`, the first that is set, or
none). A serial login of Debian or Ubuntu gets the UTF-8 locale of the
system, so a serial terminal needs `--ascii`.

### 5.4 Forms

Forms are built with `internal/tui/form` from a declaration: fields, their
validation and how options depend on other fields.

- Validation is the `Validate()` of the request the form fills, per field
  and on submit, so the form and the operation cannot disagree.
- Dependent options: the sizes of an algorithm (RSA 2048, 3072, 4096; ECDSA
  256, 384, 521; ML-DSA 44, 65, 87), the profiles of the loaded CA
  configuration, the tokens of the selected provider.
- A file or folder is picked, not typed into the form: its field opens the
  browser of section 5.5 in the folder used last for that kind of file,
  with the last choice selected. A location is typed in the browser, which
  completes names.
- A secret field is masked: its characters are drawn as `*`, and the
  review page says only whether it is set. Its value is registered with
  `logcapture` for redaction before the form hands its values over. The
  screen drops the form when it was confirmed or left, so that nothing
  keeps what was typed after it was used.
- No field reads the clipboard of the system (`ctrl+v` of a text input
  would run a program for that). Text is pasted by the terminal, and what
  is typed or pasted loses every character that could not be drawn safely.
- Every form ends in a **review page**: the values, the files that are read
  (and whether they are there) and the files to be written (and whether
  they exist). Nothing that changes a provider or a file runs before it,
  and it cannot be confirmed while a file is missing or the request is not
  valid. A review page that is longer than the screen scrolls, and what
  `enter` does stays on it.

### 5.5 Files, folders and remembered selections

The CLIs take their inputs as flags. `xpkitui` takes them by selection: no
input of an operation is a start-up flag.

**The browser.** One component is used wherever a file or folder is needed:
in place of a form while one of its fields is picked, and as the left side
of Inspect.

- It lists a folder and moves through folders; `/` filters by name.
- `g` opens a line in which a location is typed or pasted: a folder is
  opened, and a file is shown in its folder with the cursor on it. `tab`
  completes a name, `~` is the home folder, and a location that is not
  absolute is in the folder the browser shows.
- It recognizes what a file is by its content, not its name: token
  configuration, crypto configuration, CA configuration, CSR profile,
  ceremony plan, certificate or chain, CSR, CRL, OCSP response, key
  reference, and the directory of a ceremony session.
- Next to the name it shows the kind and a one-line summary: the subject and
  expiry of a certificate, the common name and key of a CSR profile, the
  manufacturer and model of a token configuration, the profile names of a CA
  configuration.
- Pickers group folders and files separately. A file picker lists folders
  for navigation and only files that match the field. `*` marks a choice.
  The name filter and completion respect the kind. A typed file of another
  kind leaves the location open for correction. In large folders `m`
  checks another 500 entries. Home's general browser and Inspect still show
  all kinds of files.
- When picking the current folder, `enter` opens a subfolder and `s` takes
  the folder shown above the lists. Files appear in a read-only preview
  outside the cursor's list. The totals include hidden entries and stay
  visible during a name filter. Output folders show names without reading
  file contents. Home shows recognized CSR profiles first with summaries
  when choosing the profile folder. A signing input is a separate case.
  Its browser marks session folders for selection with `enter`.
- The kinds are recognized by `internal/filekind`, which the browser is
  given as a function: `internal/tui/kit` knows nothing about PKI.
- A preview pane shows the selected file as its workspace would: the parsed
  certificate, the lint findings of a profile. Inspect has it next to the
  folder; it reads at most 1 MiB of a file, and a key is not read for it.
- To recognize a file the browser reads its beginning. The whole file is
  parsed for the summary when it is small, and otherwise only when it is
  selected: a CRL can be many megabytes. Browsing loads nothing into a
  provider.

**Selections.** The files in use are the selections of the program: the
crypto configuration (or the token configurations), the CA configuration,
the CSR profile folder, the output folder and the ceremony plan. Home shows
them, and every form starts from them.

**The working folder.** When the program was given a path, or a folder was
looked at with `o`, that folder is the one the run works in: Home shows it,
and the browser of every selection starts in it, whatever was remembered
from an earlier run. Once the browser of a selection was left in another
folder, it comes back to that one. Without a working folder a browser
starts in the folder remembered for its selection, then in the folder of
the file in use, then where a browser was left last.

**What is remembered.** `xpkitui` keeps a state file, `xpkitui/state.yaml`
under `os.UserConfigDir()` (`~/.config` on Linux), with mode 0600:

- the selections;
- for each kind of file, the files used last, most recent first, and the
  folder the browser was in;
- the last values of form fields that are choices: the certificate profile,
  the key algorithm and size, the token;
- the settings of About.

Rules:

- Paths and choices only. Never a PIN, never the content of a file.
- Remembered is not loaded. On start, Providers shows the crypto
  configuration that was used last, and `enter` there opens it: two key
  presses from the start. It is not done for the operator: it loads a
  PKCS#11 module and may spend a login attempt.
- A remembered file is read and linted again each time it is used. One that
  is gone is shown as missing and is not replaced by another silently.
- A ceremony does not depend on the state file. Its plan names every file
  and the session records their digests; the state only remembers which plan
  was open.
- The file is written atomically when a selection changes. When it cannot be
  written, `xpkitui` works without remembering and says so once. Forget in
  About deletes it.

The command line is `xpkitui [path]`, with a file or folder to open in the
browser. The flags are `--version`, `--help` and `--ascii`, which is needed
when the screen is unreadable before About can be reached. `xpkitui ceremony
verify <directory>... [--crypto <configuration>]`, `version [--check]`
and `upgrade` are commands without the UI. The
directories of a verification are what is checked, not inputs of an
operation, and nothing is written to them; `--crypto` asks for the
confirmation of a module and a PIN on the controlling terminal
([ceremony.md](ceremony.md), section 7, "Verify").

### 5.6 Approval before a signature

No key signs because a button had the focus. Before every operation in which
a key of a provider signs, the operator types the word `approve`:

- creating a certificate request: the new key signs the request;
- creating a root: the new key signs its request and its own certificate,
  with one approval for both, since the library does both in one call;
- signing a certificate: the issuing key signs.

The prompt is the last element of the review page. It shows what is signed
(for a certificate: its subject, its names, whether it is one of a CA and
its validity, read from the certificate of the review, the profile and the
SHA-256 of the request; for a request: its subject, its names and its
extensions), the key that signs (provider, label, ID, and the subject of
its certificate; for a key that is created, the provider, the token and
the label it gets), the files that are written, for a certificate the
whole of it as Inspect prints one, with every extension, under a text that
says what of it is of the review only (section 4.2), and one input line.
Anything but the word, compared without regard to case, leaves the prompt
open and starts nothing. The line takes what is typed and not what is
pasted. `esc` cancels: the form comes back with its values. A review that
is longer than the screen scrolls, and the line stays: the first lines say
what matters most, and the certificate in full is the last part.

The review page is made by an operation that reads the files of the form
and creates nothing (section 4.2). Nothing on it is computed by the
screen.

- One approval is one signature. There is no "approve all", and an approval
  is not remembered: it is used once, and a second call with it is
  refused. Issue asks twice when a CA signs, once for the request and once
  for the certificate, and says which of the two an approval is. When the
  second is not given, the request and its key exist, and the result page
  says that no certificate was signed.
- A word is for the review it was typed at. Each review has a prompt of
  its own, and the workspace takes the word of that prompt only. A word
  that is confirmed with two enters is sent twice: the second one does
  not approve the review that follows, as the signature of Issue follows
  its request.
- An approval belongs to the request it was typed for. `ops` computes a
  digest of the request, which has the digests of its input files, and the
  page shows it as the approval ID; a function that signs takes the
  approval as an argument and returns `ErrNotApproved` when it is missing,
  was given for another request, or was used. So a screen cannot skip the
  prompt, and the rule is tested without a UI:

  ```go
  // Approve returns the approval of req when word is the approval word.
  func Approve(req Signing, word string) (Approval, error)

  func (r *Runner) SignCSR(ctx context.Context, req *SignCSRRequest, a Approval) (*SignCSRResult, error)
  ```

- An operation that fails after its approval does not say that nothing
  was made. The page shows its reason, and `ops` puts into the reason what
  may be left: a file that changed since the review means nothing was
  made; a root that the library did not finish names the label of the key
  to look for.
- What can be found out before a key is made is found out before: the
  request is tried with another key, and a file is made and removed in the
  output folder. Once a key exists, every file is written that can be, and
  the reason names each one that was not: the certificate of a root is not
  lost because the file of its key could not be written. A key in plain is
  the exception. It exists only as its file, so without the file nothing
  was made, and no request or certificate is written for it.
- Entering a PIN is not an approval. The login opens the token; each
  signature is approved on its own.
- In a ceremony session every approval is a record of the transcript: the
  step, the key and the digest of what was approved.

## 6. Provider configuration

The files are those of `xpki`:

- a **token configuration**, JSON (`Manufacturer`, `Model`, `Path`,
  `TokenSerial`, `TokenLabel`, `Pin`, `Attributes`) or YAML (`manufacturer`,
  `model`, `path`, `token_serial`, `token_label`, `pin`, `attributes`);
- a **crypto configuration** (`cryptoprov/loader.CryptoConfig`): `default`,
  `providers`, `pkcs11_manufacturers`, with locations relative to the file.
  It is what `trustyca` embeds as `crypto_provider`.

### 6.1 Validate an existing configuration

Three levels, each shown with its result:

| Level  | Checks                                                                                                                                                                                                                      |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Syntax | Strict decoding: an unknown key is an error with its line. JSON or YAML by extension, as the library decides                                                                                                                |
| Static | The rules below. No provider is loaded                                                                                                                                                                                      |
| Live   | Load the provider, log in, list the tokens, list one page of keys. The result is the table of providers with type and region and the token list, which is what `hsm-tool hsm key list` proves in `make hsmconfig` of `xpki` |

Static rules:

- **PKCS#11:** `path` names a file that exists and is not writable by group
  or others; a serial or a label is set; a `file:` PIN exists and has mode
  0600. A `path` that is not absolute is a warning: the dynamic loader then
  decides which file is loaded.
- **AWS KMS:** `attributes` parse by the rules of the provider. Without
  `Region` the SDK chain decides the region, which is reported as a note.
- **Cloud KMS:** `Keyring` is `projects/P/locations/L/keyRings/R`.
- **All:** a manufacturer that no provider registers must be in
  `pkcs11_manufacturers`. Two configurations with the same manufacturer and
  model are an error (`ErrDuplicateProvider`).

What the implementation adds to these rules (`internal/pkiconf`):

- A key the library does not know is an error at the syntax level in both
  files, with the key that was meant when one differs only by its case or
  by a letter. The library refuses such a key in a crypto configuration.
  In a token configuration it ignores the key, which is worse: the value
  the operator wrote is not used. Two keys of a JSON object that differ
  only by case are a warning (the library takes the last), and text after
  the first JSON value is a syntax error.
- **PKCS#11:** a PIN that is written in the file is a warning. A PIN file
  with any permission for group or others is an error, and so is a module
  that is not a regular file.
- **Attributes:** an attribute without a value, one the provider does not
  know (with the name that was meant) and one that is set twice are
  warnings: the provider ignores the first two and takes the last of the
  third. A value AWS KMS refuses (`TagSearch`, `LabelSearch`,
  `DescribeConcurrency`, `MetadataCacheSize`) is an error.
- **Crypto configuration:** a name of `pkcs11_manufacturers` that is empty
  or the name of another provider is an error
  (`loader.RegisterPKCS11` refuses it), and so is a token configuration it
  names that cannot be read. A token configuration with a vendor name that
  is checked alone gets a note: it loads only from a crypto configuration
  that lists the name.
- The lint warns about a module path that is not absolute; the program
  itself refuses to open such a configuration (section 3.3).

The live level does not open anything by itself. It asks the providers of
the session that is open, when the session is of the configuration that is
checked; otherwise the result says that the level did not run. So a check
never logs in a second time, and a token never counts an attempt for it.

### 6.2 The configuration wizard

1. Provider type: PKCS#11 token, AWS KMS, Google Cloud KMS, in memory.
2. Type specific questions:
   - **PKCS#11:** module path (the file picker starts in the usual library
     directories and lists shared libraries by name, including versioned
     `.so` files, `.dylib` and `.dll` files). The token can be typed as a
     label, a serial number or both, or left empty and then chosen from
     the tokens the module reports
     (`crypto11.ListModuleTokens` of `xpki` v2.1.338, request U2); the
     manufacturer name, with the note that a name other than `SoftHSM` is
     added to `pkcs11_manufacturers`; the PIN source: ask at load
     (recommended for a ceremony), `file:<path>`, or a literal in the file
     (with a warning). A literal is typed in a field that does not show
     it, and the review shows a mask in its place.
   - **AWS KMS:** region, optional endpoint, model name, and the listing
     attributes (`TagSearch`, `TaggingEndpoint`, `LabelSearch`,
     `DescribeConcurrency`, `MetadataCacheSize`) under "advanced".
     Credentials come from the SDK
     chain and are not asked for.
   - **Google Cloud KMS:** key ring resource name, optional endpoint.
3. Format (YAML or JSON) and location; optionally add it to a crypto
   configuration as default or additional provider.
4. Review: the content of each file, the changes of a crypto configuration
   that exists, and the syntax and static levels of section 6.1 for the
   configuration as it will be. A configuration with an error is not
   saved.
5. Save: atomically, mode 0600, never over an existing file without
   confirmation; a file that is replaced or changed is kept as
   `<name>.bak`. The copy has no permission the new file does not have: a
   configuration others could read may have a PIN, and it loses those
   permissions before it gets the name. The token configuration and the
   crypto configuration are saved as one: both are written next to their
   places first, and when the second cannot be put in its place, the
   first is taken back, removed when it was new, with its content and its
   mode when it was replaced. A file that changed after the review is not
   replaced. The saved file becomes the selection.
6. The live level runs when the operator opens the saved configuration
   and validates it. The wizard opens no provider and asks for no PIN. It
   loads a module for one thing, the list of its tokens, and only after
   the operator saw its file and said yes, as where every configuration
   is opened (section 3.3).

The choice of the token: a PKCS#11 form with a module and without a label
and a serial number is confirmed as it is. Then the file of the module is
shown with its path, owner, mode, size and SHA-256, with a warning when
others than the owner can write it; `y` loads the module and asks it for
its tokens, without selecting one, opening a session or logging in, so no
retry counter of a PIN changes; `esc` goes back to the form. A module the
operator said yes to earlier in the run, whose file has the same digest,
is not asked about again; one whose file changed after the answer is not
loaded, and the file that is loaded is the one whose digest was checked,
whatever its path leads to a moment later (section 3.3). A module that
looks for other libraries next to its own file does not find them this
way; its tokens are not listed, and the label or the serial number is
typed. The tokens are a list with slot, label, serial number,
manufacturer and model; the one that is chosen gives the configuration its
label and its serial number, and the review follows.

When the tokens cannot be listed, the form asks for the label or the
serial number and says why, in the hint of the label: the build has no
PKCS#11 provider (a build without cgo or with the tag
`xpki_without_pkcs11`, in which no module is ever loaded), the module
answered with an error, its file could not be read, or it reported no
token with a label or a serial number. After such an answer the form is
not sent to the module again.

A crypto configuration in YAML that exists is changed in its text: the
line of the default provider, or one line more in a list, so that its
comments and its order stay. When the text cannot be changed that way (a
list in brackets, an anchor), and for JSON, the file is written from its
values, and the review says that the comments are lost.

## 7. Profiles

Two kinds of file:

- a **CSR profile** (`csr.CertificateRequest`): `common_name`, `names` (`c`,
  `st`, `l`, `o`, `ou`, `email`, `serial_number`), `serial_number`, `san`,
  `key` (`label`, `algo`, `size`, `purpose`), `extensions`;
- a **CA configuration** (`authority.Config`): `profiles`, a map of
  certificate profiles (`issuer_label`, `usages`, `ca_constraint`, `expiry`,
  `backdate`, `extensions`, `allowed_extensions`, the `allowed_*` name
  policies, `allowed_fields`, `policies`, `allowed_key_algorithms`, roles),
  and optionally `authority.issuers`.

### 7.1 Lint

`pkiconf` puts the values of the variables, `${NAME}`, into the content of a
file (`authority.ExpandConfig`, `csr.ExpandProfile`) and loads the result the
way the library does (`authority.ParseConfig`, or `csr.DecodeProfile` for a
CSR profile,
which is strict since `xpki` v2.1.338), and a CA configuration then again
strictly. Findings have a severity, a location and a suggestion.

| Rule                                                                                                 | Severity | Source                                    |
| ---------------------------------------------------------------------------------------------------- | -------- | ----------------------------------------- |
| Unknown key; a key that differs from a known one only by case names the known one                    | error    | strict decode                             |
| A variable is not set, or its value is not one line of text                                          | error    | `ExpandProfile`, `ExpandConfig`           |
| The library rejects the file                                                                         | error    | `LoadConfig`, `Validate`, `GetValue`      |
| Key algorithm, size and purpose are not a valid combination                                          | error    | `csr.KeyRequest.Validate`                 |
| A SAN is invalid                                                                                     | error    | `csr.ParseSAN`                            |
| An ML-DSA key with a key usage RFC 9881 forbids                                                      | error    | the rule of `authority`                   |
| A profile used for a CA step has no `ca_constraint.is_ca`, or lacks `cert sign`                      | error    | plan and profile together                 |
| Path length along a planned chain: an issuer with `max_path_len: 0` signs a CA                       | error    | plan and profiles together                |
| `issuer_label` names no issuer of the file or plan                                                   | warning  | `Config`                                  |
| A subordinate `expiry` is longer than what is left of its issuer (the library clips it)              | warning  | `validityWindow`                          |
| Subject without organization or country on a CA                                                      | warning  | convention                                |
| An RSA key below 3072 bits or an ECDSA P-256 key for a root                                          | warning  | convention                                |
| `${NAME}` in an AIA template, which the loader expands as an environment variable (use `:ISSUER_ID`) | warning  | the note in `trustyca` DESIGN section 5.1 |

What the implementation adds to these rules:

- **A file alone and a file with its use.** A file does not say what its
  certificate is for. `LintCSRProfile` and `LintCAConfig` check what a
  file decides alone; the rules of a CA, of a root, of a key and of an
  issuer need the use, which the caller gives: `CSROptions.Use` for a CSR
  profile, and `CAConfigReport.Pair` for a certificate profile with its
  use, the algorithm of its key and its issuer. A plan (section 8) and the
  preview (section 7.2) give them. Within one file, a CA profile without
  `cert sign` and an ML-DSA usage in a profile that also allows other keys
  are warnings; with the use they are errors.
- **Unknown keys in a CA configuration** are errors although the library
  loads the file: it ignores the key, so the certificate is not what the
  file says.
- **Every refused profile is named.** `authority.LoadConfig` stops at the
  first profile it refuses, and which one that is changes from run to run.
  The lint validates each profile by itself, in the order of the names,
  and gives each finding the line of its profile.
- **`issuer_label`.** With issuers in the file, a label that names none is
  refused by the library, so it is an error. The warning is for the
  issuers of a plan, when the file has none.
- **Values from other places.** The loader takes a value that starts with
  `file://` or `secret://` from another file or from a store of secrets,
  also when a variable of the environment holds it. The lint does not load
  or expand such a configuration: it is an error (`outside-value`), the
  rest of the values is not checked, and no other file is read. `ops`
  refuses the same configuration for a signature (section 4). A variable
  of the environment itself is replaced. One that is not set is an error
  (`variable`) and not an empty text, as `LoadConfig` has it. `env://NAME`
  is taken as the library does, and refused in a plan
  ([ceremony.md](ceremony.md), section 4).
- **More rules:** a profile that does not allow the algorithm of the key
  it is used with (error); a certificate profile that is not in the
  configuration (error); an extension whose value does not decode (error);
  a CSR profile without `key` (note: the request gets the default key).
- **Content that is being edited** is checked as well as a file
  (`LintCSRProfileData`, `LintCAConfigData`). The library reads a CA
  configuration from its content (`authority.ParseConfig`, section 14,
  U8), so nothing is written for the check.

### 7.2 Preview

A profile is previewed by issuing with it: `pkiconf` generates the key in
`inmemcrypto`, creates the request, signs it with the profile (self-signed,
or under an in-memory issuer built from the planned chain), and shows the
certificate with `print.Certificate` and its extensions. The preview is
labeled as such; its key never leaves the process. With the preview the
review of a signature (section 4.2) shows the certificate itself: a
profile that sets an extension as bytes is signed, and a rule of the
profile that refuses the request is found before the approval. The serial
number and the key differ from the real ones; subject, validity, usages,
constraints and extensions are what the ceremony will produce. The
uppercase `O:` of section 1 is visible here as a certificate without an
organization, next to the lint error that explains it.

What the implementation adds:

- A `pkiconf.Preview` owns an `inmemcrypto` provider that nothing else
  gets. No key of a provider of the operator signs in a preview, which is
  why it asks for no approval (section 9) and writes nothing.
- `Preview.Root` calls `authority.NewRoot` and `Preview.Sign` signs with
  an issuer of `authority.CreateIssuer`, the two calls `ops` makes for a
  root and for a signature, so the preview and the ceremony go through the
  same code of the library. `TestPreviewIsTheCertificate` compares them
  along the hierarchy of `trustyca`: the subject, the issuer, the
  algorithms, the constraints, the names, and every extension in its order
  with its value, but for the two key identifiers.
- A chain is previewed from its root down: each certificate of the preview
  can be the issuer of the next. An issuer that exists has a stand-in
  (`Preview.StandIn`): a key of the kind and size of its key, made in
  memory, with a certificate that has the subject, the issuer, the validity
  and every extension of its certificate, so that what the stand-in signs
  has the issuer, the authority key identifier and the addresses the real
  key gives it. A chain of a plan below a CA that is not in the plan is
  previewed with it; the review of a signature asks the library instead
  (section 4.2).
- A request that exists can be signed in a preview in place of a CSR
  profile. The certificate then has the key of the request and cannot be
  an issuer of the preview.
- A CSR profile the library refuses for a key it does not know is
  previewed as the lint read it, without that key: this is how a file with
  `O:` shows a certificate without an organization.

### 7.3 Editing and saving

- **Form view** for the fields above; **source view** (a text area) for
  everything else, with the lint running on every change. `ctrl+e` opens
  `$EDITOR` on a copy and reads the result back.
- **Comments survive.** A YAML file is kept as a `yaml.Node` tree
  (`go.yaml.in/yaml/v3`); a form change patches the node of its field, so
  comments and key order stay. When a change cannot be expressed as a patch
  the file is written from the structure, and the diff shows the loss.
- **Save shows a diff first**, writes through a temporary file and a rename,
  and keeps the previous version as `.bak`.
- A file that belongs to an open ceremony session is read-only.

What the implementation adds (`pkiconf.EditFile`):

- **Three ways to change a file, tried in this order.** In the text of a
  YAML file: the tree says on which line a value is, and only that line is
  changed, or a line is added or removed. From the tree: the tree is
  changed and the file is written from it with the encoder of YAML, which
  keeps the comments and the order of the keys and not the layout (the
  indentation, the empty lines, the first `---`). A JSON file is always
  written from its tree, in the order of its keys and with its
  indentation. The screen says when a file was written from its tree
  (`Edited.Rewritten`), and the diff shows what that changes.
- **A result is checked before it is taken.** For every change the values
  the file must read back as are worked out first; a text or a tree that
  reads back as anything else is not taken. A change that cannot be made
  that way, such as one below a YAML alias, is refused.
- **Where the text is not changed:** an alias or an anchor on the way to
  the value, a key that is there twice, a scalar over several lines, a
  list or a mapping in brackets that does not end on its line, the first
  key of a mapping in a list (its line has the dash of the item), and the
  last key or item of its parent.
- **Save** needs the file to be the one that was changed: with another
  content, or gone, nothing is written. The new file has the mode of the
  one it replaces; a new file has mode 0600.

What the Profiles workspace adds (it edits the CA configurations too,
until certificate profiles have a workspace of their own):

- **One screen for a file:** the findings of the lint, each with its line,
  over the text of the file with line numbers; the line of the finding
  under the cursor is marked and in view. `u` says what the certificate of
  a CSR profile is for (any, a leaf, a CA, a root), which brings the rules
  of that use. A YAML or JSON file that is neither kind by its content,
  such as one that is not valid yet, is opened as a CSR profile, and `k`
  says that it is a CA configuration. `k` is offered for such a file only: a
  CA configuration is never checked as a CSR profile, whose check would know
  none of its keys.
- **Every change is in memory** until it is saved, and the lint runs after
  each. `esc` on unsaved changes asks once.
- **The form** (`e`) has the subject, the names and the key of a CSR
  profile, or of one certificate profile of a CA configuration (chosen
  from a list) the description, the validity, the usages, the CA
  constraint, the issuer label and the allowed key algorithms. A field
  that was not changed changes nothing in the file.
- **The text area** (`t`) takes and gives text only. A file with a tab, a
  control character or a character that changes the direction of text is
  shown with them escaped and is not put into the text area, and neither
  is one of more than ten thousand lines: the form and the editor remain.
  What is pasted loses its control characters; `tab` types two spaces.
- **The editor** (`ctrl+e`) is the command of `VISUAL` or of `EDITOR`,
  with its arguments, run on a copy in a new folder that only the operator
  reads. When the editor ends, the copy is read back as the content in
  memory and removed with its folder; the file itself is written by `s`
  only. An editor that fails changes nothing.
- **The save page** shows the lines around each change, how many lines
  were removed and added, the result of the lint for the content that is
  written, and says when the content was written from the structure of
  the file. A file with errors can be saved: it may be work in progress.
- **The preview** (`p`) asks for the other file (the CA configuration of a
  CSR profile, or the reverse), the certificate profile, optionally the
  names of the signature, and who signs: the certificate itself, or a CA
  the preview makes from a second CSR profile and certificate profile. It
  previews the file as it is in memory, shows the findings of the files
  and of the two profiles together (section 7.1) over the certificate,
  and prints the certificate as Inspect does, under the word PREVIEW.
- **Read-only:** the workspace asks whether a file must not be changed
  when it reads it. Such a file is shown and previewed; `e`, `t`, `ctrl+e`
  and `s` answer with the reason. Until sessions exist (PLAN.md, M5)
  nothing gives a reason.

## 8. Ceremony

The ceremony is specified in [ceremony.md](ceremony.md). In short:

- A certificate that another key signs is made in **two executions**. A
  **request session** creates a key and its certificate request. A
  **signing session**, started separately, loads a request, takes the
  issuing key the operator selects, and signs.
- A **root** is made in **one step** of a request session: its key and its
  self-signed certificate. No other key signs it, so a second session would
  separate nothing. A request session loads no key and a signing session
  creates none.
- Every signature needs the **approval** of section 5.6.
- A **plan** (YAML) names the crypto configuration, the CA configuration,
  the roots, the requests (which key is created where, with which CSR
  profile) and the signings (which request, which issuer, which certificate
  profile).
- **Prepare** writes and lints the plan. **Rehearse** runs all of it in
  memory and shows every certificate it produces. A **session** runs its
  half against the real providers, one approved step at a time, checks the
  results and seals its evidence. **Verify** checks a sealed session later,
  without a provider.
- The **evidence** of a session is a directory: the frozen plan and its
  files, the outputs, a hash-chained transcript, the `xpki` log, a manifest
  with the digest of every file, and a report to print and sign. A signing
  session records which request session its requests came from.

## 9. Security

The threats that shape the design, in the order of likelihood:

| Threat                                                       | Measure                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The operator makes a mistake that a certificate then carries | Strict lint, preview, rehearsal, review pages, typed confirmation for destruction, one login attempt per decision                                                                                                                                                                                              |
| A secret leaks                                               | PINs are masked, never in a request, the transcript, the state file or a copied configuration (a literal `pin` is replaced by `<redacted>`, a `file:` reference is kept); redaction in `logcapture`; no clipboard; core dumps disabled (`RLIMIT_CORE` 0) on start; `TEA_TRACE` and `TEA_DEBUG`, with which Bubble Tea writes what is typed or a panic to a file, removed from the environment on start ([security review](../security-review.md), F2) |
| Evidence is altered afterwards                               | Hash chain over the transcript, anchors of the log in the transcript, digests in the manifest, the final hash shown on screen and printed in the report for the witnesses to keep                                                                                                                              |
| A configuration makes the program load hostile code          | Module path confirmation with digest (section 3.3); a ceremony records it                                                                                                                                                                                                                                      |
| Content draws on the terminal                                | `kit.Sanitize` (section 3.4)                                                                                                                                                                                                                                                                                   |
| A key signs what nobody decided                              | A request and its signature are separate sessions: a request session loads no key and signs only with the key a step has just created (a request, or a root with its certificate); a signing session creates no key. Every signature needs the typed approval, which `ops` enforces and a session records      |
| A private key lands in a file                                | Key files are mode 0600 in a 0700 directory; a CA key in plain is refused in a real ceremony; the output of a provider-held key is its `pkcs11:` URI                                                                                                                                                           |
| Unexpected network traffic                                   | `xpkitui` makes no request the operator did not start: no telemetry, no automatic update check. Fetch CRL and Ask OCSP show the addresses before they ask them, and Validate asks nothing unless its form says so (section 4.3). A ceremony session disables the fetch operations unless its plan enables them |
| A compromised release                                        | Release 2: signed checksums verified against a key in the binary (section 13)                                                                                                                                                                                                                                  |

Known limits, stated so that nobody assumes otherwise: a PIN is a Go string
while it is in use and cannot be reliably erased from memory; a PIN of
fewer than four characters is not replaced in the log, because it could not
be told from ordinary text (`logcapture.MinSecret`); the evidence
proves what this program recorded, not that the machine it ran on was
honest; the hash chain detects changes only for someone who holds the final
hash from the ceremony; the text of a certificate, a request, a CRL or a
response is the one `x/print` gives, in which a line feed of a name is a
line feed, so a hostile subject can make a line that looks like another
field. It cannot draw outside the text: what the program found (the state
of a view, the tree, the rows of a result) is above it and keeps a name on
one line.

## 10. Errors and recovery

- Errors are `cockroachdb/errors`, wrapped with context, compared with
  `errors.Is`. The UI shows the message chain; the stack goes to the log.
- Known conditions get a sentence that says what to do:
  `cryptoprov.ErrProviderExcluded`, `ErrKeyNotFound`, `ErrNotSupported`,
  `ErrDuplicateProvider`, `CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, a missing
  token, an expired AWS credential.
- A panic in the UI restores the terminal first (Bubble Tea does), then the
  program writes the panic to the log file and, in a session, to the
  transcript.
- Files are written atomically. An interrupted ceremony is resumed from its
  transcript ([ceremony.md](ceremony.md), "Failure and resume").

## 11. Testing

| Layer                        | How                                                                                                                                                                            |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ops`, `pkiconf`, `ceremony` | Unit tests with `inmemcrypto` and `testca`; table tests for validation; a function that signs fails without the approval of its request; a signing session cannot create a key |
| `state`                      | Round trip; a missing file; a directory that cannot be written; no secret field is stored                                                                                      |
| `evidence`                   | Round trip and tamper tests: a changed byte in any file, a removed or reordered transcript record                                                                              |
| Screens                      | `Update` driven by messages; `View` against golden files at 80 by 24 and 120 by 40 with the color profile fixed; helpers in `internal/tuitest`                                 |
| Whole program                | The program itself (`run`) on a terminal that is a buffer, its frames read through the root model: start and quit; a rehearsal, a request session and a signing session of a plan on `inmem`, each closed and verified (M6.8); the same on the SoftHSM token with the PIN typed, after which no output of the program has the PIN or a private key, and its files are 0600 in folders 0700 (M7.2) |
| Parity                       | The `kong` model test of section 4.1                                                                                                                                           |
| PKCS#11                      | The softhsm2pqc fixture of `xpki` (`make hsmconfig`), gated by `internal/testenv`: provider session, key operations, a complete ceremony of the `trustyca` hierarchy           |
| AWS KMS                      | local-kms containers as in `xpki` (`make start-local-kms`), gated the same way: the development ceremony uses kms1 (14565) for Root and L1 and kms2 (24566) for L2. A mixed run uses SoftHSM for Root                               |
| Reduced builds               | `make test-tags`: the three `xpki_without_*` tags and `CGO_ENABLED=0`                                                                                                          |
| Race detector                | `make test RACE=true` before changes to `logcapture`, `provider` and the message path                                                                                          |

The CI gate is total coverage above 50% (`MIN_TESTCOV` in
`.github/workflows/unittest.yml`, decided 2026-12-08): not every line of a
screen can be tested. The gate is a floor and not the measure. The packages
that create keys, certificates and evidence (`ops`, `provider`, `pkiconf`,
`ceremony`, `evidence`) are tested as library code, and every task of the
plan names the tests it needs. No test runs `hsm-tool` or `xpki-tool`.

`main.go` is excluded from coverage by the existing `COVERAGE_EXCLUSIONS`
and contains nothing but the call into `internal/app`.

## 12. Build and distribution

- PKCS#11 needs cgo. The default build has every provider. A static build
  without cgo (`CGO_ENABLED=0`) is a KMS-only variant.
- Targets of the first release: linux/amd64 and linux/arm64 with cgo, and
  darwin/arm64. Windows is not a target of the first release: the fixtures
  and CI of `xpki` are Linux only, and the redirection of section 3.4 and
  the terminal handling would need their own implementation and tests.
- The binary is installed with
  `go install github.com/effective-security/xpkitui/cmd/xpkitui@latest`, so
  `main` moves from `cmd/` to `cmd/xpkitui/`.
- Release builds use `-trimpath` and the version from `.VERSION` and the
  commit count through `internal/version`, publish SHA-256 checksums, and
  sign them (section 15, D4). The workflow of a release (`release.yml`)
  builds each archive on its own platform: the Linux ones on Ubuntu 22.04,
  so that they run with glibc 2.35 and newer, and the macOS one on macOS
  15, not signed by Apple and not notarized. It writes `checksums.txt` and
  makes a draft release.
- The checksum file is signed with minisign (Ed25519) by the workflow of
  the release, with the secret key of the secret `XPKITUI_RELEASE_KEY`,
  which only its job `sign` reads, for a tag. The draft has
  `checksums.txt.minisig`, and a maintainer publishes it. The trusted
  comment of the signature is `xpkitui <version>`. The public key is
  compiled into the binary (`internal/release`), and About shows its ID.
  The key signs releases only: a release candidate, built without a tag,
  is signed with a key that is thrown away. The steps and the key are in
  [release.md](../release.md).

## 13. Release 2: version check and upgrade

- **Check.** `xpkitui version --check`, and "Check for updates" on the About
  screen (`u`). It asks the GitHub releases API of `effective-security/xpkitui`
  for the latest release and compares it with `internal/version`. It runs
  only when asked. Built in M8.1 (`internal/upgrade`): the proxy and the
  timeout are the settings of About, and the command line reads them from
  the state file. The latest release is the one GitHub marks so, never a
  draft or a pre-release, and its tag must be `v<major>.<minor>.<patch>`.
  The versions are compared as semantic versions: a build of a commit
  after a tag (`v0.1.34-dirty`) is a pre-release of the next version, and
  a build without a version (`devel`) is said to be no release. The
  answer is one sentence: a newer release is out, this is the latest,
  this build is newer, or it is no release; the command line adds the
  page of the release when there is one to take. In About the check is an
  operation that `esc` stops.
- **Upgrade.** `xpkitui upgrade` downloads the archive for the platform and
  the checksum file, verifies the signature of the checksum file with a
  public key compiled into the running binary (`release.Key`), checks
  that its trusted comment names the release it asked for, so that an
  older signed checksum file is refused, verifies the archive digest,
  and replaces the executable with a rename, keeping the previous one as
  `xpkitui.old`. It then exits and asks to be started again. Built in
  M8.2 (`upgrade.Installer`): it downloads nothing when the latest
  release is the build, older, or the build has no version; the
  checksum file and its signature are verified before the archive is
  downloaded, and the archive and the binary are written next to the
  executable, so that the rename is in one folder. Before the rename the
  new binary is run with `--version` and must report its release, as
  `make release` checks a build: a binary that needs a newer C library
  than the machine has does not replace the one that runs. The
  executable is linked to a name of its own before the rename, so that
  its name is never missing, and the link becomes `xpkitui.old` after
  it: a failed upgrade keeps an earlier `xpkitui.old`. Two upgrades of
  one folder rename one at a time, and an upgrade replaces only the
  executable that ran when it started. A download that is
  cut, ctrl+c or a closed terminal, a digest or a signature that does not
  verify, leave the executable as it was and nothing next to it. The
  proxy of the settings of About is used, and their timeout ends each
  phase of a request before its body; a download ends after ten minutes.
  A file is downloaded from an address of HTTPS only.
- **Offline.** `xpkitui upgrade --from <archive> --checksums <file>` does
  the same verification with files brought on removable media, for machines
  without a network. Built in M8.3 (`upgrade.Installer.InstallFrom`):
  the signature is the file next to the checksum file,
  `checksums.txt.minisig` as a release has it; the release is the one its
  trusted comment names, which must be newer than the build; the archive
  must have the name of that release for the platform, as it was
  downloaded; and it is copied next to the executable before its digest
  is checked, so that what was checked is what is installed. One check of
  the upgrade with a network is not made: that the release is the latest,
  which only the network tells. An older release, also signed, is
  refused only when it is not newer than the build; the command prints
  the release it installs, which the operator compares with the page of
  the releases where the files were downloaded. A FIFO or another file
  that is not a regular one is refused without waiting. The two flags go together, and ask no
  network; the state file is read for the sessions only (below). The files of the media are only read. They are paths of the
  command line, not inputs of an operation picked in the program (rule 2
  of AGENTS.md): the command has no screen.
- It refuses when the executable is not writable (installed by a package
  manager) and prints the manual steps, and it refuses while a ceremony
  session is open: the version of the tool is part of the evidence.
  Built in M8.4. When the release is known to be newer, before anything
  is downloaded or copied, and again under the lock of the folder just
  before the rename, so that a session opened meanwhile is found
  (`upgrade.Installer.Ready`), the sessions the program knows are looked
  at (`evidence.Look`, which reads a transcript only as a regular file,
  without waiting): the session of the
  state file, the recent ones, and every session in their folders and in
  the folder of the sessions. A session is resumed only by the executable
  that opened it (`evidence.ErrOtherTool`), so an upgrade would leave one
  of this executable without an executable that can seal it: one that is
  not sealed, open or ended without its seal, is named, with "resume it
  in the Ceremony workspace and close or abort it". One that another
  executable opened, by its digest, cannot be resumed by this one either:
  it is named and is no refusal. The sessions are those of the state of
  the user who runs the upgrade; when it cannot be read, the command
  says that no session was looked at. When the release is known and newer, a
  file is created and removed next to the executable before a download or
  a copy: a folder that cannot be written is refused. That refusal, a
  release older than the build and a build without a version
  (`upgrade.Manual`) print the steps of an install by hand of that
  release: its page, the archive (or, without a network, the folder of
  the files that were given), `minisign -Vm` with the key of the build
  and the trusted comment it must print, `sha256sum` (`shasum -a 256` on
  macOS), `tar xzf`, and the executable the binary goes in place of. Every refusal leaves the
  executable and ends with a status of 1; a build that is the release
  is no refusal (0), even with a session open. A session opened by
  another process of the program between the last look and the rename,
  a matter of a millisecond, is not found: the program does not take the
  lock of the folder when it opens a session.

## 14. Requests to xpki

U1 to U7 are in `xpki` v2.1.338 (checked in its source on 2026-12-09),
U8 and U9 in v2.1.341 (on 2026-12-11), and U10 in v2.1.345, the version of
`go.mod` (on 2026-12-15). None of them blocked the work, so a part of the program still
has the workaround it was written with; the last column says which. U6,
signing a request with its own key for a key that exists, was withdrawn on
2026-12-08: a root is made in one step with `authority.NewRoot`. U8 and U9
were added on 2026-12-09, when the review of a signature (section 4.2)
found them, and replaced their workarounds on 2026-12-11.

| ID  | Request                                                                                                                                 | In `xpki`                                                                                   | In `xpkitui`                                                                                                                                                                                                                                             |
| --- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| U1  | Load a provider from a `TokenConfig` value that is not a file                                                                           | `cryptoprov.LoadProviderFromConfig`                                                         | Not used yet: `internal/provider` chooses the exported loader by provider type                                                                                                                                                                           |
| U2  | List the slots and tokens of a PKCS#11 module without a token selector and without login                                                | `crypto11.ListModuleTokens`                                                                 | Used since M4.7: the wizard lists the tokens of a module (section 6.2)                                                                                                                                                                                   |
| U3  | Strict decoding of CSR profiles, for `hsm-tool csr` as well (unknown keys are errors)                                                   | `csr.DecodeProfile`                                                                         | Used: `ops` reads every CSR profile with it (M3a.1)                                                                                                                                                                                                      |
| U4  | The revocation checks and the token selection of `hsm key` as library functions                                                         | `certutil.CheckOCSP`, `CheckCRL`, `FetchCRL`; `cryptoprov.SelectTokens`                     | Used in part: `ops.ValidateCert` calls `CheckOCSP` and `CheckCRL`, `FetchOCSP` calls `CheckOCSP`, `FetchCRL` calls `certutil.FetchCRL` (M3b.2). Not used yet: `SelectTokens`; `ops.Runner.store` has its own token selection, guarded by the parity test |
| U5  | `KeyInfo.Meta` of `crypto11` with `CKA_EXTRACTABLE`, `CKA_SENSITIVE` and `CKA_NEVER_EXTRACTABLE`                                        | `cryptoprov.MetaExtractable`, `MetaNeverExtractable` and the others of `cryptoprov/keys.go` | Used since M5.4: the check of a new key records them and fails a key the token lets out                                                                                                                                                                                                                                  |
| U7  | Which providers a build has, and why one is left out                                                                                    | `loader.Providers` (`cryptoprov/loader/build.go`)                                           | Not used yet: `internal/provider` repeats the build constraints of `xpki` in `built_*.go`; a test of each reduced build compares them with the loaders                                                                                                   |
| U8  | Load a CA configuration from its content, and without values from other places (`file://`, `secret://`) unless the caller asks for them | `authority.ParseConfig` (v2.1.341), with an expander of the caller; `authority.LoadConfig` takes a path and expands every value | Used: `pkiconf.ParseCAConfig` gives it the content that was read, with an expander that replaces variables of the environment and refuses `file://` and `secret://`; the lint and `ops` read every CA configuration with it |
| U9  | What `Issuer.Sign` and `NewRoot` would sign, without a signature: the certificate that is to be signed, or the error                    | `authority.Issuer.Preview` and `authority.PreviewRoot` (v2.1.341) | Used: the review of a signature and of a root shows the certificate the library makes without a signature (`signPlan.try`, `planRoot`); no key is made for a review. `pkiconf.Preview.StandIn` stays for the preview of a chain below a CA that exists |
| U10 | Variables in a CSR profile and a CA configuration, as content that has the values, so that a digest covers them; a variable that is not set is an error | `csr.ExpandProfile` and `authority.ExpandConfig` (v2.1.345) | Used since 2026-12-15: `pkiconf` ([PLAN.md](../../PLAN.md), M9.5) |

Reported to `trustyca`, not to `xpki`: the uppercase `names` keys of
`etc/dev/certs/csr_profile/*.yaml` (section 1). With U3 they are no longer
ignored: `hsm-tool csr` of v2.1.338 refuses these profiles, so the script
that makes the development certificates of `trustyca` needs the keys in
lowercase.

## 15. Open decisions

| ID  | Decision                                                                                                                   | Recommendation                                                                                                                                                          |
| --- | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1  | Framework                                                                                                                  | Bubble Tea v2 ([framework.md](framework.md))                                                                                                                            |
| D2  | First version number                                                                                                       | Decided 2026-12-08: `.VERSION` is `v0.1`                                                                                                                                |
| D3  | Sign the manifest of a ceremony, and with which key                                                                        | Not with a CA key created in the ceremony (a CA key signs certificates and CRLs only). Optional detached signature by an operator supplied key, after the first release |
| D4  | Signature scheme for release checksums                                                                                     | Decided 2026-12-13: minisign with Ed25519; the public key is compiled in ([release.md](../release.md)). Changed 2026-12-14: the secret key is a secret of CI, and the workflow of a release signs the draft; a maintainer publishes it |
| D5  | Where the plan templates of `trustyca` live                                                                                | Built into `xpkitui` as the first template (done 2026-12-10: `hierarchy`, [ceremony.md](ceremony.md), section 4), and the plan itself in the `trustyca` repository, `etc/dev/certs/ceremony.yaml`, next to the CSR profiles that `gen_certs.sh` reads: a plan names only files in its folder (M7.5) |
| D6  | CRL signing ceremony for an offline root; key rollover                                                                     | The CRL: decided and built 2026-12-31, an entry of a plan that a signing session runs ([ceremony.md](ceremony.md), section 4; M9.9). Key rollover: not started |
| D7  | Hardware and environment of the first real ceremony: HSM model, KMS, operating system and terminal of the ceremony machine | Name them before M2. Until then the references are softhsm2pqc, Kryoptic and local-kms, the fixtures of `xpki`, on a Linux console                                      |

## Appendix: flags to fields

The tables are the completeness check of goal G2: the function of every
flag has a place in the UI. None of them is a flag of `xpkitui`. A flag that
names a file is a selection made in the browser and remembered (section
5.5); the others are fields of a form.

Global flags of `hsm-tool`:

| Flag          | In the UI                                                                                                                                     |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `--cfg`       | Providers: Open configuration, picked in the browser and remembered: a token configuration, a crypto configuration, or the in-memory provider |
| `--crypto`    | Providers: additional configurations, picked the same way                                                                                     |
| `--plain-key` | "Key store: a provider, or a file in plain" on Generate, New request and Issue                                                                |
| `-D`, `-l`    | About: log level, remembered                                                                                                                  |
| `--version`   | About, and `xpkitui --version`                                                                                                                |

| Command            | Flag or argument                                                        | Field                                                                                                                                                              |
| ------------------ | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `hsm key list`     | `--token`, `--serial`                                                   | Token selector                                                                                                                                                     |
|                    | `--prefix`, `--label`, `--usage`, `--type`, `--tag`, `--state`, `--all` | Filter bar                                                                                                                                                         |
|                    | `--limit`                                                               | Page size; further pages on demand                                                                                                                                 |
| `hsm key info`     | `<id>`                                                                  | The selected row                                                                                                                                                   |
|                    | `--token`, `--serial`                                                   | Token selector                                                                                                                                                     |
|                    | `--public`, `--tags`                                                    | Sections of the detail pane, loaded when opened                                                                                                                    |
| `hsm key generate` | `--algo`, `--size`, `--purpose`, `--label`                              | Form fields; sizes follow the algorithm                                                                                                                            |
|                    | `--output`, `--force`                                                   | Output file; the overwrite confirmation on the review page                                                                                                         |
| `hsm key remove`   | `<id>`, `--token`, `--serial`                                           | The selected row and token; typed confirmation                                                                                                                     |
| `csr create`       | `--csr-profile`, `--key-label`, `--output`                              | CSR profile picker (linted, with preview, from M4 on), key label, folder and name of the output files                                                              |
| `csr gen-cert`     | `--self-sign`                                                           | "Signed by: a CA or itself"                                                                                                                                        |
|                    | `--ca-cert`, `--ca-key`                                                 | Issuer certificate and key (a file with a PEM key or a `pkcs11:` URI)                                                                                              |
|                    | `--ca-config`, `--profile`                                              | CA configuration picker; the profile is chosen from its profiles                                                                                                   |
|                    | `--csr-profile`, `--key-label`, `--san`                                 | CSR profile picker, key label, alternative names                                                                                                                   |
|                    | `--pem-info`, `--output`                                                | "Certificate file: with comments or without"; folder and name of the output files                                                                                  |
| `csr sign`         | `<csr>`                                                                 | Request file, picked; what is signed is shown before the approval. A pasted request is not taken: the request that is signed is a file whose digest the review has |
|                    | `--ca-cert`, `--ca-key`, `--ca-config`, `--profile`, `--san`            | As for Issue                                                                                                                                                       |
|                    | `--aia-url`, `--ocsp-url`, `--crl-url`                                  | "Issuer URLs" group                                                                                                                                                |
|                    | `--pem-info`, `--output`                                                | "Certificate file: with comments or without"; folder and name of the output files                                                                                  |

Global flag of `xpki-tool`: `--timeout` is the timeout of a request in
About (3, 10, 30 or 60 seconds). `--proxy` of the three commands that have
it is the proxy in About.

| Command         | Flag or argument              | Field                                                                                                                                                                  |
| --------------- | ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `csr-info`      | `<csr>`                       | Inspect: file or paste                                                                                                                                                 |
| `cert info`     | `<in>`                        | Inspect: file or paste                                                                                                                                                 |
|                 | `--not-after`, `--no-expired` | The filter of a certificate view (`f`)                                                                                                                                 |
|                 | `--extensions`                | `x` on a certificate view                                                                                                                                              |
|                 | `--out`                       | Save (`s`) on the view: the certificates the filter leaves, in PEM                                                                                                     |
| `cert validate` | `<cert>`, `--ca`, `--root`    | The certificate under the cursor of a view, with the others of its file; the files of the CAs and of the roots in the form of Validate; system roots when no root file |
|                 | `--revocation`, `--with-aia`  | Choices of the form of Validate, off at first; refused while a ceremony session of a plan without network is open (`ops.NetworkSwitch`)                                                                            |
|                 | `--proxy`                     | The proxy in About                                                                                                                                                     |
|                 | `--out`                       | Save (`s`) on the result: the chain without its root                                                                                                                   |
| `crl info`      | `<in>`                        | Inspect: file or paste                                                                                                                                                 |
| `crl fetch`     | `<cert>`, `--all`             | Fetch CRL (`c`) on a certificate view; `a` on its question asks for the CRL of every certificate                                                                       |
|                 | `--proxy`                     | The proxy in About                                                                                                                                                     |
|                 | `--output`, `--print`         | The result is always shown; Save (`s`) to a folder                                                                                                                     |
| `ocsp info`     | `<in>`, `--issuer`            | Inspect: file or paste; `i` picks the certificate of the issuer to verify the signature                                                                                |
| `ocsp fetch`    | `<cert>`, `--ca`              | Ask OCSP (`o`) on a certificate view; the file of the issuer is asked for when the view does not have it                                                               |
|                 | `--proxy`                     | The proxy in About                                                                                                                                                     |
|                 | `--out`                       | The result is always shown; Save (`s`) to a folder                                                                                                                     |
