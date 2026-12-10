# Code map

Navigation index for agents and new contributors: concept → file → entry
points → invariants. Start here instead of grepping the tree. If you had to
grep for something that belongs in this map, add the row in the same change
(see [AGENTS.md](../AGENTS.md)).

The map describes what exists. What is planned is in the
[design](./design/README.md) and in [PLAN.md](../PLAN.md).

- Purpose, status and build: [README.md](../README.md)
- Design: [design/DESIGN.md](./design/DESIGN.md), the ceremony in
  [design/ceremony.md](./design/ceremony.md), the choice of Bubble Tea in
  [design/framework.md](./design/framework.md)
- Order of work and what is finished: [PLAN.md](../PLAN.md)

## Module layout

`github.com/effective-security/xpkitui`, one program and its internal
packages.

| Path                                                                        | Purpose                                                                                                                                                                                                                              | Imports Bubble Tea |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------ |
| `cmd/xpkitui/`                                                              | `main`: calls `app.Main`, exits with its code                                                                                                                                                                                        | no                 |
| `internal/app/`                                                             | Command line, state, core file limit, terminal, the program                                                                                                                                                                          | yes                |
| `internal/tui/`                                                             | Root model: frame, workspace bar, global keys, routing                                                                                                                                                                               | yes                |
| `internal/tui/kit/`                                                         | Theme, key map, frame, `Workspace`, notices, `Sanitize`, `FitPath`, the file browser, the table, the viewer of a text with its search, the tree, two panes side by side, lines of names and values, the line an approval is typed in | yes                |
| `internal/tui/form/`                                                        | Forms from a declaration: pages, validation, dependent options, files picked in the browser, review page. The only importer of huh                                                                                                   | yes                |
| `internal/tui/screens/home/`                                                | Home workspace: files in use, files used last, picking and browsing                                                                                                                                                                  | yes                |
| `internal/tui/screens/providers/`                                           | Providers workspace: open a configuration, the confirmation of a module, the PINs, the providers and their tokens, disconnect                                                                                                        | yes                |
| `internal/tui/screens/keys/`                                                | Keys workspace: the keys of a token by page, filters, the description of a key, Generate, Destroy                                                                                                                                    | yes                |
| `internal/tui/screens/certs/`                                               | Certificates workspace: New request, Sign a request, Issue; the review of what is signed, the typed approval, the result                                                                                                             | yes                |
| `internal/tui/screens/inspect/`                                             | Inspect workspace: a folder with its preview, pasted PEM, the views of a certificate or a chain, a request, a CRL and an OCSP response, Validate, Fetch CRL, Ask OCSP, save                                                          | yes                |
| `internal/tui/screens/about/`                                               | About workspace: version, the providers of the build, settings (log level, borders, the timeout and the proxy of a request), state file, Forget                                                                                      | yes                |
| `internal/tui/screens/logs/`                                                | Logs workspace: the lines logged in this run, level, follow, one record                                                                                                                                                              | yes                |
| `internal/tuitest/`                                                         | Test helpers: keys, command pump, golden files                                                                                                                                                                                       | yes                |
| `internal/tui/screentest/`                                                  | Test helper: one workspace driven as the root model drives it, with its operations run to their end                                                                                                                                  | yes                |
| `internal/state/`                                                           | The state file: selections, recent files, folders, choices, settings                                                                                                                                                                 | no                 |
| `internal/filekind/`                                                        | What a file is, by its content, and one line about it                                                                                                                                                                                | no                 |
| `internal/provider/`                                                        | The provider session: `Inspect`, `Open` with the PINs and the confirmed modules, tokens, `Close`; which providers the build has                                                                                                      | no                 |
| `internal/provider/providertest/`                                           | Test helper: a provider that stands for a PKCS#11 module, with tokens and a PIN and no module to load                                                                                                                                | no                 |
| `internal/pkitest/`                                                         | Test helper: a root, a CA and a certificate, with a server on the loopback that answers for the CA (CRL, OCSP, the certificate of the CA)                                                                                            | no                 |
| `internal/ops/`                                                             | One typed operation for each command of `hsm-tool hsm key`, `hsm-tool csr` and `xpki-tool`; the approval of a signature; the one HTTP client; where every flag of the tools is in the program                                        | no                 |
| `internal/logcapture/`                                                      | The capture of the `xlog` log, redaction, the log files of a run, redirection of the standard streams                                                                                                                                | no                 |
| `internal/version/`                                                         | Build version                                                                                                                                                                                                                        | no                 |
| `internal/testenv/`                                                         | Gate for tests that need an external fixture                                                                                                                                                                                         | no                 |
| `scripts/check-imports.sh`                                                  | The import rules, run by `make lint`                                                                                                                                                                                                 |                    |
| `scripts/config-softhsm.sh`, `scripts/fixture-lib.sh`, `docker-compose.yml` | The fixtures of the gated tests: SoftHSM with a token, two local-kms containers                                                                                                                                                      |                    |

Dependency direction: `cmd/xpkitui` → `app` → `tui`, `screens/*`, `form` →
`kit`; `screens/providers`, `screens/keys`, `screens/certs` → `form`, `ops`,
`provider`; `screens/inspect` → `form`, `ops`; `screens/certs`,
`screens/inspect` → `filekind`;
`ops` → `provider` → `xpki`; `ops` → `filekind`; `app`, `screens/*` →
`state`; `screens/home` → `filekind`; `app`, `screens/logs` → `logcapture`. `kit` imports no package
of the module: what it shows about a file is given to it by the screen.
`state`, `filekind`, `logcapture`, `provider`, `ops`, `version` and
`testenv` import no screen package. `app`, `tui` and `logcapture` import
`xlog`. `provider`, `ops`, `providertest`, `pkitest` and the workspaces
Providers and Keys, which draw their results, import `xpki`; Certificates
and Inspect import it in their tests only; no package imports `xpki/v2/cmd/...`, except
the parity test of `ops`, a `_test.go` file.

## Concept index

| Concept                                                                                                                     | File                                                              | Entry point                                                                                                                                                              |
| --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Command line (`[path]`, `--version`, `--ascii`)                                                                             | `internal/app/app.go`                                             | `cli`, `run`, `locate`                                                                                                                                                   |
| Exit codes                                                                                                                  | `internal/app/app.go`                                             | `exitOK`, `exitError`; kong gives 80 for usage                                                                                                                           |
| Controlling terminal                                                                                                        | `internal/app/app.go`                                             | `controllingTerminal`, `terminal`                                                                                                                                        |
| Core files disabled                                                                                                         | `internal/app/harden_unix.go`                                     | `disableCoreDumps`                                                                                                                                                       |
| Loading the state at start                                                                                                  | `internal/app/app.go`                                             | `openState`                                                                                                                                                              |
| Where the log goes at start and end                                                                                         | `internal/app/logs.go`                                            | `startLog`, `runLog`, `parseLevel`, `logger`                                                                                                                             |
| The log of `xlog`: file, memory, waiting for lines                                                                          | `internal/logcapture/capture.go`                                  | `Capture`, `Entry`, `Capture.Next`                                                                                                                                       |
| Removing a secret from the log                                                                                              | `internal/logcapture/redact.go`                                   | `Redactor.Add`, `Redactor.Redact`, `Redactor.cover`, `Mark`, `MinSecret`                                                                                                 |
| A secret where a line that is too long is cut                                                                               | `internal/logcapture/capture.go`, `redact.go`                     | `Capture.Write`, `Capture.stored`, `Capture.line`; `Redactor.redact`, `Redactor.hold`                                                                                    |
| Log files of a run, and how many runs are kept                                                                              | `internal/logcapture/run.go`                                      | `OpenRun`, `Prune`, `DefaultBase`, `KeepRuns`                                                                                                                            |
| Keeping library output off the screen                                                                                       | `internal/logcapture/redirect_unix.go`                            | `Redirect`                                                                                                                                                               |
| Logs workspace                                                                                                              | `internal/tui/screens/logs/logs.go`                               | `New`, `Options`, `Source`, `Model.wait`                                                                                                                                 |
| Which workspaces exist, and their order                                                                                     | `internal/app/app.go`                                             | `run` (the `Workspaces` list)                                                                                                                                            |
| Root model                                                                                                                  | `internal/tui/model.go`                                           | `New`, `Options`, `Model`                                                                                                                                                |
| Routing of keys and messages                                                                                                | `internal/tui/model.go`                                           | `Model.Update`, `Model.broadcast`                                                                                                                                        |
| A form: declaration, stages, messages                                                                                       | `internal/tui/form/form.go`                                       | `Spec`, `Field`, `Kind`, `New`, `SubmittedMsg`, `CancelledMsg`                                                                                                           |
| A file or folder field of a form                                                                                            | `internal/tui/form/path.go`                                       | `pathField`, `browseMsg`; `Model.browse`                                                                                                                                 |
| Review page: what is read and written                                                                                       | `internal/tui/form/review.go`                                     | `Model.check`, `reviewMsg`, `Model.ready`                                                                                                                                |
| A PIN in a form                                                                                                             | `internal/tui/form/form.go`                                       | `Secret`, `Spec.Redact`, `SubmittedMsg`, `CancelledMsg`, `pasteKey` in `theme.go`                                                                                        |
| Options that depend on other fields                                                                                         | `internal/tui/form/values.go`                                     | `store`, `accessor`, `Field.Options`                                                                                                                                     |
| Text that is typed or pasted                                                                                                | `internal/tui/kit/sanitize.go`                                    | `Typed`                                                                                                                                                                  |
| Work that takes time: one operation, cancel                                                                                 | `internal/tui/kit/operation.go`, `internal/tui/model.go`          | `kit.Operation`, `kit.StartOperation`, `kit.CancelOperation`, `kit.ErrBusy`; `Model.start`, `run`, `Model.finish`                                                        |
| Header: provider, operation, log level, time                                                                                | `internal/tui/model.go`, `internal/tui/kit/operation.go`          | `Model.context`, `Model.status`, `Model.tick`; `kit.ProviderMsg`, `kit.LogLevelMsg`, each with `Seq`                                                                     |
| Settings: log level, borders                                                                                                | `internal/tui/screens/about/about.go`, `internal/app/logs.go`     | `about.Options`, `Model.press`, `Model.save`, `savedMsg`; `logLevels`, `setLevel`, `levelName`                                                                           |
| The list of the keys (`?`, `f1`)                                                                                            | `internal/tui/model.go`                                           | `Model.helpView`, `Model.typing`, `KeyMap.Help`                                                                                                                          |
| Keys that are text while a field is typed in                                                                                | `internal/tui/kit/workspace.go`                                   | `Typist`; `Browser.Typing`, `form.Model.Typing`, `Typing` of a workspace                                                                                                 |
| Keys a form or a question keeps from the bar                                                                                | `internal/tui/kit/workspace.go`, `internal/tui/model.go`          | `Modal`; `Model.kept`; `Modal` of About, Providers, Keys, Certificates                                                                                                   |
| Moving between workspaces                                                                                                   | `internal/tui/model.go`, `internal/tui/kit/keys.go`               | `Model.asked`, `Model.workspaceKeys`, `Model.span`; `KeyMap.Next`, `Prev`, `Places`, `AltPlaces`, `Functions`, `MaxWorkspaces`                                           |
| The digit of a workspace on the bar                                                                                         | `internal/tui/kit/frame.go`                                       | `Frame.tabs`                                                                                                                                                             |
| Telling a workspace that it is shown                                                                                        | `internal/tui/kit/operation.go`, `internal/tui/model.go`          | `kit.ShownMsg`                                                                                                                                                           |
| The folder the run works in, for every workspace                                                                            | `internal/tui/kit/operation.go`, `internal/tui/model.go`          | `kit.WorkDirMsg`, `kit.SetWorkDir`; `Model.workDirSeq`; `Model.workDir` of Home                                                                                          |
| What a workspace is                                                                                                         | `internal/tui/kit/workspace.go`                                   | `Workspace`                                                                                                                                                              |
| Layout of the screen, minimum size                                                                                          | `internal/tui/kit/frame.go`                                       | `Frame`, `BodySize`, `TooSmall`, `MinWidth`                                                                                                                              |
| Keys that mean the same on every screen                                                                                     | `internal/tui/kit/keys.go`                                        | `DefaultKeyMap`, `KeyMap`                                                                                                                                                |
| Colors, ASCII borders                                                                                                       | `internal/tui/kit/theme.go`                                       | `NewTheme`, `Theme`                                                                                                                                                      |
| One-line message in the footer                                                                                              | `internal/tui/kit/notice.go`                                      | `NoticeMsg`, `Notify`, `NotifyError`                                                                                                                                     |
| The line an approval is typed in                                                                                            | `internal/tui/kit/prompt.go`                                      | `Prompt`, `NewPrompt`, `Prompt.ID`, `PromptMsg`, `PromptCancelledMsg`, `Prompt.Refuse`                                                                                   |
| Making outside text safe to draw                                                                                            | `internal/tui/kit/sanitize.go`                                    | `Sanitize`, `SanitizeLine`                                                                                                                                               |
| Drawing a path that may not fit                                                                                             | `internal/tui/kit/frame.go`                                       | `FitPath`                                                                                                                                                                |
| A table with a head and a cursor                                                                                            | `internal/tui/kit/table.go`                                       | `Table`, `Column`, `Table.PageSize`                                                                                                                                      |
| A text that is scrolled and searched                                                                                        | `internal/tui/kit/viewer.go`                                      | `Viewer`, `NewViewer`, `Viewer.WithText`, `WithSize`, `Update`, `Typing`, `Keys`                                                                                         |
| A tree with a cursor; two panes side by side                                                                                | `internal/tui/kit/tree.go`                                        | `Tree`, `TreeNode`, `Tree.View`; `Theme.Beside`                                                                                                                          |
| The part of the workspace bar a narrow screen shows                                                                         | `internal/tui/kit/frame.go`                                       | `Frame.tabs`, `window`, `tabsBefore`, `tabsAfter`                                                                                                                        |
| A name and its value, cut or whole; scrolling a text                                                                        | `internal/tui/kit/text.go`                                        | `Theme.ValueLine`, `Theme.ValueLines`, `Theme.HintLines`, `Scroll`                                                                                                       |
| Which key hints the footer shows                                                                                            | `internal/tui/kit/frame.go`                                       | `Frame.footer`, `Frame.Keys`, `Frame.GlobalKeys`                                                                                                                         |
| File and folder browser                                                                                                     | `internal/tui/kit/browser.go`                                     | `NewBrowser`, `BrowserOptions` (`Fixed`: a browser that is not closed), `PickedMsg`, `Browser.Selected`                                                                  |
| What a file is (kind and summary)                                                                                           | `internal/filekind/filekind.go`                                   | `Describe`, `DescribeContent`, `Kind`                                                                                                                                    |
| Which kinds a selection accepts                                                                                             | `internal/tui/screens/home/home.go`                               | `selections`, `lookKinds`, `describer`                                                                                                                                   |
| Picking a selection, saving the state                                                                                       | `internal/tui/screens/home/home.go`                               | `Model.browse`, `Model.Look`, `Model.save`                                                                                                                               |
| Where a browser starts (working folder)                                                                                     | `internal/tui/screens/home/home.go`                               | `Model.startDir`, `Model.base`, `Model.left`                                                                                                                             |
| Typing a location in the browser                                                                                            | `internal/tui/kit/browser.go`                                     | `startGo`, `goTo`, `completePath`, `resolvePath`                                                                                                                         |
| State file: location, format, permissions                                                                                   | `internal/state/state.go`                                         | `DefaultPath`, `Load`, `Store.Save` (no file when nothing is remembered)                                                                                                 |
| What can be remembered                                                                                                      | `internal/state/state.go`                                         | `Kind*`, `Choice*`, `Settings`                                                                                                                                           |
| Forgetting the state                                                                                                        | `internal/state/state.go`                                         | `Store.Clear` (memory), `Store.Forget` (memory and file); key `f` in `screens/about`                                                                                     |
| Remembered file that is gone                                                                                                | `internal/tui/screens/home/home.go`                               | `Model.check`, `checkedMsg`                                                                                                                                              |
| Keys as test messages                                                                                                       | `internal/tuitest/tuitest.go`                                     | `Key`, `Text`                                                                                                                                                            |
| Running the commands of a model in a test                                                                                   | `internal/tuitest/tuitest.go`                                     | `Drive`, `Run`                                                                                                                                                           |
| Driving one workspace with its operations                                                                                   | `internal/tui/screentest/screentest.go`                           | `Drive`, `Keys`, `Notices`, `Provider`                                                                                                                                   |
| Showing that a model does not keep a secret                                                                                 | `internal/tui/screentest/holds.go`                                | `Holds`                                                                                                                                                                  |
| Golden files                                                                                                                | `internal/tuitest/tuitest.go`                                     | `Golden`, `Plain`, the `-update` flag                                                                                                                                    |
| Build version                                                                                                               | `internal/version/current.go`                                     | `Current`; set by `LDFLAGS` in the `Makefile`                                                                                                                            |
| Import rules                                                                                                                | `scripts/check-imports.sh`                                        | `make check-imports`, a part of `make lint`                                                                                                                              |
| Reading a configuration before anything is loaded                                                                           | `internal/provider/plan.go`                                       | `Manager.Inspect`, `Source`, `Plan`, `Token`, `Plan.Modules`                                                                                                             |
| The file of a PKCS#11 module: owner, mode, digest                                                                           | `internal/provider/module.go`                                     | `Module`, `describeModule`, `Module.OthersCanWrite`; owner in `module_unix.go`                                                                                           |
| Opening the providers: PINs, confirmed modules, one login                                                                   | `internal/provider/session.go`                                    | `Manager.Open`, `Answers`, `Plan.Confirm`, `Manager.load`, `pinned`                                                                                                      |
| The providers that are open                                                                                                 | `internal/provider/session.go`                                    | `Manager.Session`, `Session`, `Info`, `Ref`, `Session.Tokens`, `Session.Close`                                                                                           |
| Which loader a provider type has                                                                                            | `internal/provider/session.go`                                    | `New` (the `loaders` map), `Options.Loaders` for tests                                                                                                                   |
| Which providers the build has                                                                                               | `internal/provider/built.go`, `built_*.go`                        | `Built`, `Compiled`, `ExcludedByTag`, `ExcludedNoCGO`                                                                                                                    |
| A token without a module, for tests                                                                                         | `internal/provider/providertest/providertest.go`                  | `HSM`, `HSM.Loaders`, `WriteConfig`, `WriteModule`, `ErrPIN`                                                                                                             |
| The runner of the operations, the token of a request                                                                        | `internal/ops/ops.go`                                             | `New`, `Runner`, `Providers`, `TokenRef`, `Runner.store`                                                                                                                 |
| Listing keys: filters, pages, pages without a key                                                                           | `internal/ops/keys.go`                                            | `ListKeysRequest`, `Runner.ListKeys`, `ListKeysRequest.Summary`, `KeyTypes`, `DefaultPageSize`                                                                           |
| Describing a key                                                                                                            | `internal/ops/keys.go`                                            | `KeyInfoRequest`, `Runner.KeyInfo`                                                                                                                                       |
| Destroying a key only when its label was typed                                                                              | `internal/ops/keys.go`                                            | `DestroyKeyRequest`, `Runner.DestroyKey`, `Confirmation`, `ErrNotConfirmed`                                                                                              |
| Generating a key; the label of a series; sizes                                                                              | `internal/ops/generate.go`                                        | `GenerateKeyRequest`, `Runner.GenerateKey`, `KeyLabel`, `KeySizes`, `ParsePurpose`, `NeedsOutput`                                                                        |
| Writing a file: a secret (0600), a certificate or a request (0644)                                                          | `internal/ops/files.go`                                           | `writeSecret`, `writePublic`, `checkOutput`, `probe`, `ErrOutputExists`; `keepSources`, `sameFile`, `ErrOutputIsInput`                                                   |
| The approval of a signature: the word, the digest of a request, one use                                                     | `internal/ops/approval.go`                                        | `Approve`, `Approval`, `Digest`, `Signing`, `ApprovalWord`, `ErrNotApproved`, `Approval.spend`, `checkText`                                                              |
| Input files that are the same at the review and at the signature                                                            | `internal/ops/inputs.go`                                          | `inputs`, `reviewing`, `pinned`, `inputs.read`, `readInput`, `ErrNotReviewed`, `ErrInputChanged`                                                                         |
| A CA configuration that is its file and nothing else                                                                        | `internal/ops/inputs.go`                                          | `inputs.config`, `outside`, `loadConfig`                                                                                                                                 |
| A new key and its certificate request; the request tried before the key                                                     | `internal/ops/certs.go`                                           | `CreateCSRRequest`, `Runner.ReviewCSR`, `CSRReview`, `Runner.CreateCSR`, `Runner.planKey`, `tryRequest`                                                                  |
| Where a new key is made: the provider and the token of the review                                                           | `internal/ops/certs.go`                                           | `CreateCSRRequest.Token`, `CreateRootRequest.Token`, `Runner.planKey`, `currentToken`, `NewKey`                                                                          |
| A root: a key and its self-signed certificate in one step                                                                   | `internal/ops/certs.go`                                           | `CreateRootRequest`, `Runner.ReviewRoot`, `RootReview`, `Runner.CreateRoot`                                                                                              |
| Signing a request; the key of a CA from its file                                                                            | `internal/ops/sign.go`                                            | `SignCSRRequest`, `Runner.ReviewSign`, `SignReview`, `Runner.SignCSR`, `Runner.ReviewIssue`, `Runner.issuerKey`, `ErrKeyMismatch`                                        |
| What a certificate takes from its request and its profile                                                                   | `internal/ops/sign.go`, `certs.go`                                | `signPlan.taken`, `requestNames`, `requestExtensions`, `neverTaken`; `signingProfile`, `replacing`, `Extension`                                                          |
| The profiles of a CA configuration; what a result warns about                                                               | `internal/ops/certs.go`                                           | `Profiles`, `ProfileInfo`, `Warnings`, `CertInfo`                                                                                                                        |
| Where every flag of `hsm-tool` is in the program                                                                            | `internal/ops/commands.go`, `parity_test.go`                      | `HSMTool`, `HSMToolCommands`, `Pending`, `Mapping`; `TestHSMToolParity`                                                                                                  |
| Where every flag of `xpki-tool` is in the program                                                                           | `internal/ops/commands.go`, `parity_test.go`                      | `XPKITool`, `XPKIToolCommands`, `PendingXPKITool`; `TestXPKIToolParity`                                                                                                  |
| A file or a pasted text as the input of a view; what it is                                                                  | `internal/ops/inspect.go`                                         | `Input`, `Runner.Inspect`, `InspectRequest`, `InspectResult`, `ErrNotInspected`                                                                                          |
| The view of a certificate or a chain: filters, extensions, the tree; who issued a certificate, and whether it signed itself | `internal/ops/inspect.go`                                         | `Runner.CertInfo`, `CertInfoRequest`, `CertInfoResult`, `Certificate`, `CertInfoResult.Tree`, `Branch`; `issuerIndex`, `signedBy`, `selfSigned`, `issuerOf` (`fetch.go`) |
| The views of a request, a CRL and an OCSP response; the issuer of a response                                                | `internal/ops/inspect.go`                                         | `Runner.CSRInfo`, `Runner.CRLInfo`, `Runner.OCSPInfo`, `OCSPInfoResult.Verified`                                                                                         |
| Validating a chain: roots, CAs, AIA, revocation                                                                             | `internal/ops/validate.go`                                        | `ValidateCertRequest`, `ValidateCertRequest.Online`, `Runner.ValidateCert`, `ValidateCertResult`, `RevocationCheck`, `ErrNotVerified`                                    |
| Fetching a CRL and asking an OCSP responder; the addresses, before they are asked                                           | `internal/ops/fetch.go`                                           | `FetchCRLRequest`, `FetchOCSPRequest`, `Targets`, `FetchTarget`, `Runner.FetchCRL`, `Runner.FetchOCSP`, `FetchedCRL`, `FetchedOCSP`, `ErrNothingToFetch`                 |
| The HTTP client: timeout, proxy, which addresses are asked, redirects                                                       | `internal/ops/fetch.go`                                           | `httpClient`, `ParseProxy`, `CheckProxy`, `ErrProxyPassword`, `checkFetchURL`, `sameHost`, `DefaultHTTPTimeout`, `HTTPTimeouts`                                          |
| Saving what a view or a result has                                                                                          | `internal/ops/save.go`                                            | `Document`, `SaveRequest`, `Runner.Save`, `CheckFileName`                                                                                                                |
| Providers workspace                                                                                                         | `internal/tui/screens/providers/providers.go`                     | `New`, `Options`, the stages `stageList`, `stageBrowse`, `stageConfirm`, `stagePIN`                                                                                      |
| Keys workspace                                                                                                              | `internal/tui/screens/keys/keys.go`, `view.go`                    | `New`, `Options`, the stages from `stageList` to `stageDestroy`                                                                                                          |
| The forms of Keys: filter, new key                                                                                          | `internal/tui/screens/keys/forms.go`                              | `Model.filterForm`, `filterRequest`, `Model.generateForm`, `generateRequest`                                                                                             |
| Certificates workspace                                                                                                      | `internal/tui/screens/certs/certs.go`, `view.go`                  | `New`, `Options`, the stages from `stageMenu` to `stageResult`; `Model.ask`, `Model.asked`, `Model.approve`, `Model.finished`                                            |
| The forms of Certificates; a form that is opened again                                                                      | `internal/tui/screens/certs/forms.go`, `certs.go`                 | `Model.requestForm`, `signForm`, `issueForm`; `csrRequest`, `rootRequest`, `signRequest`, `followRequest`; `profileOptions`; `Model.open`, `lasting`                     |
| Inspect workspace                                                                                                           | `internal/tui/screens/inspect/inspect.go`, `view.go`              | `New`, `Options`, the stages from `stageBrowse` to `stageResult`; `Model.open`, `Model.opened`, `Model.pasted`, `Model.previewed`, `Model.start`                         |
| The question before a fetch; the page of a result                                                                           | `internal/tui/screens/inspect/inspect.go`, `view.go`, `report.go` | `fetch`, `Model.confirmed`, `Model.confirmView`, `Model.network`; `outcome`, `validation`, `lists`, `answers`, `failure`, `row`                                          |
| The forms of Inspect: filter, Validate, issuer, save                                                                        | `internal/tui/screens/inspect/forms.go`                           | `Model.filterForm`, `validateForm`, `validateRequest`, `issuerForm`, `caForm`, `saveForm`, `saveRequest`                                                                 |
| The timeout and the proxy of a request, as settings                                                                         | `internal/tui/screens/about/about.go`                             | `Options.Timeouts`, `Options.CheckProxy`; the keys `t` and `p`; `state.Settings.HTTPTimeout`, `Proxy`                                                                    |
| A PKI with a server for tests                                                                                               | `internal/pkitest/pkitest.go`                                     | `New`, `World`, `World.CRL`, `World.OCSP`, `World.Hold`, `PEM`, `Request`, `Key`                                                                                         |
| Fixtures of the gated tests                                                                                                 | `internal/testenv/testenv.go`, `Makefile`                         | `RequireSoftHSM`, `RequireTCP`, `IntegrationRequired`; `make hsmconfig`, `make start-local-kms`                                                                          |
| Reduced builds                                                                                                              | `Makefile`, `internal/provider/built_*_test.go`                   | `make test-tags`, `PROVIDER_TAGS`                                                                                                                                        |

## Packages

### `internal/app`

`Main(args, out, errOut) int` is the whole program. `run(config)` is the
same with its parts replaceable, for tests: the terminal (`config.open`),
the core file limit (`config.harden`), the path of the state file, the
folder of the log files (`config.logBase`), whether the standard streams
are redirected (`config.redirect`), and more options of the Bubble Tea
program.

- `--help`, `--version` and an error on the command line end the run before
  the terminal is opened. kong calls its exit function and goes on; `run`
  keeps the first code.
- The screen is drawn on the controlling terminal (`tea.OpenTTY`), not on
  the standard streams. `out` and `errOut` get only what is printed without
  a screen. Without a terminal the program ends with an error.
- A problem of the start that does not stop the program (the state file was
  not loaded, the core file limit was not set) is shown in the footer of the
  first screen.
- A remembered file is not opened at start. Home shows it, and Providers
  offers the crypto configuration that was used last.
- `run` makes one `provider.Manager`, with the redactor of the log as its
  `Redact`, and one `ops.Runner` over it. Providers, Keys and Certificates
  get them. The session is closed when the screen is gone and before the log is
  (`disconnect`), which does not wait longer than `closeTimeout` for a
  device that does not answer.
- The workspaces are Home, Providers, Keys, Certificates, Logs and About,
  in the order of the bar. About gets `provider.Built()` (`builtProviders`).
- `xpkitui <path>` starts in the browser of Home: in the folder, or in the
  folder of the file with the cursor on it. A path that does not exist ends
  the run with an error before the terminal is opened. The path is where to
  look, not the input of an operation: its folder is the working folder of
  the run, in which every browser of Home starts.
- `startLog` (`logs.go`) runs after the state was loaded and before the
  terminal is opened. It creates the directory of the run
  (`logcapture.OpenRun`), removes the directories of old runs, installs the
  JSON formatter of `xlog` over a `logcapture.Capture`, sets the level
  (`Settings.LogLevel`, `INFO` without one) and, in the real program,
  points file descriptors 1 and 2 at `stdout.log` and `stderr.log`. When
  the files cannot be created the log is kept in memory and the footer says
  so.
- The end has an order: the terminal is given back, the formatter is
  removed, the streams are restored, the files are closed, and only then an
  error is printed to `errOut`, with the directory of the log. So nothing
  the program says at its end lands in `stderr.log`.
- `logger` is the log of the program: `started` with the version, each
  problem of the start as a warning, `stopped`. It never has the content of
  a file in it.
- The context given to the Logs workspace ends when the screen is gone.
- A panic in the screen is caught by Bubble Tea, which gives the terminal
  back and prints the trace to file descriptor 2, that is to `stderr.log`
  of the run. `run` then prints the error and the directory of the log.

### `internal/tui`

`Model` is the `tea.Model` of the program. It owns the size, the open
workspace, the notice, the list of the keys, the header and the operation
that runs; a workspace owns everything else.

- **One operation at a time.** A workspace starts work that takes time with
  `kit.StartOperation(kit.Operation{Title, Run, Failed})`. `Model.start`
  makes the context of the operation from `Options.Context`, keeps the
  function that cancels it, and runs `Run` as a command (`run`). The message
  `Run` returns is given to the model as if a command had returned it
  (`Model.finish`), so it reaches every workspace.
- While one runs, a second is not started: the footer says so, and its
  workspace gets `Failed(kit.ErrBusy)`.
- `kit.CancelOperation()` ends the context. The operation still returns,
  and its result is delivered; the header says `[cancelling]` until then. A
  workspace gives that command for `esc` while its operation runs: the
  root model does not take `esc` away from a workspace.
- A panic in `Run` does not end the program: it is logged with its trace,
  shown in the footer, and given to the workspace as `Failed(err)`.
- `ctrl+c` while an operation runs asks first; the second press ends the
  context and quits without waiting for the operation.
- `run` logs `started` and `returned` with the time it took. It cannot log
  the outcome: the result is a message only its workspace understands.
- The header has the default provider (`kit.ProviderMsg`) or
  `no provider`, then `[running]` or `[cancelling]` and the title of the
  operation; on the right the level of the log (`Options.LogLevel`, then
  `kit.LogLevelMsg`) and the time in UTC. The clock is `Options.Clock`,
  read by a command when a minute ends; `View` reads no clock. Without a
  clock the header has no time, as in the golden files.
- `kit.ProviderMsg`, `kit.LogLevelMsg` and `kit.WorkDirMsg` have a `Seq`.
  Bubble Tea runs every command on a goroutine of its own, so two changes
  may arrive in the other order: the header keeps the one with the highest
  number (`Model.providerSeq`, `Model.levelSeq`). A `ProviderMsg` is given
  to every workspace even when it is late, because a workspace reads what
  is open from the manager and not from the message. A `WorkDirMsg` is the
  folder itself: one with a lower number than the last (`Model.workDirSeq`)
  is given to no workspace. A workspace changes its model in `Update`, in
  the order of the keys, and a command only reports or saves.

- `?` and `f1` show the list of the keys in place of the workspace
  (`Model.helpView`): every key of `Workspace.Keys()` in the state the
  workspace is in, and the keys that work everywhere. The footer shows only
  the keys that fit; the list shows all. Any key closes the list and is not
  given to the workspace.
- While the open workspace is a `kit.Typist` that is typing, `?` is text
  and goes to the workspace; `f1` still opens the list.
- `ctrl+c` quits when nothing runs.
- **Moving between workspaces** (`Model.asked`). `tab` and `shift+tab` open
  the next and the previous workspace, and after the last comes the first.
  A digit opens the workspace at that place on the bar, which shows the
  digit. `alt` with the digit and `f2` to `f10` do the same. There are
  several keys because a terminal, or a program it runs in, may take some
  of them: function keys and `alt` with a digit often, `tab` and a digit
  never.
- `tab`, `shift+tab` and the digits are given to the open workspace while
  it keeps them (`Model.kept`): it is a `kit.Typist` that is typing, or a
  `kit.Modal` that says so, because it shows a form or a question. `alt`
  with a digit and the function keys open a workspace in every state. A key
  for a workspace that does not exist goes to the open one, as every other
  key does. With one workspace no key is taken.
- The footer names the key that works in the state the screen is in
  (`Model.workspaceKeys`): `tab next workspace`, or `alt+1-5 workspaces`
  while the keys are kept. The list of the keys has all of them.
- The workspace that becomes the open one gets `kit.ShownMsg`: Keys reads
  its keys then.
- A message that is not a key goes to **every** workspace: the result of a
  command belongs to the workspace that started it, which may not be the
  open one. A workspace ignores the messages it does not know. Message types
  of a workspace are unexported, so two workspaces cannot take each other's.
- A text that is pasted (`tea.PasteMsg`) goes to the open workspace only
  (`Model.toOpen`), as a key does: it is input of the operator, and a
  workspace that is not on the screen does not take it.
- A workspace gets `tea.WindowSizeMsg` with the size of its body, not of
  the terminal.
- `Update` copies the list of workspaces before it changes an entry.
- A notice is cleared by the next key press, except the one that quits.
- Before the first size message nothing is drawn. Below 80x24 the model
  draws `kit.TooSmallView`.

### `internal/tui/kit`

No PKI and no state: strings in, strings out.

- `Frame.View` returns exactly `Height` lines of exactly `Width` cells,
  whatever it is given. Text that does not fit is cut. A test checks it at
  several sizes, with wide characters and with content that is too long.
- `Sanitize` keeps line feeds and tabs and replaces every other control
  character, escape sequence, invalid byte, C1 control, direction mark,
  line separator, byte order mark and private use character by a visible
  escape, such as `\x1b` for the escape character. `SanitizeLine`
  replaces line feeds and tabs as well. A fuzz test checks that no control
  character comes out.
- `FitPath` sanitizes a path and, when it is too long, cuts its start and
  keeps its end.
- The footer shows whole hints only. `Frame.GlobalKeys` are always shown;
  `Frame.Keys` are shown in their order until one does not fit, so a
  workspace lists its keys with the most important first.
- The bar has the digit of a workspace before its name, for the first
  `MaxWorkspaces` (9): `[1 Home]   2 Providers`. A bar that is wider than
  the screen is cut; six workspaces take 72 cells.
- `KeyMap` has the keys that mean the same on every screen: `Quit`, `Help`,
  and those of the workspaces, `Next`, `Prev`, `Places`, `AltPlaces` and
  `Functions`. The root model decides what they do.
- A workspace is a `Workspace`, and may be a `Typist` (keys are text now)
  and a `Modal` (it shows a form or a question, and keeps `tab`,
  `shift+tab` and the digits).
- `operation.go` has the messages between a workspace and the root model:
  `StartOperationMsg`, `CancelOperationMsg`, `LogLevelMsg`, `ProviderMsg`,
  `WorkDirMsg`, `ShownMsg`, each with the function that returns its
  command.
- `Table` (`table.go`) draws rows in columns with a head and a cursor. It
  keeps no state: the rows that are shown are the page the cursor is on. A
  column has a width, or shares what is left up to `Column.Max`. A cell is
  sanitized when it is drawn.
- `Theme.ValueLine` draws a name and its value on one line and cuts the
  start of a value that is too long, as `FitPath` does. `Theme.ValueLines`
  draws the whole value on as many lines as it needs: what the operator
  confirms or copies (a digest, a public key) is not cut. `Scroll` returns
  the window of a text. All of them sanitize.
- `Prompt` (`prompt.go`) is one line that a word is typed in, with the
  question over it. `enter` reports the text (`PromptMsg`), `esc` leaves
  (`PromptCancelledMsg`), each with the ID of the prompt. A command sends
  them, so one may arrive late: an owner that asks more than once gives
  each prompt an ID of its own and takes a message only when it has the ID
  of the prompt that is shown (`Prompt.ID`). It takes key presses only,
  through `Typed`, and at most 64 characters: a pasted text is not
  taken, so that a word is typed and not carried in. It does not
  know the word: the screen gives the text to the package that owns the
  rule and calls `Refuse` when that package says no, which empties the
  line and keeps the prompt open.

`Browser` (`browser.go`) lists a folder and picks a file or, with
`BrowserOptions.Folders`, the folder it is in.

- It is not a `Workspace`: a screen holds one, gives it the messages while
  it is open, and draws its view instead of its own. `PickedMsg` and
  `BrowserClosedMsg` carry the ID of the browser; a screen acts only on its
  own.
- The folder is read in a command (`listFolder`), never in `Update` or
  `View`. A listing has a sequence number: one of a folder that was left is
  dropped. While a folder is read, only `esc` acts, so a key typed ahead
  does not act on the folder that is being left.
- `BrowserOptions.Describe` says what an entry is and whether it can be
  picked (`FileInfo.Wanted`). An entry that can be picked has `*`; one that
  cannot, and is not a folder, is dimmed. Without `Describe` every file can
  be picked.
- At most 2000 entries of a folder are listed and the first 500 are looked
  at. Another one is looked at when enter is pressed on it.
- `enter` picks or opens, `right` opens, `left` or `backspace` goes to the
  parent with the cursor on the folder that was left, `/` types a filter on
  the names, `.` shows hidden files, `s` picks the folder (folder mode),
  `esc` closes.
- `g` opens the line a location is typed in (`startGo`, `updateGo`), a
  Bubbles text input. `enter` looks for the location in a command (`goTo`):
  a folder is listed, a file is shown in its folder with the cursor on it
  and is not picked, and a location that does not exist leaves the line
  open with a hint. `tab` completes in a command (`completePath`); a
  completion for a text that has changed since is dropped. `resolvePath`
  knows `~` and takes a relative location in the folder of the browser.
- The line takes no character that `Sanitize` would replace (`kit.Typed`),
  typed or pasted. `ctrl+v` of the text input is unbound: it would run a
  clipboard program of the system. Text is pasted through the terminal
  (`tea.PasteMsg`).
- Names, the title and summaries are sanitized; a row never exceeds the
  width.
- `BrowserOptions.Fixed` makes a browser that is a part of its screen:
  `esc` does not close it and is not in its keys. `Browser.Selected`
  returns the entry under the cursor, and nothing while a folder is read.
- `Viewer` shows a text in a window: `WithText` sanitizes it, makes four
  spaces of a tab and cuts a line that is longer than the window into
  several, so that nothing of it is lost; `WithSize` sets the window, and
  before it nothing is drawn. `/` types a search (no difference between
  capitals and small letters, at most 64 characters, pasted text is
  taken), `n` and `N` go to the next and the previous line with it. The
  last line of the window is the status: the result of a search, then the
  lines that are shown. `Typing` is true while the search is typed. It is
  a value: `Update` returns the changed copy.
- `Tree.View` draws nodes with their depth as branches, with the cursor on
  one and a window around it when there are more nodes than lines. A label
  is sanitized as one line and cut to the width. `Theme.Beside` puts two
  views next to each other with a line between them, each cut to its
  width.
- The active workspace is marked with brackets, not with color alone. A
  bar that does not fit shows the open workspace and, in turns, the next
  and the previous ones that fit (`window`), with `<` or `>` at an end
  that has more: the open workspace is always on the bar.
- `Workspace` is defined here, not in `tui`, so that a screen package does
  not import the root model.

### `internal/tui/form`

Forms from a declaration (`Spec`: pages of `Field`s). The only importer of
huh. Providers asks for the PINs with one, and Keys has two: the filter and
the new key.

- **Not a value.** huh changes a form in place, so a `Model` shares its
  fields and values with its copies. A screen keeps one and does not compare
  a copy from before an `Update` with one from after.
- A form has three stages: the pages of huh, the browser for a field, and
  the review page. `New` takes the size of the body; `View` takes none.
- **Kinds of a field.** `Text` and `Secret` are inputs of huh, `Choice` is
  its list, `File` and `Folder` are `pathField` (`path.go`), a field of
  huh written here: `enter` asks the form to open `kit.Browser`
  (`browseMsg`), and the pick becomes the value. A location is typed in the
  browser (`g`), not in the field.
- **Dependent options.** `Field.Options` gets the values of the form and is
  called by huh in a command, on another goroutine. So the values are in a
  locked `store` (`values.go`), given to huh through `accessor`, and the
  function gets a copy. huh calls it again when the number of changes of
  the other fields (`store.changes`) is another one.
- **What is typed.** A key or a paste passes `kit.Typed` before a field
  gets it, and the start value of a field too. `ctrl+v` reaches no field:
  the text input of Bubbles would run a program to read the clipboard of
  the system. Text is pasted by the terminal.
- **A secret** is drawn as `*` by the input and as `(set, not shown)` on
  the review page. `Spec.Redact` is given it when the review is confirmed,
  before `SubmittedMsg` leaves the form with the values. The fields of a
  `Model` have what was typed for as long as the `Model` is there: the
  receiver of `SubmittedMsg` or `CancelledMsg` drops a form that has a
  secret (`m.form = form.Model{}`), and its test shows it with
  `screentest.Holds`.
- **Validation.** `Field.Validate` runs when a field is left; huh does not
  leave a page with an error on it. `Spec.Validate`, which is the
  `Validate` of the request the form fills, runs when the last page is
  left. The text of an error is sanitized: it may quote a value.
- **Review page** (`review.go`): every value, a choice with the text its
  option had in the list, each file that is read with whether it is there,
  each file `Spec.Writes` names with whether it exists. The files are looked
  at by a command (`Model.check`, `reviewMsg` with a sequence number).
  `enter` confirms only when that has returned, nothing is missing and the
  values are valid; it sends `SubmittedMsg` once. `esc` builds the pages
  again with the values.
- `esc` on a page sends `CancelledMsg`. The workspace that shows the form
  takes both messages by the ID of the form.
- `Keys` are the keys of the field with the focus, as huh names them
  (`keyMap` in `theme.go` gives them the texts of the footer and takes the
  letters away from lists). `Typing` is true while an input has the focus.
- `styles` maps `kit.Theme` to huh: 16 colors, and with `--ascii` no
  character outside ASCII.
- A new size is drawn at once (`redrawMsg` after `tea.WindowSizeMsg`): huh
  draws a page when it is given a message, and would keep the old size
  until the next key.

### `internal/tui/screens/home`

Draws the files in use and, for each kind, the three files used last, from
`state.Store`. `Init` returns a command that looks at the remembered paths
with `os.Stat`; a path that is gone gets the mark `[missing]`. `View` reads
the store and does no file access.

- `selections` is the list of the files in use: the crypto configuration
  (a crypto or a token configuration), the CA configuration, the CSR profile
  folder, the ceremony plan, the output folder. Each entry says which kinds
  of `filekind` it accepts, or that it is a folder.
- `enter` opens the browser for the selection under the cursor, with the
  cursor on the file in use when it is in the folder. `x` clears the
  selection; the file stays in the list of the files used last. `o` browses
  a folder (`Model.Look`); there a configuration or a plan can be picked and
  becomes the selection of its kind (`lookKinds`).
- `Model.startDir` says where a browser starts. `Model.base` is the working
  folder of the run: the path the program was given, or the folder looked
  at last with `o`; Home shows it. The order is: the folder the browser of
  this selection was left in during this run (`Model.visited`), the working
  folder, the folder remembered for the selection, the folder of the file
  in use, the folder a browser was left in last (`Model.last`), the folder
  looked at in an earlier run. So with `xpkitui <folder>` every file is
  picked from that folder, whatever an earlier run remembered. None of the
  three is stored: the state file keeps the folder of each kind, as before.
- A pick changes the store and starts two commands: `save`, which writes
  the state file, and `check`. A state file that cannot be written is
  reported once (`Model.warned`); the pick holds for the run.
- Picking a file opens nothing: no provider is loaded and no file is
  parsed beyond what `filekind` reads to name it.
- When the working folder changes, Home tells every workspace
  (`kit.SetWorkDir`): the browsers of Providers and Keys start there too.
  Each change gets the next number in `Update` (`Model.told`), and the
  root model gives a folder with a lower number to no workspace.

### `internal/tui/screens/about`

Version, Go version and platform, the providers of the build, the settings,
the path of the state file.

- `Info.Providers` are the kinds of providers the program knows. The ones
  the build has are on one line; the ones it left out are on a line in the
  warning color, each with the reason (`build tag`, `no cgo`). The page is
  19 lines, the body of the smallest screen: the question of `f` takes the
  place of the sentence under the file.
- `l` takes the next of `Options.Levels` as the level of the log, `b`
  changes the setting of the borders, and `f`, after `y`, forgets the
  state. Each changes the model, the level of the run (`Options.SetLevel`)
  and the store in `Update`, when the key is pressed, so that two keys take
  effect in the order they were pressed. The command of a key only writes
  the store to the state file, which has the last state whatever order the
  commands run in, and tells the header (`kit.LogLevelMsg` with its number).
- Only the last save gives the notice (`savedMsg.seq`). A level that could
  not be saved is still in use for the run, and the notice says so.
- The borders are used from the next start: every workspace has the theme
  it was made with.
- `t` takes the next of `Options.Timeouts` as the timeout of a request to
  the network, and `p` opens a line for the address of the proxy (the
  workspace is a `kit.Typist` then; `enter` takes the address, `esc`
  leaves the setting as it was). `Options.CheckProxy` says whether an
  address is one: a refused address stays in the line with the reason in
  the footer, and is not stored. Both are stored in the state file and
  read by Inspect when it starts a request.
- `f` asks whether to delete the remembered state; only `y` deletes, every
  other key keeps. While the question is shown the workspace is a
  `kit.Modal`, so `tab` and a digit keep the state and do not leave. The
  settings go with the file; the level of the run stays.
- The workspace knows no level of `xlog`, no build tag and no rule of a
  proxy address: the names and the functions come from `internal/app`
  (`logLevels`, `setLevel`, `builtProviders`), which takes the timeouts
  and the check of a proxy from `ops` (`HTTPTimeouts`, `CheckProxy`).

### `internal/tui/screens/providers`

Opens and closes the provider session (`provider.Manager`) and shows what is
open. Four stages: the list, the browser, the confirmation of a module, the
form of the PINs.

- Nothing is opened at the start. The crypto configuration that was used
  last (`state.KindCrypto`) is shown, and `enter` reads it. `o` picks one
  in the browser, which marks crypto and token configurations; `m` is the
  provider that keeps keys in memory; `a` adds the configuration of another
  token to open with the first (`provider.Source.Additional`), for the run,
  and `x` removes the added ones.
- Opening is `Manager.Inspect`, then the questions, then `Manager.Open`.
  For each PKCS#11 module of the plan the workspace shows the path, the
  file it leads to, owner, mode, size and SHA-256, and warns when others
  may write the file; `y` confirms, `esc` or `n` ends the opening. A
  confirmation is kept for the run by path and digest (`Model.confirmed`),
  so a module is asked about again only when its file changed.
- A token that asks for a PIN gets a field in a form (`stagePIN`). The form
  gives the PIN to `Options.Redact` before the workspace gets the values
  (`form.Spec.Redact`), the PIN goes to `Manager.Open` in `Answers`, and
  the model keeps none: the form, whose fields have what was typed, is
  dropped when it reports that it was confirmed or left, and the map of
  the PINs is cleared when the providers were opened
  (`TestPINIsNotKept`). A wrong PIN is the error of that one attempt: the
  workspace is back at the list and tries nothing again.
- Every call that may wait is a `kit.Operation`: reading the configuration,
  opening, listing the tokens (`r`), closing (`d`). `esc` cancels it. The
  result has the number of its operation and a late one is dropped. A
  result with `shown` did not run to its end: what is open is not known,
  and the workspace keeps what it shows.
- After every change it tells the root model which provider is the default
  one (`kit.SetProvider` with a number), and the root model tells every
  workspace.
- The list of an open session has the providers with type, region and
  whether each lists keys, and for the one under the cursor its module and
  its tokens, the one in use marked.
- The state file gets the configuration that was picked and the folder of
  the browser. It never gets a PIN.
- Names of providers and tokens, paths and errors are sanitized. No PIN is
  in a view, a golden file, the log or the state file: the tests look.

### `internal/tui/screens/keys`

The keys of a token of the provider that is open. `keys.go` has the model
and `Update`, `forms.go` the two forms and what turns their values into
requests of `ops`, `view.go` the drawing. Seven stages: the list, the line
of the label prefix, the filter form, the description, the form of a new
key, its result, the question before a key is destroyed.

- The workspace decides nothing about a key. It fills a request of `ops`,
  starts it as a `kit.Operation` with the number of the operation, and
  draws the typed result. A late result is dropped; `esc` cancels.
- The keys are read when the workspace is shown (`kit.ShownMsg`) and a
  provider is open, not when a provider is opened: a listing can cost a
  request for every key. `kit.ProviderMsg` makes it forget what it shows.
- **Pages.** A page is `ops.DefaultPageSize` keys unless the filter says
  otherwise. `Model.marks` has the token of every page that was seen, so
  `b` goes back; `n` asks for the next while there is one. While an
  operation runs only `esc` acts: a key typed ahead is dropped.
- **Filter.** `/` types the start of the labels in a line under the table;
  `f` is the form with every filter of `hsm key list`: label, types, usage,
  states, tags, page size, and the token when the provider has several.
  `filterRequest` makes the request and its `Validate` is the validation of
  the form. The line over the table is `ListKeysRequest.Summary`.
- `s` shows the keys of the next provider when several are open.
- **Description.** `enter` describes the key under the cursor; `p` reads
  the public key and `t` the tags, each when it is asked for. The URI and
  the public key are drawn whole (`Theme.ValueLines`) and the page scrolls.
- **Generate** (`g`). The form has the label, the algorithm, the size (its
  options follow the algorithm, `ops.KeySizes`), the purpose, where the key
  is kept (the provider, or a file in plain), and the folder and name of
  the output file with whether it may be replaced. A key that no provider
  keeps needs the file (`ops.NeedsOutput`). The review page names the file
  that is written and whether it exists. The result shows the ID, the
  label, the URI, the public key and the file, and says in the warning
  color when a private key is in a file in plain. The algorithm, size and
  purpose are remembered as choices, and the folder as the output folder.
- **Destroy** (`d`). The workspace shows the key and asks for its label, or
  its ID when it has none. What was typed goes to
  `ops.DestroyKeyRequest.Confirm`: `ops` compares, not the workspace.
- While a line is typed the workspace is a `kit.Typist`; while a form is
  shown it is a `kit.Modal`.
- Labels, IDs, tags, the names of tokens and errors are sanitized where
  they are drawn; a test gives each a value with an escape sequence and a
  direction mark.

### `internal/tui/screens/certs`

A new key with its certificate request, the signature of a request by a
CA, and both in a row. `certs.go` has the model and `Update`, `forms.go`
the three forms and what turns their values into requests of `ops`,
`view.go` the drawing. Five stages: the list of the actions, the form of
one, the approval, why nothing was made, what was made.

- **Form, review, approval, result.** A form that is confirmed starts the
  operation that reads its files (`ops.ReviewCSR`, `ReviewRoot`,
  `ReviewSign`), which creates nothing. The approval page draws what it
  returned: what is signed, the key that signs, the files that are
  written, the warnings. For a certificate that is the subject and the
  names it gets, the policies of its profile, the addresses of the CA,
  and every extension it takes from its request or its profile that has
  no line of its own, with the content in hex
  (`Model.extensionLines`); for a new key, the token it is made on. Its
  last element is a `kit.Prompt`.
- **Only the word starts a signature.** `Model.approve` gives what was
  typed to `ops.Approve` and starts `CreateCSR`, `CreateRoot` or `SignCSR`
  with the approval it returns. It is the only function of the package
  that names them (`TestSignaturesStartInOnePlace` reads the source). The
  workspace has no rule about the word: without the approval of the
  request that is shown, the functions of `ops` return `ErrNotApproved`.
  A refusal leaves the prompt open; `esc` goes back to the form.
- **A word is for the review it was typed at.** Each review has a prompt
  with an ID of its own (`promptPrefix` and the number of the review), and
  `Model.asked` drops the message of any other prompt. The word of the
  first approval of Issue, confirmed with two enters, is sent twice; the
  second message may arrive when the signature waits for its word, and it
  approves nothing there. An `esc` that arrives late declines nothing.
- **Issue.** Signed by itself, it is `ReviewRoot` and `CreateRoot` with
  one approval. Signed by a CA, it is `ReviewCSR` and `CreateCSR`, then
  `ReviewSign` of the request file that was written and `SignCSR`, each
  with its own approval. The first review is `ops.ReviewIssue`, which
  knows both requests: no key is made for a certificate the CA cannot
  sign, or with files that are files of that CA. When the second
  approval is not given, or its review fails, the result page shows the
  request that exists and says that no certificate was signed.
- **Forms.** A file is picked in the browser, which marks the kinds that
  fit (`filekind`); the key of a CA is looked for next to its certificate.
  The certificate profile is a choice of the profiles of the CA
  configuration that is picked (`ops.Profiles`, read in the command of
  the form). A configuration that cannot be used says why in the place
  of the choice: the field needs a profile, so the form would not get to
  the review that says it. The key store is one of the providers that
  are open, or a file. The validation of a form is the `Validate` of the
  request it fills. The folder and the name of the output files are
  required.
- **What a form starts with.** The files that were used last, from the
  state: a request that was just created is the one Sign a request starts
  with, and a certificate that was just signed the CA of the next. A form
  that comes back after a failure or an approval that was not given has
  every value it had. One that is opened from the list keeps only what a
  CA has for every certificate, the three URLs and the choice of comments
  (`lasting`): the label of a key and the name of the files are asked for
  again.
- **A failure says no more than is known.** When the reading of the files
  fails, nothing exists, and the page says so. When an operation fails
  after its approval (`Model.approved`), the page shows its reason and
  does not say that nothing exists: `ops` puts into the reason what may
  be left, as the label of a key of a root that was not finished.
- An operation is a `kit.Operation` with the number of the operation; a
  late result is dropped, and `esc` cancels. While the key signs, a
  change of the providers changes nothing; while the files are read, what
  is read is dropped when it arrives (`Model.stale`); a review that waits
  for its approval is dropped at once, because it was made with other
  providers.
- The workspace is a `kit.Typist` while the word is typed and a
  `kit.Modal` while a form is shown. A review that is longer than the
  screen scrolls over the prompt, which stays.
- The workspace decides nothing about a certificate: every line it draws,
  the warnings as well, is a value `ops` returned. Subjects, names,
  labels, paths, warnings and errors are sanitized where they are drawn; a
  test gives every value of every page an escape sequence and a direction
  mark.

### `internal/tui/screens/inspect`

What `xpki-tool` does: look at a certificate or a chain, a request, a CRL
and an OCSP response, validate a chain, fetch a CRL, ask an OCSP responder,
save what was shown. It needs no provider.

- The stages: `stageBrowse` (the folder, a `kit.Browser` that is `Fixed`,
  and next to it the preview on a body of 100 columns or more),
  `stagePaste`, `stageView`, `stageForm`, `stageConfirm` (the question
  before a fetch) and `stageResult`.
- The folder is listed when the workspace is shown for the first time
  (`kit.ShownMsg`), not when the program starts: in the folder the run
  works in (`Options.Dir`, `kit.WorkDirMsg`), or the one a file was opened
  in last (`state.KindFolder`).
- A file is opened by `Runner.Inspect`, which tells what it is by its
  content. A key and a configuration are not opened; the reason is in the
  footer. The file and its folder are remembered (`state.KindCertificate`,
  `KindRequest`, `KindCRL`, `KindOCSP`, `KindFolder`).
- A text is pasted in `stagePaste` (`p`) or while the folder is shown, and
  is opened as a file is (`Model.pasted`): at most 1 MiB, with the line
  ends of a terminal (carriage returns) made line feeds. Nothing of it is
  remembered, it is written nowhere, and the model drops it with its
  view. A pasted key gives the reason in the footer and is in no field of
  the model.
- The preview reads the file under the cursor in a command of its own
  (`Model.previewed`, `previewMsg` with a sequence number and the path): at
  most `filekind.MaxRead` of it, the first 200 lines of its text. A key is
  not read for it.
- Reading a file is a command with a sequence number (`openedMsg`): `esc`
  leaves it, and its result is dropped when it arrives. `ValidateCert`,
  `FetchCRL` and `FetchOCSP` may wait for the network: each is a
  `kit.Operation` (`Model.start`), `esc` gives `kit.CancelOperation`, and
  no other key acts while one runs.
- **No request without the operator.** `c` and `o` show the addresses
  (`FetchCRLRequest.Targets`, `FetchOCSPRequest.Targets`), the proxy and
  the timeout of About (`Model.network`), and ask nothing before `enter`.
  The form of Validate has the two choices that make a request, both off
  at first, and its review page repeats them.
- A view is a head (what it is, the file), the state in one sentence
  (`Model.state`: what was verified and what was not, with a mood that
  only repeats the words), the tree of a file of several certificates
  (`CertInfoResult.Tree`, at most five lines around the cursor), and the
  text in a `kit.Viewer`. `left` and `right` move in the tree; the cursor
  starts on the first certificate of the file, under its issuers.
- A result (`outcome` and the text of `report.go`) names what came of the
  operation in its title, then rows of names and values, then the text of
  what was fetched. `s` saves the documents of a result or of a view
  (`Runner.Save`) through a form with the folder, the name when there is
  one document that has no name of its own, and whether a file that exists
  is replaced.
- Everything that comes from a file, a certificate, a server or the state
  file is sanitized where it is drawn: the viewer and the tree do it, and
  a value that is one line (`row`, the values of the question before a
  fetch, the state) goes through `kit.SanitizeLine`, so that a line feed
  in a subject does not make a row.
- The workspace decides nothing about PKI: the kind of an input, the tree,
  the issuer, what is verified, the names of the files and the addresses
  come from `ops`.

### `internal/state`

`Store` is safe for use from several goroutines and is always usable:
`Load` returns an empty store together with the error when the file cannot
be read.

- Location: `xpkitui/state.yaml` under `os.UserConfigDir()`.
- The file is YAML, version 1, decoded strictly: an unknown field, kind or
  choice is an error. There is no field for free text, so a PIN or the
  content of a file cannot be stored.
- `Select` makes a file the one in use of its kind and also remembers it as
  used; `Use` only remembers. `Recent` returns at most `MaxRecent` (10)
  paths, the most recent first.
- `Save` writes a temporary file in the same directory and renames it. The
  directory is created with mode `0700`, the file has mode `0600`. A store
  with an empty path saves nothing.
- `Save` of a store that remembers nothing deletes the file and writes
  none. So the file is what the store has, whatever order two saves run in:
  a save that was started before Forget does not bring the state back.
- `Clear` empties the store in memory; `Forget` is `Clear` and the removal
  of the file. A screen clears in `Update` and saves in a command.
- `screens/home` calls `Save` after a pick, after a selection was cleared
  and when a browser is closed (the folder it was in is remembered).

### `internal/filekind`

`Describe(path)` returns the kind of a file or folder and one line about
it: token, crypto or CA configuration, CSR profile, ceremony plan,
certificate or chain, request, CRL, OCSP response, key reference, plain
private key, session directory.

- It decides by content. The name and the extension are not looked at.
- It opens regular files only: a pipe, device or socket is not opened, and
  an empty file is not read (some files of `/proc` never end).
- It reads at most `MaxRead` (1 MiB). A larger file is recognized by its
  beginning and not parsed.
- A YAML or JSON file is recognized by its top-level keys, compared
  without case: the JSON form of a token configuration has `Manufacturer`.
  PEM is recognized only at the start of a line, so PEM text inside a JSON
  value is not a certificate. DER is tried as certificate, request, CRL and
  OCSP response.
- A summary never has a PIN, a private key or the URI of a key in it. It
  has text of the file in it and is sanitized where it is drawn.
- It recognizes and does not validate. A package that uses a file parses
  it again, strictly.

### `internal/provider`

Owns the `*cryptoprov.Crypto` of the program. No Bubble Tea.

- Opening is two calls with the operator between them. `Manager.Inspect`
  reads the configuration that was picked (`Source`: a crypto
  configuration, or a token configuration and more of them) and returns a
  `Plan`: the token configurations with the type of each provider, the file
  of every PKCS#11 module with owner, mode and SHA-256 (`Module`), and
  which token asks for a PIN. It loads no provider and no module.
  `Manager.Open` loads the plan with the `Answers` of the operator.
- A PKCS#11 module is loaded only when `Answers.Modules` has its digest,
  and only while the file still has it (`ErrModuleNotConfirmed`,
  `ErrModuleChanged`). A module path that is not absolute is refused
  (`ErrModulePath`): the loader of the system would search for the file.
- A token is logged in to once for each call of `Open`. A wrong PIN is the
  error of that call, `Open` closes what it had loaded, and nothing is
  tried again.
- A PIN, typed or read from a configuration or the file it names, is given
  to `Options.Redact` before a provider gets it. It is in no `Plan`, `Info`
  or error of the package: `TestPlanShowsNoPIN` formats them and looks.
- A provider is loaded with the exported loader of its type
  (`crypto11.LoadProvider`, `awskmscrypto.KmsLoader`,
  `gcpkmscrypto.KmsLoader`, `inmemcrypto.Loader`) and not through the
  registry of `cryptoprov`: the configuration can be given a typed PIN
  (`pinned`), and nothing is registered for the process.
- One session is open at a time. `Open` closes the one before it first,
  also when it then fails. `Session.Close` closes every provider that can
  be closed, the last loaded first, and waits for a call that still runs.
- `Manager.Provider(ref)` finds a provider of the open session; the zero
  `Ref` is the default one. Without a session the error is `ErrNoSession`.
  `ops.Runner` works through it.
- `Built()` says which kinds of providers the build has, and why one is
  left out: the tag of `xpki` (`ExcludedByTag`) or no cgo
  (`ExcludedNoCGO`). `xpki` does not tell, so the files `built_*.go` repeat
  its build constraints, one constant in each. `TestBuilt` holds in every
  build: the loader of a provider that is said to be left out fails with
  `cryptoprov.ErrProviderExcluded`. A test for each kind of build says what
  that build leaves out (`built_full_test.go`, `built_reduced_test.go`,
  `built_nocgo_test.go`).

### `internal/provider/providertest`

Imported by tests only. `HSM` stands for a PKCS#11 module: tokens, a PIN,
keys in memory, and no module to load. A test gives `HSM.Loaders()` to
`provider.Options.Loaders` and a file of its own as the module
(`WriteModule`, `WriteConfig`), so the confirmation of a module and the PIN
are tested without SoftHSM.

- `HSM.Logins()` counts the calls of the loader: the test of a wrong PIN
  expects one. `ErrPIN` is what a token answers to a wrong PIN.
- A `Token` gives the URI of a key and not the key, as a token does and the
  in-memory provider of `xpki` does not. The URI has what the URI of a
  PKCS#11 provider has (manufacturer, model, serial, token, ID,
  `type=private`), so `cryptoprov.ParsePrivateKeyURI` takes it.
- The keys of every token of one `HSM` are in one store.

### `internal/ops`

One typed operation for each command of `hsm-tool hsm key` and
`hsm-tool csr`. No Bubble Tea.

- Every operation is a request whose `Validate` needs no provider (a form
  calls it), a method of `Runner` with a context, and a typed result. The
  errors have a cause `errors.Is` finds.
- A `Runner` has no state. It gets a provider from `Providers`, which
  `provider.Manager` is, for every call, and the token of a request from
  the list of the provider (`TokenRef`, `ErrTokenNotFound`).
- `ListKeys` returns one page. A provider can answer with a page that has
  no key and a token for the next one (`crypto11` filters after its
  search): `ListKeys` goes on to the first page that has a key, so a page
  is empty only when the listing has ended. A provider that returns the
  token it was asked with is an error and not an endless loop.
- A listing shows `KeyTypes` (RSA, ECDSA, ML-DSA) in the states enabled and
  disabled, unless the request says otherwise.
- `DestroyKey` reads the key first and destroys it only when
  `DestroyKeyRequest.Confirm` is its label, or its ID when it has no label
  (`Confirmation`). Otherwise the error is `ErrNotConfirmed` and nothing is
  destroyed. A screen does not compare.
- `GenerateKey` makes the key in the provider, or in memory with `Plain`.
  A result has no private key. A key that no provider keeps (in plain, or
  of the in-memory provider) goes to the output file with mode 0600
  (`writeSecret`) and nowhere else, so such a request needs the file
  (`ErrOutputRequired`); `NeedsOutput` tells a form. A file that exists is
  not replaced without `Force` (`ErrOutputExists`), and that is checked
  before the key is made.
- `KeyLabel` replaces a trailing `*` of a label by a time stamp and a
  random part, as `hsm-tool` does. `KeySizes` has the sizes of an
  algorithm, the usual one first.
- **A key signs in three calls** (`approval.go`, `inputs.go`, `certs.go`,
  `sign.go`). `ReviewCSR`, `ReviewRoot` and `ReviewSign` read the files of
  a request and create nothing. A review has what the operator approves
  and the request as it will run: the label the key gets is decided, so
  are the provider and the token it is made on, and `Inputs` has the
  SHA-256 of every file that was read.
  `Approve(request, word)` returns the `Approval` of that request when the
  word is `ApprovalWord`, whatever its case. `CreateCSR`, `CreateRoot` and
  `SignCSR` take the approval. They work on a copy of the request
  (`clone`), so that the caller cannot change it meanwhile: they validate,
  then spend the approval, then read the files, then try the output folder
  (`probe`), then act.
- An `Approval` has the digest of its request (`Digest`: SHA-256 of the
  name of the operation and the request as JSON) and is used once. The
  zero value, the approval of another request, and one that was used give
  `ErrNotApproved` before a provider is touched. A call that is refused
  does not use the approval up. A request with text that is not UTF-8 is
  not valid and has no digest (`checkText`): JSON writes every such byte
  the same way, so two requests would have one digest.
- A file that is read at the signature must have the digest of the review
  (`inputs.read`: `ErrInputChanged`), and a request without digests was
  not reviewed (`ErrNotReviewed`). A file is a regular file of at most 1
  MiB, looked at again when it is open, and read into one buffer
  (`readInput`): the content of a key file is cleared after use.
- **A CA configuration is its file and nothing else** (`inputs.config`),
  so that the digest of the file stands for it. The library loads it from
  the path and would complete it from other places; `ops` refuses a path
  the library would change (a variable or a `~`) and a configuration with
  a value from a file or a store of secrets (`outside`: `file://`,
  `secret://`, also behind a variable). A variable of the environment in a
  value is replaced, as the library does. The file is read before and
  after the library loads it and taken only when it was the same both
  times; a file that is changed and changed back in between is not
  noticed, since the library has no call that takes the content. A file
  the library fails on with a panic is an error (`loadConfig`), and so is
  a profile that is empty.
- **A review describes; it does not sign.** It says what the library
  makes of a profile and a request and refuses what it could not describe
  rightly:
  - `signPlan.taken` works out the subject and the names by the fields
    the profile takes (`allowed_fields`; all of them when it does not
    say), the names of the signature in place of those of the request
    (`csr.ApplySAN`, as `csr sign --san`), no name for a CA, and the
    addresses of the CA the certificate gets (none of OCSP and CRL for an
    OCSP responder that is not checked itself).
  - `requestNames` checks the names that are taken from the request as
    the library does when it signs (`csr.SAN.Validate`): a name the
    request has twice is shown once, as the certificate has it, and a
    request with a name that is not valid is refused at the review,
    whatever names the certificate gets in the end.
  - `requestExtensions` lists the extensions of the request the
    certificate takes: never the ones the library makes itself
    (`neverTaken`), only the ones the profile allows, and not one the
    certificate has from the profile or from the CA. A request with an
    extension the profile does not allow is refused at the review: the
    library refuses it when it signs, which for a root is after the key
    was made.
  - `signingProfile` refuses a profile that sets, as bytes, an extension
    the review describes in words (`replacing`: the usages, the
    constraints of a CA, the key identifiers, the names, the addresses of
    the CA). Another extension of the profile is listed with its content
    (`Extension`, `ProfileInfo.Extensions`), and so are its policies.
    `Profiles`, the list for a form, does not refuse.
  - The tests sign with such profiles and compare every certificate with
    its review (`agrees` in `review_test.go`). The facts about the library
    are those of `xpki` v2.1.338, read on 2026-12-09.
  - Not checked: a rule of a profile about what it signs (the key
    algorithms, the patterns of names). The library refuses such a
    signature after the approval. Nothing is signed then; for a root the
    key exists, and the error names its label.
- **A new key** (`planKey`). The certificate request is made once at the
  review with a key that is made for it and thrown away (`tryRequest`):
  the review shows the subject, the names and the extensions of that
  request, and a CSR profile the library refuses is found before the key
  exists. The review puts the provider it found and the serial number of
  the token that provider is logged in to into the request
  (`Provider`, `Token`); the operation makes the key there, and fails
  with `ErrTokenNotFound` when the provider is logged in to another
  token and with `ErrNotReviewed` when the request does not name the
  provider.
- `CreateCSR` makes the key, writes `<output>.key`, signs the request with
  the key and writes `<output>.csr`. `CreateRoot` calls
  `authority.NewRoot`, which makes the key and signs its request and its
  certificate, and writes `.key`, `.pem` and `.csr`; the profile must be
  one of a CA, which is checked before the key is made. `SignCSR` writes
  `<output>.pem`. A key file has the URI of a key a provider keeps, or the
  key itself in plain, with mode 0600; the others have 0644. A file that
  exists is not replaced without `Force`, which is checked at the review
  and again before anything is made, and a file is made and removed in
  the output folder before a key is made or a certificate signed
  (`probe`).
- **A file that is read is never written** (`keepSources`:
  `ErrOutputIsInput`), whatever `Force` says: not the CSR profile or the
  CA configuration by the files of a new key, and not the certificate of
  the CA, its key, its configuration or the request by the certificate
  that is signed. Two paths are one file when they are the same or lead
  to the same file (`sameFile`). It is checked at the review and in the
  operation. `ReviewIssue` checks it across the two operations of Issue,
  where `CreateCSR` alone would not know the CA: the key of the request
  is not written over the key of its CA.
- Once a key exists, every file is written that can be: a
  failure of one does not keep the others back. The result comes with the
  error, which names what was not written (`errors.Join`), so that the
  caller can say what exists. A key that no provider keeps exists only as
  its file: when that file cannot be written, nothing else is written,
  and there is no result.
- `SignCSR` finds the key of the CA from its file (`issuerKey`): a key in
  PEM, or a `pkcs11:` URI, whose provider is the one of the session with
  its manufacturer and model. The library resolves a URI by those two
  only; `ops` also requires that the token the provider is logged in to
  has the serial of the URI (`ErrTokenNotFound`), and that the key is the
  one of the certificate of the CA (`ErrKeyMismatch`; a key that cannot be
  compared is not taken for it). An error about a key file does not quote
  the file, nor does it pass on an error of the library that does.
- A review warns (`Warnings`) about a key of a CA that is or will be in a
  file in plain, a signing certificate that is not one of a CA, that is
  not valid now, or that allows no CA below it for a CA profile.
  `ops.Warnings` says the same about what was made. The validity of a
  review is an estimate with the clock of the `Runner`; the library dates
  the certificate with the clock of the machine.
- `ReviewIssue` is `ReviewCSR` for a certificate that is issued in a row.
  It also checks what `ReviewSign` checks but the request, which does not
  exist yet (`checkIssuer`), and that the signature signs the request
  that is written. `Profiles` lists the profiles of a CA configuration
  for a form.
- **The operations of `xpki-tool`** need no provider and no approval:
  nothing is signed.
  - `CSRInfo`, `CertInfo`, `CRLInfo` and `OCSPInfo` take an `Input` (a
    path or a pasted text) and return the parsed object with its text,
    which is what `x/print` gives for it. An input is read once: at most
    64 MiB (`maxInspect`, the largest CRL the library fetches), or
    `InspectRequest.Limit`, which a preview sets (`ErrTooLarge`).
    `Inspect` tells the kind with `filekind` and calls the one for it;
    anything else is `ErrNotInspected`, and the error of a key says its
    kind and nothing of its content.
  - `CertInfo` filters as `cert info` does (`NoExpired`, `NotAfter`, with
    the clock of the `Runner`), says of each certificate whether it has
    expired, is not valid yet or is signed by itself, and orders the
    certificates as a tree (`Tree`: every certificate without an issuer in
    the list, each followed by what it issued). The issuer of a certificate
    has its issuer name and the key that signed it (`issuerIndex`,
    `signedBy`): a certificate with the name and another key is not the
    issuer; the name alone decides only for a signature the standard
    library cannot check, or refuses as too weak. A SHA-1 signature is
    checked: the tree says who signed, not what is trusted. A certificate
    is signed by itself (`selfSigned`) when its issuer name is its subject
    name and its own key made the signature: one with the two names and
    the signature of another key, as after a key rollover, has an issuer
    like any other, in the tree, in a fetch and in the revocation checks.
    `Document` is what `--out` writes.
  - `OCSPInfo` verifies the response with the issuer of the request:
    `Verified`, or `Problem` with the reason. Without an issuer nothing is
    said to be verified.
  - `ValidateCert` builds the chain with the bundler of `certutil`, to the
    roots of a file or, without one, of the system. `WithAIA` lets it
    fetch a certificate of a CA, `Revocation` asks the OCSP responder and
    the CRL of every certificate that names one; without them it makes no
    request (`Online`). A chain that is not verified is `ErrNotVerified`.
    A check that could not be made has its error and the status unknown,
    whatever the library returned with the error (`statusName`).
  - `FetchCRL` and `FetchOCSP` ask the addresses of the certificate and no
    other. `Targets` returns them without a request, for the question a
    screen asks first. A CRL is checked against the issuer among the
    certificates of the request (`issuerOf`, by name and signature, as in
    the tree): one of another issuer, or with another signature, has
    `Problem`; without the issuer `Issuer` is empty and nothing is said. The documents are named as `xpki-tool` names them.
  - Every request goes through `httpClient`: the context of the operation,
    the timeout (`DefaultHTTPTimeout` when none), the proxy of the request
    or of the environment. An address that is not of HTTP or HTTPS is not
    asked (`checkFetchURL`), and a redirect is followed only on the host
    that was asked (`sameHost`): the operator has seen the address, not
    where its server sends the program. `ParseProxy` refuses an address
    with a password (`ErrProxyPassword`).
  - `Save` writes documents with mode 0644, and keeps a file that is
    there unless `Force` (`ErrOutputExists`). A name is one file name and
    no path (`CheckFileName`).
- `commands.go` says where every command, flag and argument of `hsm-tool`
  and `xpki-tool` is in the program (`HSMTool` and `XPKITool`, and
  `HSMToolCommands` and `XPKIToolCommands`, which name the operations of a
  command). `Pending` and `PendingXPKITool` are empty: every command has
  its operations. `parity_test.go` compares the tables with the `kong`
  models of the tools: a flag `xpki` adds fails the test until it has a
  place. It is the only file that imports `xpki/v2/cmd/...`.

### `internal/pkitest`

Imported by tests only (`ops`, the Inspect workspace).

- `New` makes a root, a CA and a certificate for a server with `testca`,
  and an `httptest` server on the loopback whose address is in the
  certificate: it gives the CRL of the CA, answers OCSP requests and gives
  the certificate of the CA (`CRLPath`, `OCSPPath`, `AIAPath`).
- A test changes what the server says while it runs, through atomic
  values: `Revoked` (a serial number), `CRLSigner` (who signs the CRL);
  `Requests` and `Asked` count what was asked. `Hold` makes the server
  wait, for a test of a timeout or a cancellation, and returns the
  function that lets it go on.
- The names are constants (`RootName`, `CAName`, `LeafName`), so that a
  golden file has them.

### `internal/logcapture`

What the libraries report while the program runs. No Bubble Tea.

- `Capture` is the `io.Writer` of the JSON formatter of `xlog`. For each
  line it replaces the registered secrets (`Redactor`), writes the line to
  the file it was given, parses it into an `Entry` and keeps the last
  `DefaultLines` (2000) in memory. A piece of a line waits for its end.
- A whole line is redacted before it is stored, however long it is, and
  stored in pieces of at most 1 MiB. A line without an end is stored in
  pieces of that length while it arrives. A piece is stored when as many
  bytes after it have arrived as a secret can reach (`Redactor.hold`, one
  less than the longest form), and as many of its last bytes stay in
  `Capture.partial`, counted by `Capture.stored`: a secret that lies
  across the place is found from both sides, and its part in each piece
  is replaced (`Redactor.redact`). So no piece has a part of a secret,
  wherever the line is cut and however the secrets overlap; a secret
  across a cut leaves a mark in both pieces.
- `Write` never fails: a log file that cannot be written does not stop what
  is logged. `Err` has the reason, and the lines stay in memory.
- `Next(ctx, after)` waits for lines after a sequence number; `Since` does
  not wait. A screen calls `Next` in a command. Sequence numbers start at 1
  and have no gaps, so a reader sees when lines were dropped from memory.
- `Entry` has the time, level letter, package, function and message of a
  record of `xlog`, and the other fields sorted by key. A line that is not
  such a record is its own message.
- `Redactor.Add` registers a secret; `Redact` replaces it by `<redacted>`,
  as it is and as a JSON encoder writes it. Every byte that is a part of
  a secret is taken out (`Redactor.cover`): secrets that overlap, or one
  that overlaps itself, are replaced together by one mark, and no half of
  one stays. A secret shorter than `MinSecret` (4) is refused: it could
  not be told from ordinary text. Whoever reads a PIN registers it before
  the provider gets it (M2).
- `OpenRun(base, now, pid)` creates `<base>/<UTC time>-<pid>` with mode
  0700 and `xpki.log`, `stdout.log`, `stderr.log` with mode 0600.
  `DefaultBase` is `xpkitui/logs` in `os.UserCacheDir()`. `Prune` keeps the
  directories of the last `KeepRuns` (10) runs and removes nothing that
  does not have the name of a run.
- `Redirect(fd, file)` points a file descriptor at a file with `dup` and
  returns the function that undoes it (`redirect_unix.go`; Linux and macOS).
  What is written to the descriptor reaches the file at once, from Go or
  from C, and is there after a crash. It does not pass the `Redactor`: the
  files of the streams are scanned for registered secrets before a ceremony
  session is sealed (PLAN.md, M5.3).

### `internal/tui/screens/logs`

The Logs workspace over a `Source`, which `logcapture.Capture` is.

- `Init` and every delivery start `wait`: a command that calls
  `Source.Next` and returns the lines as a message. After a delivery it
  lets 50 ms pass first, so that fast logging arrives in batches. Lines
  that were delivered already are dropped by their sequence number.
- The model keeps the last 2000 lines. `View` reads nothing.
- The cursor follows the newest line until it is moved; `end` follows
  again. `l` cycles the level: all, info and above, warnings and errors,
  errors. A line without a level is always shown.
- A row has the time of day, the level letter, the package, the message
  and the fields, with `status`, `reason` and `err` first. `enter` shows
  the whole record, wrapped.
- Every part of a line goes through `kit.SanitizeLine`. A time or a level
  that is not what `xlog` writes is not shown.
- Not there yet: search, and the log pane under other workspaces
  (`ctrl+l`).

### `internal/tuitest`

Imported by tests only.

- `Drive` is the program loop without a terminal: it gives a message to
  the model, runs the commands that come back (`Run`), and gives their
  messages back, until nothing is left. Then it gives the next of its
  messages: a key is typed when the one before has had its effect, as a
  person types. A command that does not return in 50 ms is taken for a
  timer and dropped. `tea.Quit` ends the drive. 500 steps without rest fail
  the test.
- `Run` takes `tea.Batch` and `tea.Sequence` apart. The message of
  `tea.Sequence` has an unexported type and is found by reflection; an
  update of Bubble Tea that changes it shows in `TestDrive`.
- `Golden` compares `Plain(view)` with `testdata/<name>.golden`. The
  `-update` flag exists only in test binaries that import this package.

### `internal/tui/screentest`

Imported by tests of workspaces only.

- `Drive` gives messages to one workspace as the root model does, without
  the root model. It differs from `tuitest.Drive` in one thing: an
  operation (`kit.StartOperation`) runs to its end before the next message
  is given, however long it takes. A test that generates a key waits for
  the key and not for a timeout.
- It returns the messages that are for the root model: notices, the level
  of the log, the provider, the working folder, a request to cancel.
  `kit.ProviderMsg` and `kit.WorkDirMsg` are given to the workspace too, as
  the root model gives them to every workspace. `Notices` and `Provider`
  read the returned messages.
- `Holds(v, secret, skip...)` returns the paths of the texts in a value
  that contain a secret, through pointers, interfaces, unexported fields,
  slices and maps. A test of a workspace that is given a PIN shows with it
  that the model does not keep the PIN. It does not see what a function
  has captured; `skip` are the pointers it does not follow, such as the
  manager, whose token has to know its PIN.

### `internal/version`, `internal/testenv`

Taken from `xpki`. `version.Current()` returns the version linked in by
`make build`, or what the Go build recorded.

`testenv` gates a test on an external fixture. `RequireSoftHSM` returns the
token configuration of `make hsmconfig` (`~/.xpki/softhsm_unittest.json`)
and points SoftHSM at the `softhsm2.conf` of the fixture; `RequireTCP` asks
for a local-kms container of `make start-local-kms` (ports 14555 and
14556). Without the fixture the test is skipped, or fails when
`XPKI_INTEGRATION=required`, as in CI. The gated tests are in
`internal/provider` (`provider_pkcs11_test.go`, `provider_aws_test.go`),
`internal/ops` (`ops_pkcs11_test.go`) and `internal/tui/screens/keys`
(`keys_pkcs11_test.go`). A file that needs a provider has the build
constraint of that provider, so it is not in a build that leaves the
provider out. A gated test that creates keys on the token of the fixture,
which other tests and `xpki` share, gives them a label of its run and
destroys them at its end.

## Tests

| What                             | Where                                                                                     | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| -------------------------------- | ----------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| State file                       | `internal/state/state_test.go`                                                            | Round trip in a temporary directory, strict decoding                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Frame, sanitizer                 | `internal/tui/kit/*_test.go`                                                              | Exact sizes, table of hostile inputs, `FuzzSanitize`; the bar of nine workspaces at 80 columns for each open one (`tabs_80.golden`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| File browser                     | `internal/tui/kit/browser_test.go`                                                        | A temporary folder; hostile names; 2000 entries                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Viewer, tree, panes              | `internal/tui/kit/viewer_test.go`                                                         | Scrolling, lines longer than the window, the search, hostile text; golden file of a tree                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| File kinds                       | `internal/filekind/*_test.go`                                                             | Objects made with `crypto/x509`; a pipe; a large file                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Picking and saving               | `internal/tui/screens/home/pick_test.go`                                                  | Keys through the browser to the state file on disk                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Root model                       | `internal/tui/model_test.go`                                                              | Fake workspaces, golden files at 80x24 and 120x40; every key of the workspaces, with a workspace that keeps them; a provider, a level and a working folder that arrive late                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Forms                            | `internal/tui/form/form_test.go`                                                          | A model around a form that keeps what it reports; one key per drive, because huh moves between fields with commands; a form under the root model is in `internal/tui/model_test.go`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Workspaces                       | `internal/tui/screens/*/*_test.go`                                                        | Golden files, hostile and long paths                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Providers workspace              | `internal/tui/screens/providers/providers_test.go`                                        | `screentest.Drive` over a `provider.Manager` with the token of `providertest`: the module confirmation, a PIN that is in no view, golden file, log or state file, and in no field of the model after the form (`screentest.Holds`); a wrong PIN that is tried once                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Keys workspace                   | `internal/tui/screens/keys/*_test.go`                                                     | The same; a key of each algorithm made, described and destroyed in the in-memory provider through the form; pages and filters; hostile labels and tags. `keys_pkcs11_test.go` does it on SoftHSM (gated)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Certificates workspace           | `internal/tui/screens/certs/certs_test.go`, `forms_test.go`                               | The same over the in-memory provider and the token of `providertest`: golden files of every page; a hierarchy made through the forms and checked with `crypto/x509`; everything but the word at each approval, after which no key and no file is there; the source of the package, in which only `approve` names a function that signs; a file that changes between the review and the approval; an operation the root model does not start; a change of the providers at each moment; the word of one approval that arrives at the next one; Issue with the name of its CA for its files; every value of every page with hostile text; the lines only some reviews have (extensions, policies, addresses of the CA); a small screen; the requests the values of a form become, and what a form refuses                                                                                                                                                                                                                                                                                                   |
| Inspect workspace                | `internal/tui/screens/inspect/inspect_test.go`, `fetch_test.go`                           | `screentest.Drive` over a folder with a file of every kind and the server of `pkitest`: golden files of the pages at 78x19, 118x35 and a wide body; pasted text, with the line ends of a terminal; a key that is not shown; the filter, the tree, the issuer of a response; Validate with and without requests; the addresses shown before a fetch, and the count of the requests the server got; cancellation and late results; what is saved; a certificate and a file name with escape sequences on every page. A read that prints every extension is waited for (`read`, `again`): the driver would take it for a timer under the race detector                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Provider session                 | `internal/provider/provider_test.go`                                                      | The in-memory provider and the token of `providertest`; the gated files open SoftHSM and local-kms                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Operations                       | `internal/ops/ops_test.go`, `certs_test.go`, `review_test.go`, `inputs_test.go`           | Table tests on the in-memory provider and a provider that answers in pages; `ops_pkcs11_test.go` on SoftHSM (gated). `certs_test.go`: the approval (missing, of another request, used twice); the development hierarchy of `trustyca` from the files in `testdata/trustyca`, the root with `CreateRoot`; a file that changes after the review; the key of a CA in a token with another serial. `review_test.go`: certificates signed with profiles that take, add and leave out what a request has, each compared with its review (`agrees`); a request and a root the library would refuse, refused before a key is made; a session that changes between a review and its operation; a file that cannot be written when the key exists; text that is not UTF-8; requests of another program with a name twice and with a name that is not valid, the second also given to the library; output files that are input files, by name and by a link. `inputs_test.go`: a CA configuration with a value from another file, which is never read; a path the library would change; a file the library panics on |
| Parity with `hsm-tool`           | `internal/ops/parity_test.go`                                                             | The `kong` model of the tool against `ops.HSMTool`; a copy of the command line with other flags has to give the differences                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Parity with `xpki-tool`          | `internal/ops/parity_test.go`                                                             | The same for `ops.XPKITool` (`TestXPKIToolParity`, `TestXPKIToolRoot`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Inspect operations               | `internal/ops/inspect_test.go`, `fetch_test.go`, `validate_test.go`, `selfissued_test.go` | The text of a view against `x/print`; the filters with a fixed clock; a key that is refused without its content; the server of `pkitest` for CRL, OCSP and AIA: a revoked certificate, a CRL of another signer and of another issuer, a redirect to another host, a proxy, a timeout and a cancelled context; a certificate of a key rollover (its own name as the issuer, the signature of another key) in the tree, a fetch and the revocation checks; a SHA-1 signature in the tree; the status of a check that failed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Providers of the build           | `internal/provider/built*_test.go`                                                        | `Built()` against the loaders, in the full build and in each reduced one (`make test-tags`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Whole program                    | `internal/app/app_test.go`, `logs_test.go`                                                | `run` on a terminal that is a buffer; `operator` types a key when the screen shows what a person waits for. The keys of the workspaces are given as the bytes a terminal sends                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Log capture                      | `internal/logcapture/*_test.go`                                                           | The real JSON formatter of `xlog`; a child process that writes to file descriptor 2; a secret across the limit of a line, in one write and in two; secrets that overlap, and a line that is nothing but secrets, of which only marks are stored                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Streams of the program           | `internal/app/logs_unix_test.go`                                                          | The test binary runs again as a child with `redirect`; the parent reads its streams and files. One child panics in the screen: the terminal is restored and the trace is in `stderr.log`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| The built binary and `--version` | `internal/version/cli_test.go`                                                            | Builds `cmd/xpkitui`; skipped with `-short`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

## Build and CI

`Makefile` includes `.project/gomod-project.mk`, which has `test`, `lint`,
`covtest`, `fmt`. The `Makefile` adds `tools`, `build`, `version`,
`check-imports`, `hsmconfig`, `start-local-kms` and `test-tags`. A plain
`make` prints the help.

- `make hsmconfig` copies SoftHSM with the post-quantum algorithms out of
  the image of the `softhsm` service of `docker-compose.yml` into
  `~/.xpki/softhsm2pqc`, creates a token and writes its configuration to
  `~/.xpki/softhsm_unittest.json`. The token that was there is erased.
  `make start-local-kms` starts the two local-kms containers. The scripts
  and the locations are those of `xpki`, so one fixture serves the tests of
  both repositories.
- `make test-tags` vets and tests every package with each of
  `xpki_without_aws`, `xpki_without_gcp` and `xpki_without_pkcs11`, with
  the three together, and with `CGO_ENABLED=0`. It clears
  `XPKI_INTEGRATION` and needs no fixture.
- `make build` writes the SHA-256 of the binary to `build_log.txt`.

CI is `.github/workflows/unittest.yml`: `make lint`,
`make vars generate build hsmconfig start-local-kms`, `make covtest` with
`XPKI_INTEGRATION=required`, `make test-tags`, `git diff --exit-code`, and
a total coverage above `MIN_TESTCOV` (50). `cmd/xpkitui/main.go` is left out
of the coverage total (`COVERAGE_EXCLUSIONS`). `settag.yml` tags a version
that is given by hand: the tag is checked as a name before it is used and
reaches the shell only through the environment.
