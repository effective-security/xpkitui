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

| Path                                                                        | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Imports Bubble Tea |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `cmd/xpkitui/`                                                              | `main`: calls `app.Main`, exits with its code                                                                                                                                                                                                                                                                                                                                                                                                                                                           | no                 |
| `internal/app/`                                                             | Command line, state, core file limit, terminal, the program                                                                                                                                                                                                                                                                                                                                                                                                                                             | yes                |
| `internal/tui/`                                                             | Root model: frame, workspace bar, global keys, routing                                                                                                                                                                                                                                                                                                                                                                                                                                                  | yes                |
| `internal/tui/kit/`                                                         | Theme, key map, frame, `Workspace`, notices, `Sanitize`, `FitPath`, the file browser, the table, the viewer of a text with its search, the tree, two panes side by side, lines of names and values, the line an approval is typed in                                                                                                                                                                                                                                                                    | yes                |
| `internal/tui/form/`                                                        | Forms from a declaration: pages, validation, dependent options, files picked in the browser, review page. The only importer of huh                                                                                                                                                                                                                                                                                                                                                                      | yes                |
| `internal/tui/findings/`                                                    | How findings of `pkiconf` are drawn: the summary, a finding with its place, message and suggestion                                                                                                                                                                                                                                                                                                                                                                                                      | yes                |
| `internal/tui/review/` | How the review of what a key signs is drawn: a request, a root, a signing, a CRL, the CA field, the warnings, the word that approves it. Sign and Ceremony draw it |
| `internal/tui/screens/home/`                                                | Home workspace: files in use, files used last, picking and browsing                                                                                                                                                                                                                                                                                                                                                                                                                                     | yes                |
| `internal/tui/screens/ceremony/`                                            | Ceremony workspace: the plan in use, a new plan from a template (the wizard, the draft with its files and check, the save), a plan opened in the browser with its entries and findings, a CSR profile or the CA configuration of a plan handed to Profiles, the rehearsal with the preview of each step and what differs from the rehearsal before, a certificate of it handed to Inspect, the start of a request or a signing session with the providers of its plan, and its preflight | yes                |
| `internal/tui/screens/providers/`                                           | Providers workspace: open a configuration, the confirmation of a module, the PINs, the providers and their tokens, disconnect; the check of a configuration at its three levels; the wizard that writes a new configuration                                                                                                                                                                                                                                                                             | yes                |
| `internal/tui/screens/keys/`                                                | Keys workspace: the keys of a token by page, filters, the description of a key, Generate, Destroy                                                                                                                                                                                                                                                                                                                                                                                                       | yes                |
| `internal/tui/screens/certs/`                                               | Sign workspace (once Certificates): New request, Sign a request, Issue; the review of what is signed, the typed approval, the result                                                                                                                                                                                                                                                                                                                                                                                | yes                |
| `internal/tui/screens/inspect/`                                             | Inspect workspace: a folder with its preview, pasted PEM, the views of a certificate or a chain, a request, a CRL and an OCSP response, Validate, Fetch CRL, Ask OCSP, save                                                                                                                                                                                                                                                                                                                             | yes                |
| `internal/tui/screens/profiles/`                                            | Profiles workspace (CSR Profiles until M9.2): a CSR profile or a CA configuration with the findings of its check over its text; its fields in a form, its text in a text area or in the editor of the operator; the preview of its certificate; the difference before a save                                                                                                                                                                                                                                                      | yes                |
| `internal/tui/screens/about/`                                               | About workspace: version, the providers of the build, settings (log level, borders, the timeout and the proxy of a request), state file, Forget, the check for updates (`u`)                                                                                                                                                                                                                                                                                                                                                         | yes                |
| `internal/tui/screens/logs/`                                                | Logs workspace: the lines logged in this run, level, follow, one record                                                                                                                                                                                                                                                                                                                                                                                                                                 | yes                |
| `internal/tuitest/`                                                         | Test helpers: keys, command pump, golden files                                                                                                                                                                                                                                                                                                                                                                                                                                                          | yes                |
| `internal/tui/screentest/`                                                  | Test helper: one workspace driven as the root model drives it, with its operations run to their end                                                                                                                                                                                                                                                                                                                                                                                                     | yes                |
| `internal/state/`                                                           | The state file: selections, recent files, folders, choices, settings                                                                                                                                                                                                                                                                                                                                                                                                                                    | no                 |
| `internal/filekind/`                                                        | What a file is, by its content, and one line about it                                                                                                                                                                                                                                                                                                                                                                                                                                                   | no                 |
| `internal/provider/`                                                        | The provider session: `Inspect`, `Open` with the PINs and the confirmed modules, tokens, `Close`; which providers the build has                                                                                                                                                                                                                                                                                                                                                                         | no                 |
| `internal/provider/providertest/`                                           | Test helper: a provider that stands for a PKCS#11 module, with tokens and a PIN and no module to load                                                                                                                                                                                                                                                                                                                                                                                                   | no                 |
| `internal/pkiconf/`                                                         | Configuration files: findings with file and line; the check of a token or crypto configuration (keys the library does not know, the static rules of each kind of provider, what the open providers answer); the lint of a CSR profile and of a CA configuration, and of a certificate profile with its use; the preview of a profile, issued in memory; a new configuration planned, checked and written; changes of a YAML or JSON file that keep its comments and its order (`EditFile`); a line diff | no                 |
| `internal/ceremony/`                                                        | The plan of a key ceremony: the schema, version 1 (roots, requests, signings, bundles, CRLs), its check with the findings of `pkiconf`, the files of a plan as a session copies them, the plan digest; the templates of a new plan and its draft; the engine of the request and the signing session; the rehearsal of a plan and `expect.json`                                                                                                                                                                                                                 | no                 |
| `internal/evidence/`                                                        | The record of a ceremony session: its folder with the plan, the results, the transcript whose records are chained, and the log; the manifest and the report that seal it; the plan digest; the resume of a session after the program stopped; the verification of a sealed session (`Verify`) | no                 |
| `internal/pkitest/`                                                         | Test helper: a root, a CA and a certificate, with a server on the loopback that answers for the CA (CRL, OCSP, the certificate of the CA)                                                                                                                                                                                                                                                                                                                                                               | no                 |
| `internal/ops/`                                                             | One typed operation for each command of `hsm-tool hsm key`, `hsm-tool csr` and `xpki-tool`; the approval of a signature; the one HTTP client; where every flag of the tools is in the program                                                                                                                                                                                                                                                                                                           | no                 |
| `internal/logcapture/`                                                      | The capture of the `xlog` log, redaction, the log files of a run, redirection of the standard streams                                                                                                                                                                                                                                                                                                                                                                                                   | no                 |
| `internal/release/`                                                         | The files of a release: the minisign signature of the checksum file, with the key compiled in, and the digests of the archives                                                                                                                                                                                                                                                                                                                                                                          | no                 |
| `internal/upgrade/` | The latest release from the GitHub API, and how the version of the build compares with it; the upgrade: download, verification, the binary taken out of the archive, the rename | no |
| `internal/upgrade/upgradetest/` | Releases for the tests of an upgrade: a key of the test that signs as minisign, archives as `make release` builds them, a fake GitHub that serves them | no |
| `internal/version/`                                                         | Build version                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | no                 |
| `internal/testenv/`                                                         | Gate for tests that need an external fixture                                                                                                                                                                                                                                                                                                                                                                                                                                                            | no                 |
| `scripts/check-imports.sh`                                                  | The import rules, run by `make lint`                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                    |
| `scripts/sign-release.sh`, `.github/workflows/release.yml`                  | The archives of a release and their signature, made by CI with the secret key of a secret (`Documentation/release.md`)                                                                                                                                                                                                                                                                                                                                                                                  |                    |
| `scripts/config-softhsm.sh`, `scripts/fixture-lib.sh`, `docker-compose.yml` | The fixtures of the gated tests: SoftHSM with a token, two local-kms containers, apart from those of `xpki`                                                                                                                                                                                                                                                                                                                                                                                                                         |                    |
| `etc/dev/` | The examples of the development PKI, which the end-to-end tests run: provider configurations of the fixtures (`crypto/`), L2 issuance profiles and end-entity CSRs (`certs/`), a CA bootstrap plan and CA profiles (`ceremony/`); how to test locally (`README.md`) | |
| `etc/prod/` | The plans of production, to copy and change: the root (`root/`) and the Level 1 CA (`l1/`), each with a CA configuration of its own, and the four ceremonies of a hierarchy (`README.md`). `TestProduction` runs them | |

Dependency direction: `cmd/xpkitui` → `app` → `tui`, `screens/*`, `form` →
`kit`; `screens/providers`, `screens/keys`, `screens/certs` → `form`, `ops`,
`provider`; `screens/inspect`, `screens/profiles` → `form`, `ops`; `screens/certs`,
`screens/inspect`, `screens/profiles` → `filekind`;
`ops` → `provider` → `xpki`; `ops` → `filekind`; `ceremony` → `ops`,
`pkiconf`, `provider`, `filekind`, `evidence`, `xpki`; `evidence` →
`logcapture`, `filekind`, `version`; `screens/ceremony` → `ceremony`,
`form`, `findings`, `filekind`, `ops` (the key sizes), `provider` and
`evidence` (a session), `screens/profiles`, whose `Open` it gives a file
of a plan with, `screens/providers`, whose `Header` names the
providers of a session in the header, and `screens/logs`, whose `Row`
draws a line of the log of a step (the only screen that imports
others); `screens/certs`, `screens/ceremony` → `review` → `kit`, `ops`, `provider`; `ops`, `screens/providers`,
`screens/profiles`, `findings` →
`pkiconf` → `provider`, `filekind`, `xpki`; `screens/providers`,
`screens/profiles` → `findings` → `kit`; `pkiconf` does not import
`ops`, which signs the certificate of a review with its `Preview`; `app`, `screens/*` →
`state`; `screens/home` → `filekind`; `app`, `screens/logs` → `logcapture`; `app` → `release`, for the ID of the key on About; `app` → `upgrade`, for `version --check`, `upgrade` and the check of About, which gets it as a function; `upgrade` → `release`, for the key and the checksum file. `kit` imports no package
of the module: what it shows about a file is given to it by the screen.
`state`, `filekind`, `logcapture`, `provider`, `pkiconf`, `ops`, `ceremony`, `evidence`, `release`, `upgrade`, `version`
and `testenv` import no screen package. `app`, `tui` and `logcapture` import
`xlog`. `provider`, `pkiconf`, `ops`, `ceremony`, `providertest`, `pkitest` and the workspaces
Providers and Keys, which draw their results, import `xpki`; Sign
and Inspect import it in their tests only; no package imports `xpki/v2/cmd/...`, except
the parity test of `ops`, a `_test.go` file.

## Concept index

| Concept                                                                                                                                                     | File                                                                                                       | Entry point                                                                                                                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Command line (`[path]`, `--version`, `--ascii`, `ceremony verify`, `version`) | `internal/app/app.go`                                                                                      | `cli`, `run`, `locate`                                                                                                                                                                                                                           |
| What the program is and the machine it runs on, for a session | `internal/app/machine.go` | `readMachine` |
| Exit codes                                                                                                                                                  | `internal/app/app.go`                                                                                      | `exitOK`, `exitError`; kong gives 80 for usage                                                                                                                                                                                                   |
| Controlling terminal                                                                                                                                        | `internal/app/app.go`                                                                                      | `controllingTerminal`, `terminal`                                                                                                                                                                                                                |
| The keys a terminal sends that Bubble Tea does not read (Linux console F1 to F5 and `shift+tab`, `ctrl+h` as backspace), and ASCII for a locale without UTF-8 | `internal/app/terminal.go` | `keyInput`, `keyFile`, `keyRewrites`, `rewriteKeys`, `keyRewriter`, `cutSequence`, `waiting`, `ttyExec`, `utf8Locale`, `config.asciiLocale` |
| The terminals that were checked, and how | `Documentation/terminals.md` | the matrix of M7.1 |
| Core files disabled                                                                                                                                         | `internal/app/harden_unix.go`                                                                              | `disableCoreDumps`                                                                                                                                                                                                                               |
| The variables with which Bubble Tea writes what is typed (`TEA_TRACE`) or a panic (`TEA_DEBUG`) to a file, removed on start | `internal/app/trace.go` | `traceEnv`, `dropTraceEnv`, `traceNotice`, `untraced`, `config.untraced` |
| What the security review of release 1 checked, its findings and decisions | `Documentation/security-review.md` | M7.2 |
| How an operator runs a ceremony: what to prepare, the keys of each session, what to do on a failure, a practice run on SoftHSM | `Documentation/operator-guide.md` | M7.4; it names keys and texts of the Ceremony workspace, so a change of them changes it |
| Loading the state at start                                                                                                                                  | `internal/app/app.go`                                                                                      | `openState`                                                                                                                                                                                                                                      |
| The log and the streams of a session: the lines of the run in its folder too, while it is attached | `internal/app/session_log.go` | `tee`, `sessionLog.attach`, `sessionLog.close` |
| Where the log goes at start and end                                                                                                                         | `internal/app/logs.go`                                                                                     | `startLog`, `runLog`, `parseLevel`, `logger`                                                                                                                                                                                                     |
| The log of `xlog`: file, memory, waiting for lines                                                                                                          | `internal/logcapture/capture.go`                                                                           | `Capture`, `Entry`, `Capture.Next`                                                                                                                                                                                                               |
| Removing a secret from the log                                                                                                                              | `internal/logcapture/redact.go`                                                                            | `Redactor.Add`, `Redactor.Redact`, `Redactor.cover`, `Mark`, `MinSecret`                                                                                                                                                                         |
| A secret where a line that is too long is cut                                                                                                               | `internal/logcapture/capture.go`, `redact.go`                                                              | `Capture.Write`, `Capture.stored`, `Capture.line`; `Redactor.redact`, `Redactor.hold`                                                                                                                                                            |
| Log files of a run, and how many runs are kept                                                                                                              | `internal/logcapture/run.go`                                                                               | `OpenRun`, `Prune`, `DefaultBase`, `KeepRuns`                                                                                                                                                                                                    |
| Keeping library output off the screen                                                                                                                       | `internal/logcapture/redirect_unix.go`                                                                     | `Redirect`                                                                                                                                                                                                                                       |
| Logs workspace                                                                                                                                              | `internal/tui/screens/logs/logs.go`                                                                        | `New`, `Options`, `Source`, `Model.wait`, `Row` (a line, as the log of a step draws it too)                                                                                                                                                                                                       |
| Which workspaces exist, and their order                                                                                                                     | `internal/app/app.go`                                                                                      | `run` (the `Workspaces` list)                                                                                                                                                                                                                    |
| Root model                                                                                                                                                  | `internal/tui/model.go`                                                                                    | `New`, `Options`, `Model`                                                                                                                                                                                                                        |
| Routing of keys and messages                                                                                                                                | `internal/tui/model.go`                                                                                    | `Model.Update`, `Model.broadcast`                                                                                                                                                                                                                |
| A workspace hands a file to another: it is opened and gets a message of that one | `internal/tui/kit/operation.go`, `internal/tui/model.go` | `kit.ShowMsg`, `kit.Show`, `Model.show`; `profiles.Open`, `inspect.Open` |
| A form: declaration, stages, messages                                                                                                                       | `internal/tui/form/form.go`                                                                                | `Spec`, `Field`, `Kind`, `New`, `SubmittedMsg`, `CancelledMsg`                                                                                                                                                                                   |
| A file or folder field of a form                                                                                                                            | `internal/tui/form/path.go`                                                                                | `pathField`, `browseMsg`; `Model.browse`                                                                                                                                                                                                         |
| Review page: what is read and written                                                                                                                       | `internal/tui/form/review.go`                                                                              | `Model.check`, `reviewMsg`, `Model.ready`                                                                                                                                                                                                        |
| A PIN in a form                                                                                                                                             | `internal/tui/form/form.go`                                                                                | `Secret`, `Spec.Redact`, `SubmittedMsg`, `CancelledMsg`, `pasteKey` in `theme.go`                                                                                                                                                                |
| Options that depend on other fields                                                                                                                         | `internal/tui/form/values.go`                                                                              | `store`, `accessor`, `Field.Options`                                                                                                                                                                                                             |
| Text that is typed or pasted                                                                                                                                | `internal/tui/kit/sanitize.go`                                                                             | `Typed`                                                                                                                                                                                                                                          |
| Work that takes time: one operation, cancel                                                                                                                 | `internal/tui/kit/operation.go`, `internal/tui/model.go`                                                   | `kit.Operation`, `kit.StartOperation`, `kit.CancelOperation`, `kit.ErrBusy`; `Model.start`, `run`, `Model.finish`                                                                                                                                |
| The marker of a session in the header: REQUEST, SIGNING or REHEARSAL, the plan and the step | `internal/tui/kit/operation.go`, `internal/tui/model.go` | `kit.SessionMsg`, `kit.SetSession`, `Model.context` |
| Lines printed after the screen ends: the values the witnesses keep of a sealed session | `internal/tui/screens/ceremony/close.go`, `internal/app/app.go` | `screens/ceremony.Options.Keep`, `keptLines`, `kept`, `printKept` |
| The close of a session in the Ceremony workspace, the seal of a close or an abort, the page of a sealed session, its verification on the screen | `internal/tui/screens/ceremony/close.go` | `Model.askClose`, `Model.sealSession`, `Model.sealedSession`, `keptLines`, `Model.verify`, `Model.verifiedLines`, `ending`, `start.ending` |
| Header: provider, operation, log level, time                                                                                                                | `internal/tui/model.go`, `internal/tui/kit/operation.go`                                                   | `Model.context`, `Model.status`, `Model.tick`; `kit.ProviderMsg`, `kit.LogLevelMsg`, each with `Seq`                                                                                                                                             |
| Settings: log level, borders                                                                                                                                | `internal/tui/screens/about/about.go`, `internal/app/logs.go`                                              | `about.Options`, `Model.press`, `Model.save`, `savedMsg`; `logLevels`, `setLevel`, `levelName`                                                                                                                                                   |
| The list of the keys (`?`, `f1`)                                                                                                                            | `internal/tui/model.go`                                                                                    | `Model.helpView`, `Model.typing`, `KeyMap.Help`                                                                                                                                                                                                  |
| Keys that are text while a field is typed in                                                                                                                | `internal/tui/kit/workspace.go`                                                                            | `Typist`; `Browser.Typing`, `form.Model.Typing`, `Typing` of a workspace                                                                                                                                                                         |
| Keys a form or a question keeps from the bar                                                                                                                | `internal/tui/kit/workspace.go`, `internal/tui/model.go`                                                   | `Modal`; `Model.kept`; `Modal` of About, Providers, Keys, Certificates                                                                                                                                                                           |
| Moving between workspaces                                                                                                                                   | `internal/tui/model.go`, `internal/tui/kit/keys.go`                                                        | `Model.asked`, `Model.workspaceKeys`, `Model.span`; `KeyMap.Next`, `Prev`, `Places`, `AltPlaces`, `Functions`, `MaxWorkspaces`                                                                                                                   |
| The digit of a workspace on the bar                                                                                                                         | `internal/tui/kit/frame.go`                                                                                | `Frame.tabs`                                                                                                                                                                                                                                     |
| Telling a workspace that it is shown                                                                                                                        | `internal/tui/kit/operation.go`, `internal/tui/model.go`                                                   | `kit.ShownMsg`                                                                                                                                                                                                                                   |
| The folder the run works in, for every workspace                                                                                                            | `internal/tui/kit/operation.go`, `internal/tui/model.go`                                                   | `kit.WorkDirMsg`, `kit.SetWorkDir`; `Model.workDirSeq`; `Model.workDir` of Home                                                                                                                                                                  |
| What a workspace is                                                                                                                                         | `internal/tui/kit/workspace.go`                                                                            | `Workspace`                                                                                                                                                                                                                                      |
| Layout of the screen, minimum size                                                                                                                          | `internal/tui/kit/frame.go`                                                                                | `Frame`, `BodySize`, `TooSmall`, `MinWidth`                                                                                                                                                                                                      |
| Keys that mean the same on every screen                                                                                                                     | `internal/tui/kit/keys.go`                                                                                 | `DefaultKeyMap`, `KeyMap`                                                                                                                                                                                                                        |
| First-run guide and aligned shortcut rows | `internal/tui/screens/home/home.go`, `internal/tui/kit/text.go` | `Model.View`, `Theme.Shortcut` (also in Providers and Ceremony), `Theme.Progress`, `Theme.NeedProvider` |
| Missing PKCS#11 token guidance | `internal/tui/screens/providers/providers.go` | `Model.changed`, `Model.tokenIssue`, `Model.View` |
| Colors, ASCII borders                                                                                                                                       | `internal/tui/kit/theme.go`                                                                                | `NewTheme`, `Theme`                                                                                                                                                                                                                              |
| One-line message in the footer                                                                                                                              | `internal/tui/kit/notice.go`                                                                               | `NoticeMsg`, `Notify`, `NotifyError`                                                                                                                                                                                                             |
| The line an approval is typed in                                                                                                                            | `internal/tui/kit/prompt.go`                                                                               | `Prompt`, `NewPrompt`, `Prompt.ID`, `PromptMsg`, `PromptCancelledMsg`, `Prompt.Refuse`                                                                                                                                                           |
| Making outside text safe to draw                                                                                                                            | `internal/tui/kit/sanitize.go`                                                                             | `Sanitize`, `SanitizeLine`                                                                                                                                                                                                                       |
| Drawing a path that may not fit                                                                                                                             | `internal/tui/kit/frame.go`                                                                                | `FitPath`                                                                                                                                                                                                                                        |
| A table with a head and a cursor                                                                                                                            | `internal/tui/kit/table.go`                                                                                | `Table`, `Column`, `Table.PageSize`                                                                                                                                                                                                              |
| A text that is scrolled and searched                                                                                                                        | `internal/tui/kit/viewer.go`                                                                               | `Viewer`, `NewViewer`, `Viewer.WithText`, `WithSize`, `Update`, `Typing`, `Keys`                                                                                                                                                                 |
| A tree with a cursor; two panes side by side                                                                                                                | `internal/tui/kit/tree.go`                                                                                 | `Tree`, `TreeNode`, `Tree.View`; `Theme.Beside`                                                                                                                                                                                                  |
| The part of the workspace bar a narrow screen shows                                                                                                         | `internal/tui/kit/frame.go`                                                                                | `Frame.tabs`, `window`, `tabsBefore`, `tabsAfter`                                                                                                                                                                                                |
| A name and its value, cut or whole; scrolling a text                                                                                                        | `internal/tui/kit/text.go`                                                                                 | `Theme.ValueLine`, `Theme.ValueLines`, `Theme.HintLines`, `Scroll`                                                                                                                                                                               |
| Which key hints the footer shows                                                                                                                            | `internal/tui/kit/frame.go`                                                                                | `Frame.footer`, `Frame.Keys`, `Frame.GlobalKeys`                                                                                                                                                                                                 |
| File and folder browser                                                                                                                                     | `internal/tui/kit/browser.go`                                                                              | `NewBrowser`, `BrowserOptions` (`Folders`, `ShowAll`, `Fixed`), `PickedMsg`, `Browser.Selected`                                                                                                                                          |
| What a file is (kind and summary)                                                                                                                           | `internal/filekind/filekind.go`                                                                            | `Describe`, `DescribeContent`, `Kind`                                                                                                                                                                                                            |
| Which kinds a selection accepts                                                                                                                             | `internal/tui/screens/home/home.go`                                                                        | `selections`, `lookKinds`, `describer`                                                                                                                                                                                                           |
| Picking a selection, saving the state                                                                                                                       | `internal/tui/screens/home/home.go`                                                                        | `Model.browse`, `Model.Look`, `Model.save`                                                                                                                                                                                                       |
| Where a browser starts (working folder)                                                                                                                     | `internal/tui/screens/home/home.go`                                                                        | `Model.startDir`, `Model.base`, `Model.left`                                                                                                                                                                                                     |
| Typing a location in the browser                                                                                                                            | `internal/tui/kit/browser.go`                                                                              | `startGo`, `goTo`, `completePath`, `resolvePath`                                                                                                                                                                                                 |
| State file: location, format, permissions                                                                                                                   | `internal/state/state.go`                                                                                  | `DefaultPath`, `Load`, `Store.Save` (no file when nothing is remembered)                                                                                                                                                                         |
| What can be remembered                                                                                                                                      | `internal/state/state.go`                                                                                  | `Kind*`, `Choice*`, `Settings`                                                                                                                                                                                                                   |
| Forgetting the state                                                                                                                                        | `internal/state/state.go`                                                                                  | `Store.Clear` (memory), `Store.Forget` (memory and file); key `f` in `screens/about`                                                                                                                                                             |
| Remembered file that is gone                                                                                                                                | `internal/tui/screens/home/home.go`                                                                        | `Model.check`, `checkedMsg`                                                                                                                                                                                                                      |
| Keys as test messages                                                                                                                                       | `internal/tuitest/tuitest.go`                                                                              | `Key`, `Text`                                                                                                                                                                                                                                    |
| Running the commands of a model in a test                                                                                                                   | `internal/tuitest/tuitest.go`                                                                              | `Drive`, `Run`                                                                                                                                                                                                                                   |
| Driving one workspace with its operations                                                                                                                   | `internal/tui/screentest/screentest.go`                                                                    | `Drive`, `Keys`, `Notices`, `Provider`                                                                                                                                                                                                           |
| Showing that a model does not keep a secret                                                                                                                 | `internal/tui/screentest/holds.go`                                                                         | `Holds`                                                                                                                                                                                                                                          |
| Golden files                                                                                                                                                | `internal/tuitest/tuitest.go`                                                                              | `Golden`, `Plain`, the `-update` flag                                                                                                                                                                                                            |
| Build version                                                                                                                                               | `internal/version/current.go`                                                                              | `Current`; set by `LDFLAGS` in the `Makefile`                                                                                                                                                                                                    |
| The signature of a release and the key of the releases                                                                                                      | `internal/release/minisign.go`, `key.go`, `minisign.pub`                                                   | `ParsePublicKey`, `ParseSignature`, `PublicKey.Verify`; `Key`, `Verify`                                                                                                                                                                          |
| The checksum file of a release                                                                                                                              | `internal/release/checksums.go`                                                                            | `ParseChecksums`, `Checksums.Check`, `ChecksumsFile`, `SignatureFile`, `SignatureSuffix`                                                                                                                                                                          |
| The latest release, and how the version of the build compares with it | `internal/upgrade/latest.go`, `version.go`, `check.go` | `Client.Latest`, `NewClient`, `ClientOptions`; `Compare`, `ReleaseVersion`; `Check`, `Status.Text` |
| The upgrade: the files of a release downloaded and verified, the binary taken out of its archive, the rename that keeps `xpkitui.old` | `internal/upgrade/install.go`, `download.go` | `Installer.Upgrade`, `NewInstaller`, `Installer.verify`, `newer`, `install`, `extract`, `replace`; `ArchiveName`, `Platform`, `OldSuffix`; `ErrUpToDate`, `ErrOlder`, `ErrNoArchive`, `ErrWrongRelease`, `ErrNoBinary`, `ErrTooLarge` |
| The upgrade without a network: the archive and the checksum file of `--from` and `--checksums`, the signature next to it | `internal/upgrade/offline.go` | `Installer.InstallFrom`, `verifyRelease`, `openRegular`, `copyFile`; `release.SignatureSuffix`, `ErrWrongArchive` |
| The refusals of the upgrade: an open ceremony session, a folder that cannot be written, an older release, a build without a version; the steps of an install by hand | `internal/upgrade/manual.go`, `readonly_unix.go`, `readonly_other.go`, `offline.go`, `install.go`, `internal/app/upgrade.go` | `upgrade.Manual`, `Manual.Binary`, `Installer.Ready`, `Installer.writable`, `readOnly`, `offlineManual`, `ErrNotWritable`, `ReleasePage`; `openSessions`, `sessionsOpen`, `fileDigest`, `printManual`; `release.PublicKey.String`, `evidence.Glance.Tool` |
| `xpkitui upgrade` | `internal/app/upgrade.go` | `upgradeCmd`, `runUpgrade`, `config.build`, `config.installer` |
| `xpkitui version --check`, and the check of About | `internal/app/update.go` | `versionCmd`, `runVersion`, `checkUpdate`, `updateClient`, `config.api` |
| Release builds                                                                                                                                              | `Makefile`, `.github/workflows/release.yml`, `scripts/sign-release.sh`                                     | `make release`, `RELEASE_VERSION`; `TestReleaseDir`                                                                                                                                                                                              |
| Import rules                                                                                                                                                | `scripts/check-imports.sh`                                                                                 | `make check-imports`, a part of `make lint`                                                                                                                                                                                                      |
| Reading a configuration before anything is loaded                                                                                                           | `internal/provider/plan.go`                                                                                | `Manager.Inspect`, `Source`, `Plan`, `Token`, `Plan.Modules`                                                                                                                                                                                     |
| SoftHSM development store | `internal/provider/module.go`, `session.go` | `withModuleConfig` serializes PKCS#11 initialization and temporarily sets an absent `SOFTHSM2_CONF` only for the installed development module |
| The file of a PKCS#11 module: owner, mode, digest                                                                                                           | `internal/provider/module.go`                                                                              | `Module`, `describeModule`, `Module.OthersCanWrite`; owner in `module_unix.go`                                                                                                                                                                   |
| Opening the providers: PINs, confirmed modules, one login                                                                                                   | `internal/provider/session.go`                                                                             | `Manager.Open`, `Answers`, `Plan.Confirm`, `Manager.load`, `pinned`                                                                                                                                                                              |
| The providers that are open                                                                                                                                 | `internal/provider/session.go`                                                                             | `Manager.Session`, `Session`, `Info`, `Ref`, `Session.Tokens`, `Session.Close`                                                                                                                                                                   |
| Which loader a provider type has                                                                                                                            | `internal/provider/session.go`                                                                             | `New` (the `loaders` map), `Options.Loaders` for tests                                                                                                                                                                                           |
| Which providers the build has                                                                                                                               | `internal/provider/built.go`, `built_*.go`                                                                 | `Built`, `Compiled`, `ExcludedByTag`, `ExcludedNoCGO`                                                                                                                                                                                            |
| A token without a module, for tests                                                                                                                         | `internal/provider/providertest/providertest.go`                                                           | `HSM`, `HSM.Loaders`, `WriteConfig`, `WriteModule`, `ErrPIN`                                                                                                                                                                                     |
| Which type of provider a manufacturer name selects                                                                                                          | `internal/provider/plan.go`                                                                                | `TypeOf`, `NotPKCS11`                                                                                                                                                                                                                            |
| A finding: severity, rule, file, line, suggestion; the level of a rule                                                                                      | `internal/pkiconf/finding.go`                                                                              | `Finding`, `Findings`, `Severity`, `Rule`, `Rule.Level`, `Findings.At`, `Findings.Summary`                                                                                                                                                       |
| A YAML or JSON file as a tree with lines; the key that was meant                                                                                            | `internal/pkiconf/document.go`                                                                             | `parse`, `document`, `jsonTree`, `ReadFile`, `IsJSON`, `nearest`                                                                                                                                                                                 |
| The keys of a file the library does not know                                                                                                                | `internal/pkiconf/strict.go`                                                                               | `document.unknownKeys`, `schemaOf`, `strictness`                                                                                                                                                                                                 |
| The static rules of a token and a crypto configuration                                                                                                      | `internal/pkiconf/providerconf.go`                                                                         | `LintProviderConfig`, `LintToken`, `LintCrypto`, `ProviderReport`, `TokenInfo`, `linter`, `IsKeyring`                                                                                                                                            |
| What the open providers answer (the live level)                                                                                                             | `internal/pkiconf/live.go`                                                                                 | `CheckLive`, `LiveReport`, `LivePageSize`                                                                                                                                                                                                        |
| The three levels of the check of a configuration together                                                                                                   | `internal/pkiconf/validate.go`                                                                             | `Validate`, `Validation`                                                                                                                                                                                                                         |
| The lint of a CSR profile and of a CA configuration; a certificate profile with its use, key and issuer                                                     | `internal/pkiconf/profile.go`                                                                              | `LintCSRProfile`, `LintCSRProfileData`, `CSROptions`, `Use`, `CSRProfileReport`, `LintCAConfig`, `LintCAConfigData`, `CAOptions`, `CAConfigReport`, `ProfileInfo`, `CAConfigReport.Pair`, `Pairing`, `IssuerInfo`, `IssuerOf`, `IssuerOfProfile` |
| The preview: a certificate issued with a profile and a key in memory, self-signed, under a previewed issuer, or under the stand-in of an issuer that exists; a request of a CSR profile with a key in memory | `internal/pkiconf/preview.go`                                                                              | `Preview`, `NewPreview`, `Preview.Root`, `Preview.Sign`, `Preview.Request`, `PreviewRequest`, `PreviewCert`, `PreviewCert.CanSign`, `ErrNoPreviewKey`, `ErrPreviewRequest`, `DefaultKeyAlgo`, `DefaultKeySize`, `Preview.StandIn`, `ErrNoStandIn` |
| A new token configuration: its content, its place in a crypto configuration, the plan, the save                                                             | `internal/pkiconf/newconfig.go`                                                                            | `TokenSpec`, `NewConfigRequest`, `PlanConfig`, `ConfigPlan.Save`, `PlannedFile`, `Format`, `PINMask`                                                                                                                                             |
| A change of a YAML file that keeps its comments and its order                                                                                               | `internal/pkiconf/edit.go`                                                                                 | `apply`, `change`, `setKey`, `addToList`, `source`                                                                                                                                                                                               |
| A change of a profile: a value, a key, a list; in the text of a YAML file or from its tree; the save with the copy                                          | `internal/pkiconf/editfile.go`                                                                             | `EditFile`, `Edit`, `EditOp`, `Set`, `Remove`, `SetList`, `Edited`, `Edited.Save`, `Edited.Changed`, `ErrEdit`                                                                                                                                   |
| Writing a configuration: through a file next to it, mode 0600, the `.bak` copy and its mode; several files as one; the usual folders of PKCS#11 modules     | `internal/pkiconf/files.go`                                                                                | `writeFile`, `staged`, `stage`, `staged.commit`, `staged.rollback`, `staged.keep`, `FileMode`, `BackupSuffix`, `ErrFileExists`, `ModuleFolder`                                                                                                   |
| The line diff of two texts                                                                                                                                  | `internal/pkiconf/diff.go`                                                                                 | `Diff`, `DiffLine`, `Changed`                                                                                                                                                                                                                    |
| A file as a tree for another package: lines, unknown keys of a type, the finding of a refusal                                                               | `internal/pkiconf/tree.go`                                                                                 | `Tree`, `ParseTree`, `Tree.UnknownKeys`, `Tree.Decode`, `Tree.Refused`, `Tree.Line`, `Tree.Has`                                                                                                                                                  |
| A token configuration without its PIN, for a copy others read                                                                                               | `internal/pkiconf/redact.go`                                                                               | `RedactPIN`, `PINRedacted`, `ErrNotRedacted`, `hasText`                                                                                                                                                                                          |
| The plan of a ceremony: the schema, an issuer that is an ID or two files                                                                                    | `internal/ceremony/plan.go`                                                                                | `Plan`, `Root`, `Request`, `Signing`, `Addresses`, `Bundle`, `CRL`, `Revoked`, `Issuer`, `PlanFile`, `Version`, `ProviderDefault`                                                                                                                                               |
| The check of a plan: the rules of the plan as a whole, the providers, the IDs and the files they write; what blocks a session and what a rehearsal          | `internal/ceremony/lint.go`                                                                                | `Lint`, `LintOptions`, `Report`, `Report.BlocksSession`, `Report.BlocksRehearsal`, `SiteRule`, `RuleVersion` to `RuleCRL`, `linter`                                                                                                           |
| The rules of the entries of a plan: keys, labels, profiles with their use, issuers along the chain, a CA that is not in the plan, bundles                   | `internal/ceremony/entries.go`                                                                             | `linter.key`, `linter.pair`, `linter.signings`, `linter.signer`, `linter.certificate`, `linter.externalIssuer`, `linter.keyURI`, `uriPINs`, `linter.bundles`, `linter.labels`                                                                    |
| The rules of the addresses of a signing and of the CRLs of a plan | `internal/ceremony/crls.go` | `linter.addresses`, `linter.crls`, `linter.crlIssuer`, `linter.lastCRL`, `linter.revoked`, `linter.holdsKey`, `isEntryID`, `IssuerIDMark` |
| The step of a CRL in a signing session: its last CRL, the review, the run, the checks | `internal/ceremony/runcrl.go` | `SigningSession.reviewCRL`, `SigningSession.runCRL`, `SigningSession.crlFile`, `crlChecks`, `crlEntries` |
| The keys a KMS makes, as far as it is known without asking it                                                                                               | `internal/ceremony/support.go`                                                                             | `keySupport`, `linter.supported`                                                                                                                                                                                                                 |
| The files of a plan and the plan digest                                                                                                                     | `internal/evidence/listing.go`, `internal/ceremony/lint.go`                                                | `evidence.File`, `Listing`, `Digest`, `Report.Files`, `Report.Digest`, `linter.files`                                                                                                                                                            |
| The templates of a new plan, and the answers a plan is made from                                                                                            | `internal/ceremony/template.go`                                                                            | `Template`, `Templates`, `TemplateInfo`, `NewPlan`, `NewPlanRequest`, `NewCA`, `NewPlanRequest.Validate`, `validateSign`, `specs`, `slot`, `ErrNoTemplate`                                                                                                       |
| The example plan in the program, what each field of a plan is, and the template of the example | `internal/ceremony/example.go`, `internal/ceremony/example/` | `Help`, `PlanHelp`, `PlanField`, `TemplateExample`, `exampleFiles`, `builder.example`, `replaceIntro`, `commentText`, `NewPlanRequest.validateExample` |
| What the CSR profile of a root or a request is checked as, from its plan | `internal/ceremony/lint.go` | `Report.RequestUse` (`linter.uses`) |
| A new plan before it is written: its files, the copies of the files it needs, its check, the save                                                           | `internal/ceremony/draft.go`, `lint.go`                                                                    | `NewDraft`, `Draft`, `DraftFile`, `Draft.Save`, `Draft.seal`, `openMade`, `writeInto`, `takeBack`, `ErrNotCopied`, `builder`, `scalar`, `lintFiles`                                                                                              |
| The two types of a session: the steps of a plan in its order, review, run with the approval, checks, failure, retry, abort, close | `internal/ceremony/engine.go`, `request.go`, `signing.go` | `Options`, `Step`, `Review`, `Result`, `NewRequestSession`, `RequestSession`, `NewSigningSession`, `SigningSession`, `core`, `core.Ended`, `ErrNotSealed`, `Options.Fault`, `PointApproval`, `PointStart`, `PointRun`, `PointFiles`, `PointChecks`, `PointFinish`, `ErrStepOrder`, `ErrEnded`, `ErrCheck`, `ErrPlanBlocked` |
| A signing session creates no key and a request session uses no key it did not create: the providers behind a guard | `internal/ceremony/guard.go` | `guard`, `guarded`, `madeKey`, `Providers`, `ErrNoKeyCreated`, `ErrNoKeyLoaded`, `ErrNoKeyDestroyed` |
| A key a failed step left over: retry with it, a new key, destroying it | `internal/ceremony/request.go` | `RequestSession.keyOf`, `RequestSession.labelFree`, `RequestSession.DestroyLeftOver`, `ErrLeftOverKey`, `ops.CreateCSRRequest.KeyID` |
| The sealed sessions a signing session takes, and the files it copies to `in/` | `internal/ceremony/signing.go` | `Options.Inputs`, `readInput`, `takeFiles`, `SigningSession.copyInputs`, `NeedsInput`, `ErrInput` |
| The rehearsal of a plan: the whole plan in memory, with the providers of a rehearsal, a CA that stands in for one from outside the plan, and the folder it writes | `internal/ceremony/rehearse.go` | `Rehearse`, `RehearseOptions`, `Rehearsal`, `rehearsalProviders`, `rehearsalToken`, `outsideCA` |
| Where a rehearsal is written, `<output>/rehearsal/<plan name>`, what is there, and what is never replaced | `internal/ceremony/place.go` | `RehearsalPath`, `FindPlace`, `Place`, `ErrRehearsalThere`, `ErrNotRehearsal`, `filesOf`, `outsideOf` |
| What a session must make again (`expect.json`), whether a rehearsal applies to a plan, and the comparison after a step | `internal/ceremony/expect.go` | `Expect`, `Expectation`, `RequestShape`, `CertShape`, `CRLShape`, `ReadRehearsal`, `ErrNotRehearsed`, `parseExpect`, `decodeExpect`, `core.rehearsalCheck` |
| The rehearsal of a plan in an output folder, of whatever version of it, and what differs between two rehearsals | `internal/ceremony/compare.go` | `FindRehearsal`, `Found`, `CompareRehearsals`, `Change`, `ExtensionShape.Name` |
| A ceremony session after the program stopped: its steps, keys and inputs from the transcript, the step that ran, and what is not resumed | `internal/ceremony/resume.go` | `ResumeRequestSession`, `ResumeSigningSession`, `Resumed`, `reopen`, `rebuild`, `core.replay`, `core.readPublic`, `core.sameInputs`, `SigningSession.takeInputs`, `core.interrupted`, `stoppedError` |
| The preflight of a session: what the operator is shown and answers, the checks of ceremony.md section 6, and no step before they pass | `internal/ceremony/preflight.go` | `Survey`, `Answers`, `Preflight`, `core.Survey`, `core.Preflight`, `ErrPreflight`, `ClockSkew`, `RoleOperator`, `RoleWitness`, `checkInput`, `core.issuerMatches`, `core.needed` |
| The checks after a step and at the close of a session | `internal/ceremony/request.go`, `signing.go` | `RequestSession.requestChecks`, `rootChecks`, `keyInfoCheck`, `keyRefCheck`, `readBack`, `SigningSession.signingChecks`, `chainCheck`, `anchors` |
| The folder of a ceremony session: its creation, the files it takes, the log and the streams in it                                                           | `internal/evidence/session.go`, `owner_unix.go`                                                            | `Create`, `Options`, `Session`, `openMade`, `onlyUser`, `Session.WriteFile`, `Session.AddFile`, `Session.AddPlainKey`, `Session.Log`, `Session.Streams`, `sink`, `ErrPrivateKey`                                                                 |
| What a record of a transcript says; a record without a secret                                                                                               | `internal/evidence/record.go`                                                                              | `Entry`, `Record`, `RecordType`, `Participant` to `StepFail`, `CRLMade`, `redacted`, `redactText`                                                                                                                                                           |
| The chain of a transcript, and a record that could not be written                                                                                           | `internal/evidence/transcript.go`                                                                          | `transcript.append`, `transcript.broken`                                                                                                                                                                                                         |
| The log bound to the transcript                                                                                                                             | `internal/evidence/session.go`                                                                             | `Session.anchor`, `Session.bind`                                                                                                                                                                                                                 |
| A glance at the folder of a session, for a list of sessions: its type, plan, steps done, last record and end, the program that opened it, without a change | `internal/evidence/glance.go` | `Look`, `LookAll`, `Glance`, `Glance.Tool` |
| The transcript read only as a regular file, without waiting for a FIFO in its place (a glance, a resume, a verification) | `internal/evidence/regular.go`, `regular_unix.go`, `regular_other.go` | `readRegular`, `openFlags` |
| A session that goes on after the program stopped: its transcript read and checked, a torn record, the files opened again | `internal/evidence/resume.go` | `Resume`, `ResumeOptions`, `ResumeOptions.Check`, `Resumption`, `Session.Ended`, `readTranscript`, `decodeEntry`, `Session.anchored`, `Session.planNow`, `ErrBroken`, `ErrOtherTool` |
| The end of a session: what may be closed, the manifest, the seal, keys left over                                                                            | `internal/evidence/seal.go`                                                                                | `Session.Close`, `Session.Abort`, `Seal`, `Manifest`, `Session.unchanged`, `Session.strays`, `Session.leftOver`, `ErrStepsLeft`, `ErrChanged`, `ErrSealed`                                                                                       |
| The report and the handover of a session, safe for text from outside                                                                                        | `internal/evidence/report.go`                                                                              | `Session.report`, `Session.handOver`, `Session.handOverCRLs`, `quote`                                                                                                                                                                                                    |
| The program and the machine, as the evidence has them                                                                                                       | `internal/evidence/machine.go`                                                                             | `ReadTool`, `ReadHost`, `credentialVariables`                                                                                                                                                                                                    |
| The verification of sealed sessions: the plan, the transcript, the log, the files, the manifest and the report against one another, the results and their chains, the records against the results, the links, the keys read back | `internal/evidence/verify.go` | `Verify`, `VerifyOptions`, `Verified`, `Finding`, the `Verify*` checks, `openVerifier`, `chainUp`, `verifier.checkCRL`, `verifier.follows`, `Kind*` |
| The key of a result read back from its provider, by its URI; the digest of the request an approval is for | `internal/ceremony/verify.go` | `PublicKeys`, `ProviderFinder`, `ApprovalDigest` |
| `xpkitui ceremony verify`: the command without a screen, the confirmation of a module and the PIN on the terminal, what is printed | `internal/app/verify.go` | `runVerify`, `openProviders`, `printVerified`, `asker`, `ttyAsker` |
| The runner of the operations, the token of a request                                                                                                        | `internal/ops/ops.go`                                                                                      | `New`, `Runner`, `Providers`, `TokenRef`, `Runner.store`                                                                                                                                                                                         |
| A runner that reaches no network: the fetches and the online validation are refused | `internal/ops/ops.go`, `fetch.go`, `validate.go` | `Options.Offline`, `Runner.Offline`, `Runner.online`, `ErrOffline` |
| The network of the workspaces off while a ceremony session of a plan without network is open | `internal/ops/ops.go`, `internal/tui/screens/ceremony/session.go`, `close.go`, `internal/app/app.go` | `ops.NetworkSwitch`, `ops.Options.Network`, `screens/ceremony.Options.Network`, `openJob.run`, `Model.sealSession` |
| The decisions of the operator between the steps of a session, in its transcript | `internal/tui/screens/ceremony/decisions.go`, `internal/ceremony/engine.go` | `Model.decide`, `Model.record`, `Model.decided`, `Model.recorder`, `Model.confirmResult`, `resultAnswer`, `core.Decide` |
| Listing keys: filters, pages, pages without a key                                                                                                           | `internal/ops/keys.go`                                                                                     | `ListKeysRequest`, `Runner.ListKeys`, `ListKeysRequest.Summary`, `KeyTypes`, `DefaultPageSize`                                                                                                                                                   |
| Describing a key                                                                                                                                            | `internal/ops/keys.go`                                                                                     | `KeyInfoRequest`, `Runner.KeyInfo`                                                                                                                                                                                                               |
| Destroying a key only when its label was typed                                                                                                              | `internal/ops/keys.go`                                                                                     | `DestroyKeyRequest`, `Runner.DestroyKey`, `Confirmation`, `ErrNotConfirmed`                                                                                                                                                                      |
| Generating a key; the label of a series; sizes                                                                                                              | `internal/ops/generate.go`                                                                                 | `GenerateKeyRequest`, `Runner.GenerateKey`, `KeyLabel`, `KeySizes`, `ParsePurpose`, `NeedsOutput`                                                                                                                                                |
| Writing a file: a secret (0600), a certificate or a request (0644)                                                                                          | `internal/ops/files.go`                                                                                    | `writeSecret`, `writePublic`, `checkOutput`, `probe`, `ErrOutputExists`; `keepSources`, `sameFile`, `ErrOutputIsInput`                                                                                                                           |
| The approval of a signature: the word, the digest of a request, one use                                                                                     | `internal/ops/approval.go`                                                                                 | `Approve`, `Approval`, `Approval.Check`, `Digest`, `Signing`, `ApprovalWord`, `ErrNotApproved`, `Approval.spend`, `checkText`                                                                                                                                      |
| Input files that are the same at the review and at the signature                                                                                            | `internal/ops/inputs.go`                                                                                   | `inputs`, `reviewing`, `pinned`, `inputs.read`, `readInput`, `ErrNotReviewed`, `ErrInputChanged`                                                                                                                                                 |
| The variables of a CSR profile and of a CA configuration, `${NAME}`: their values, one that is not set, a value that is of the environment later | `internal/pkiconf/variables.go`, `internal/ceremony/lint.go` | `document.expand`, `Variable`, `Lookup`, `RuleVariable`, `DecodeCSRProfile`, `document.fromEnvironment`; `linter.expanded`, `Report.Variables`, `LintOptions.Lookup` |
| A CA configuration that is its content and nothing else: read once, given to the library as content, no value from a file or a store of secrets             | `internal/ops/inputs.go`, `internal/pkiconf/profile.go`                                                    | `inputs.config`; `pkiconf.ParseCAConfig`, `pkiconf.OutsideValueError`                                                                                                                                                                            |
| A new key and its certificate request; the request tried before the key                                                                                     | `internal/ops/certs.go`                                                                                    | `CreateCSRRequest`, `Runner.ReviewCSR`, `CSRReview`, `Runner.CreateCSR`, `Runner.planKey`, `tryRequest`, `CreateCSRRequest.KeyID`, `keyThatExists`, `sameKind`                                                                                                                                          |
| Where a new key is made: the provider and the token of the review                                                                                           | `internal/ops/certs.go`                                                                                    | `CreateCSRRequest.Token`, `CreateRootRequest.Token`, `Runner.planKey`, `currentToken`, `NewKey`                                                                                                                                                  |
| A root: a key and its self-signed certificate in one step                                                                                                   | `internal/ops/certs.go`                                                                                    | `CreateRootRequest`, `Runner.ReviewRoot`, `RootReview`, `Runner.CreateRoot`                                                                                                                                                                      |
| Signing a request; the key of a CA from its file                                                                                                            | `internal/ops/sign.go`                                                                                     | `SignCSRRequest`, `Runner.ReviewSign`, `SignReview`, `Runner.SignCSR`, `Runner.ReviewIssue`, `Runner.issuerKey`, `ErrKeyMismatch`, `SignCSRRequest.Chain`, `chainInfo`                                                                                                                |
| The certificate of a review: what the library would sign, without a signature; what the library refuses, before the approval and before a key               | `internal/ops/preview.go`, `sign.go`, `certs.go`                                                           | `CertPreview`, `previewOf`, `libraryPreview`, `signPlan.try`, `signRequest`, `Runner.checkIssuer`, `Runner.planRoot`, `previewFailed`; `authority.Issuer.Preview`, `authority.PreviewRoot`; `pkiconf.Preview.Request`                            |
| The profiles of a CA configuration; what a result warns about                                                                                               | `internal/ops/certs.go`                                                                                    | `Profiles`, `ProfileInfo`, `Warnings`, `CertInfo`                                                                                                                                                                                                |
| The next CRL of a CA: the last one, what is revoked, the number and the dates; reading and checking a CRL | `internal/ops/crl.go` | `SignCRLRequest`, `Revocation`, `Runner.ReviewCRL`, `CRLReview`, `Runner.SignCRL`, `ParseCRL`, `CheckCRL`, `CheckCRLIssuer`, `CheckRevoked`, `KeptEntries`, `KeptExtensions`, `RevocationReasons`, `ErrCRL` |
| Where every flag of `hsm-tool` is in the program                                                                                                            | `internal/ops/commands.go`, `parity_test.go`                                                               | `HSMTool`, `HSMToolCommands`, `Pending`, `Mapping`; `TestHSMToolParity`                                                                                                                                                                          |
| Where every flag of `xpki-tool` is in the program                                                                                                           | `internal/ops/commands.go`, `parity_test.go`                                                               | `XPKITool`, `XPKIToolCommands`, `PendingXPKITool`; `TestXPKIToolParity`                                                                                                                                                                          |
| A file or a pasted text as the input of a view; what it is                                                                                                  | `internal/ops/inspect.go`                                                                                  | `Input`, `Runner.Inspect`, `InspectRequest`, `InspectResult`, `ErrNotInspected`                                                                                                                                                                  |
| The view of a certificate or a chain: filters, extensions, the tree; who issued a certificate, and whether it signed itself                                 | `internal/ops/inspect.go`                                                                                  | `Runner.CertInfo`, `CertInfoRequest`, `CertInfoResult`, `Certificate`, `CertInfoResult.Tree`, `Branch`; `issuerIndex`, `signedBy`, `selfSigned`, `issuerOf` (`fetch.go`)                                                                         |
| The views of a request, a CRL and an OCSP response; the issuer of a response                                                                                | `internal/ops/inspect.go`                                                                                  | `Runner.CSRInfo`, `Runner.CRLInfo`, `Runner.OCSPInfo`, `OCSPInfoResult.Verified`                                                                                                                                                                 |
| Validating a chain: roots, CAs, AIA, revocation                                                                                                             | `internal/ops/validate.go`                                                                                 | `ValidateCertRequest`, `ValidateCertRequest.Online`, `Runner.ValidateCert`, `ValidateCertResult`, `RevocationCheck`, `ErrNotVerified`                                                                                                            |
| Fetching a CRL and asking an OCSP responder; the addresses, before they are asked                                                                           | `internal/ops/fetch.go`                                                                                    | `FetchCRLRequest`, `FetchOCSPRequest`, `Targets`, `FetchTarget`, `Runner.FetchCRL`, `Runner.FetchOCSP`, `FetchedCRL`, `FetchedOCSP`, `ErrNothingToFetch`                                                                                         |
| The HTTP client: timeout, proxy, which addresses are asked, redirects                                                                                       | `internal/ops/fetch.go`                                                                                    | `httpClient`, `ParseProxy`, `CheckProxy`, `ErrProxyPassword`, `checkFetchURL`, `sameHost`, `DefaultHTTPTimeout`, `HTTPTimeouts`, `SettingTimeout` (the seconds of the settings, without an overflow)                                                                                                                  |
| Saving what a view or a result has                                                                                                                          | `internal/ops/save.go`                                                                                     | `Document`, `SaveRequest`, `Runner.Save`, `CheckFileName`                                                                                                                                                                                        |
| Providers workspace                                                                                                                                         | `internal/tui/screens/providers/providers.go`                                                              | `New`, `Options`, the stages `stageList`, `stageBrowse`, `stageConfirm`, `stagePIN`, `stageKind`, `stageWizard`, `stageModule`, `stageTokens`, `stagePlan`, `stageFindings`                                                                      |
| The configuration wizard (screen)                                                                                                                           | `internal/tui/screens/providers/wizard.go`                                                                 | `Model.startWizard`, `kinds`, `Model.wizardForm`, `wizardRequest`, `Model.submitWizard`, `Model.planLines`                                                                                                                                       |
| The token of a new PKCS#11 configuration, chosen from the tokens of its module                                                                              | `internal/tui/screens/providers/wizard.go`, `internal/provider/module.go`, `internal/pkiconf/newconfig.go` | `Model.asksToken`, `Model.chooseToken`, `Model.listTokens`, `Model.tokenKey`, `Model.tokenHint`, `provider.DescribeModule`, `Manager.ModuleTokens`, `Options.ListTokens`, `PKCS11Excluded`, `TokenSpec.TokenChosenLater`, `ErrNoToken`           |
| The file of a PKCS#11 module that is loaded: the one whose digest was checked, through one open file                                                        | `internal/provider/module.go`                                                                              | `heldModule`, `holdModule`, `heldModule.loadPath`, `heldModule.unchanged`, `Manager.ModuleTokens`, `ErrModuleChanged`                                                                                                                            |
| The check of a configuration (screen)                                                                                                                       | `internal/tui/screens/providers/validate.go`                                                               | `Model.validate`, `Model.validationLines`, `place`, `scrolled`                                                                                                                                                                                   |
| How findings are drawn: the summary, the severity, the place, the wrapped message and suggestion                                                            | `internal/tui/findings/findings.go`                                                                        | `Summary`, `Lines`, `Finding`, `Place`, `Severity`, `None`, `Indent`                                                                                                                                                                             |
| Keys workspace                                                                                                                                              | `internal/tui/screens/keys/keys.go`, `view.go`                                                             | `New`, `Options`, the stages from `stageList` to `stageDestroy`                                                                                                                                                                                  |
| The forms of Keys: filter, new key                                                                                                                          | `internal/tui/screens/keys/forms.go`                                                                       | `Model.filterForm`, `filterRequest`, `Model.generateForm`, `generateRequest`                                                                                                                                                                     |
| Sign workspace                                                                                                                                              | `internal/tui/screens/certs/certs.go`, `view.go`                                                           | `New`, `Options`, the stages from `stageMenu` to `stageResult`; `Model.ask`, `Model.asked`, `Model.approve`, `Model.finished`; `Model.summaryLines`, `Model.previewLines`                                                                        |
| The forms of Sign; a form that is opened again                                                                                                      | `internal/tui/screens/certs/forms.go`, `certs.go`                                                          | `Model.requestForm`, `signForm`, `issueForm`; `csrRequest`, `rootRequest`, `signRequest`, `followRequest`; `profileOptions`; `Model.open`, `lasting`                                                                                             |
| Inspect workspace                                                                                                                                           | `internal/tui/screens/inspect/inspect.go`, `view.go`                                                       | `New`, `Options`, the stages from `stageBrowse` to `stageResult`; `Model.open`, `Model.opened`, `Model.pasted`, `Model.previewed`, `Model.start`                                                                                                 |
| The question before a fetch; the page of a result                                                                                                           | `internal/tui/screens/inspect/inspect.go`, `view.go`, `report.go`                                          | `fetch`, `Model.confirmed`, `Model.confirmView`, `Model.network`; `outcome`, `validation`, `lists`, `answers`, `failure`, `row`                                                                                                                  |
| The forms of Inspect: filter, Validate, issuer, save                                                                                                        | `internal/tui/screens/inspect/forms.go`                                                                    | `Model.filterForm`, `validateForm`, `validateRequest`, `issuerForm`, `caForm`, `saveForm`, `saveRequest`                                                                                                                                         |
| Profiles workspace: the open file, its findings and its text, the kind and the use, read-only files                                                         | `internal/tui/screens/profiles/profiles.go`, `view.go`                                                     | `New`, `Options`, `Options.ReadOnly`, the stages, `describe`, `check`, `Model.open`, `Model.recheck`, `Model.refuse`, `Model.fileLines`, `Model.textLines`                                                                                       |
| Ceremony workspace: the plan in use, open a plan, its entries and findings, the links into Profiles | `internal/tui/screens/ceremony/ceremony.go`, `view.go` | `New`, `Options`, `Model.lint`, `Model.linted`, `Model.link`, `rowsOf`, `Model.planLines` |
| The wizard of a new plan: the templates, the form, the request, the draft and its save | `internal/tui/screens/ceremony/wizard.go` | `Model.wizardForm`, `Model.exampleProviders`, `planRequest`, `parseValidity`, `Model.submitted`, `Model.draftLines`, `Model.written` |
| The page of the fields of a plan in the Ceremony workspace | `internal/tui/screens/ceremony/help.go` | `fieldsKey`, `Model.showHelp`, `Model.helpLines`, `Model.helpOffered`, `wrapped` |
| The rehearsal in the Ceremony workspace: the run, the preview of each step, the comparison with the rehearsal before | `internal/tui/screens/ceremony/rehearsal.go` | `Model.runRehearsal`, `rehearsalJob.run`, `Model.rehearsed`, `Model.steps`, `Model.rehearsalLines`, `previewWindow` |
| The start of a session in the Ceremony workspace: its type, entries, inputs and folder, the modules and PINs of its providers, the load and the open | `internal/tui/screens/ceremony/session.go` | `Model.setup`, `Model.entries`, `Model.chosen`, `Model.setupKey`, `describeSession`, `Model.providerSpec`, `openJob.run`, `Model.openedSession`, `Model.setupLines` |
| The preflight in the Ceremony workspace: the form, the answers, the checks and what fails | `internal/tui/screens/ceremony/preflight.go` | `Model.preflightSpec`, `participants`, `answersOf`, `Model.submittedPreflight`, `Model.checked`, `Model.checkLines` |
| A failure in the Ceremony workspace: the keys left over and their destroy, the abort with its reason, the seal; the list of the sessions and the resume | `internal/tui/screens/ceremony/failure.go` | `Model.askAbort`, `Model.abort`, `Model.aborted`, `Model.askDestroy`, `Model.destroy`, `Model.destroyable`, `Model.listSessions`, `Model.resume`, `Model.resumedLines`, `openJob.session` |
| The steps of a session in the Ceremony workspace: the review, the typed approval, the run with its log, the result | `internal/tui/screens/ceremony/steps.go` | `Model.reviewStep`, `Model.approveStep`, `stepJob.run`, `Model.ranStep`, `Model.stepView`, `Model.resultView`, `Model.waitLog` |
| The review of what a key signs, as Sign and Ceremony draw it; the question with the word | `internal/tui/review/review.go` | `CSR`, `Root`, `Sign`, `CRL`, `Ask`, `CAText`, `Warnings` |
| The kinds of entries a session type runs | `internal/ceremony/engine.go` | `KindsOf` |
| A check of a plan again, which holds only while its files have the plan digest of the check before | `internal/ceremony/lint.go` | `Recheck`, `ErrPlanChanged` |
| The generation of the provider session, which orders the changes of the header | `internal/provider/session.go` | `Manager.Current` |
| The fields of a profile as a form, and the edits they become                                                                                                | `internal/tui/screens/profiles/forms.go`                                                                   | `Model.editFields`, `Model.caForm`, `csrPlaces`, `caPlaces`, `changes`, `Model.submitted`                                                                                                                                                        |
| The text of a profile in a text area; the editor of the operator on a copy                                                                                  | `internal/tui/screens/profiles/profiles.go`                                                                | `Model.source`, `Model.sourced`, `drawable`, `Model.copyOut`, `Model.external`, `Model.readBack`, `removeCopy`, `Options.Editor`, `Options.Exec`                                                                                                 |
| The difference before a save, and the save of a profile                                                                                                     | `internal/tui/screens/profiles/profiles.go`, `view.go`, `internal/pkiconf/editfile.go`                     | `Model.saving`, `Model.saveLines`, `Model.diffLines`, `pkiconf.NewContent`, `Edited.Save`                                                                                                                                                        |
| The preview of a profile on the screen; from files or from the content in memory                                                                            | `internal/tui/screens/profiles/forms.go`, `view.go`, `internal/pkiconf/preview.go`                         | `Model.askPreview`, `Model.startPreview`, `Model.previewLines`, `pkiconf.PreviewProfiles`, `PreviewPlan`, `ProfileSource`, `PreviewResult`, `ErrNotPreviewed`                                                                                    |
| The timeout and the proxy of a request, as settings                                                                                                         | `internal/tui/screens/about/about.go`                                                                      | `Options.Timeouts`, `Options.CheckProxy`; the keys `t` and `p`; `state.Settings.HTTPTimeout`, `Proxy`                                                                                                                                            |
| A PKI with a server for tests                                                                                                                               | `internal/pkitest/pkitest.go`                                                                              | `New`, `World`, `World.CRL`, `World.OCSP`, `World.Hold`, `PEM`, `Request`, `Key`                                                                                                                                                                 |
| Fixtures of the gated tests                                                                                                                                 | `internal/testenv/testenv.go`, `Makefile`                                                                  | `RequireSoftHSM`, `RequireTCP`, `IntegrationRequired`; `make hsmconfig`, `make start-local-kms`                                                                                                                                                  |
| The examples of `etc/dev`: providers of the fixtures, profiles, a ceremony plan | `etc/dev/README.md`, `internal/ceremony/dev_test.go` | `TestDevFiles`, `newDevCeremony` |
| Reduced builds                                                                                                                                              | `Makefile`, `internal/provider/built_*_test.go`                                                            | `make test-tags`, `PROVIDER_TAGS`                                                                                                                                                                                                                |

## Packages

### `internal/app`

`Main(args, out, errOut) int` is the whole program. `run(config)` is the
same with its parts replaceable, for tests: the terminal (`config.open`),
the core file limit (`config.harden`), the path of the state file, the
folder of the log files (`config.logBase`), whether the standard streams
are redirected (`config.redirect`), more options of the Bubble Tea
program, and a wrapper of the root model that reads its frames
(`config.observe`).

- `version` prints the version, and with `--check` the sentence of
  `upgrade.Check` and, when the latest release is newer or the build is
  not a release, the page of the release (`update.go`). It reads the
  network settings from the state file, opens no terminal and disables
  no core file: it reads no secret. `config.api` is the address of the
  GitHub API, which a test gives; the tests that run the program give one
  that fails them when it is asked (`noAPI`). A folder named `version`,
  as one named `ceremony`, is opened as `./version`.
- `upgrade` runs `upgrade.Installer.Upgrade` on the running executable
  (`upgrade.NewInstaller`; a test gives its own with `config.installer`,
  and the version it compares with `config.build`), with the network
  settings of the state file, prints what it does, and after the rename
  where the previous executable is and that the program is started
  again. ctrl+c ends its context (`signal.NotifyContext`). A failure says
  that the executable was not changed; the latest release is no failure.
  It reads no secret and opens no terminal. With `--from` and
  `--checksums`, which kong requires together (`and:"offline"`), it runs
  `Installer.InstallFrom` instead, and asks no network.
- `upgrade` reads the state file, and its `Installer.Ready` refuses
  (`sessionsOpen`) while a ceremony session that the executable opened is
  not sealed (`openSessions`: `evidence.Look` of the
  session of the state file and the recent ones, `evidence.LookAll` of
  their folders and of `state.KindSession`'s folder; a folder that is no
  session, or a transcript that cannot be read, is left out). A session
  is the executable's when its `Glance.Tool.SHA256` is the digest of the
  file of `Installer.Path` (`fileDigest`), or when that file cannot be
  read; one of another executable, which this one cannot resume either,
  is named and is no refusal. The folders are sanitized. A state file that
  cannot be read says that no session was looked at. A refusal that is an
  `upgrade.Manual` prints the steps of an install by hand (`printManual`):
  the page of the release and its files, or the folder of the files of
  `--from` and `--checksums`, `minisign -Vm` with `Installer.Key`
  (`release.PublicKey.String`), the trusted comment it must print, the
  digest command of the system, `tar`, and the executable to replace; a
  system without archives of releases (not linux or darwin) gets the page
  only.
- `--help`, `--version` and an error on the command line end the run before
  the terminal is opened. kong calls its exit function and goes on; `run`
  keeps the first code.
- The screen is drawn on the controlling terminal (`tea.OpenTTY`), not on
  the standard streams. `out` and `errOut` get only what is printed without
  a screen. Without a terminal the program ends with an error.
- What a terminal sends is rewritten before Bubble Tea reads it
  (`terminal.go`: `keyInput`, `keyRewrites`, `rewriteKeys`): F1 to F5 and
  `shift+tab` of the Linux console, which Bubble Tea reads as letters and
  `alt+tab`, and `ctrl+h`, which is backspace. The terminal stays a file
  (`keyFile` embeds it, with `Fd` and `Name`), so Bubble Tea still puts it
  in raw mode, cancels its reads and asks its size. A read leaves room for
  what a rewrite adds; when it fills that room, ends in the start of a
  sequence and the terminal says more bytes wait (`waiting`, `FIONREAD`
  in `waiting_unix.go`, `waiting_linux.go`, `waiting_darwin.go`), the
  start is held for the next read (`keyRewriter.held`, `cutSequence`). The editor of Profiles gets the terminal itself
  as its input (`ttyExec`, the `Exec` of `profiles.Options`): Bubble Tea
  would give it `keyFile`, which `os/exec` turns into a pipe.
  A locale that is not UTF-8 (`utf8Locale`, read in `Main`,
  `config.asciiLocale`) draws the screen with ASCII, as `--ascii`.
  Documentation/terminals.md has the terminals that were checked.
- A problem of the start that does not stop the program (the state file was
  not loaded, the core file limit was not set) is shown in the footer of the
  first screen. The core file limit is set before `ceremony verify` too,
  which may ask for a PIN; there a limit that is not set is printed on the
  standard error.
- `Main` removes `TEA_TRACE` and `TEA_DEBUG` from the environment before
  the Bubble Tea program is made (`trace.go`, `untraced`): with the first
  Bubble Tea writes every byte typed, a PIN among them, to a file. A notice
  of the start says so when one was set (`config.untraced`).
- A remembered file is not opened at start. Home shows it, and Providers
  offers the crypto configuration that was used last.
- `run` makes one `provider.Manager`, with the redactor of the log as its
  `Redact`, and one `ops.Runner` over it. Providers, Keys and Sign
  get them, and Ceremony gets the manager, for the providers of a
  session, with `readMachine` (`machine.go`: `evidence.ReadTool` with the
  kinds of providers of the build, and `evidence.ReadHost`). The session is closed when the screen is gone and before the log is
  (`disconnect`), which does not wait longer than `closeTimeout` for a
  device that does not answer.
- The workspaces are Home, Providers, Keys, Inspect, Profiles,
  Sign, Ceremony, Logs and About, in the order of the bar (DESIGN.md,
  section 5.2). Ceremony gets the redactor of the log, for a PIN that is
  written in a token configuration of a plan. Sign is after the workspaces
  of the files it takes, and opens no action without an open provider
  (`noProviderText`), as Keys. About gets `provider.Built()`
  (`builtProviders`). Profiles gets the editor of the operator: the value
  of `VISUAL` or of `EDITOR`, read in `Main` (`config.editor`), so that a
  test runs none.
- `xpkitui <path>` starts in the browser of Home: in the folder, or in the
  folder of the file with the cursor on it. A path that does not exist ends
  the run with an error before the terminal is opened. The path is where to
  look, not the input of an operation: its folder is the working folder of
  the run, in which every browser of Home starts.
- `xpkitui ceremony verify <session>... [--crypto <configuration>]`
  (`verify.go`) runs without the screen and without the state file:
  kong has the screen as its default command (`openCmd`, with
  `default:"withargs"`), so a path is still taken without a command,
  except a path that is the word `ceremony`. It prints each session with
  its seal, each finding and what was not checked, every text from the
  session through `kit.SanitizeLine`, and exits with 1 when a session
  does not verify. With `--crypto` the log of the libraries goes to the
  files of a run (`startLog` without redirection), the operator confirms
  each PKCS#11 module by typing `yes` and types the PIN of a token
  without one, on the controlling terminal (`config.ask`, `ttyAsker`;
  the PIN is not echoed), and the PIN is given to the redactor before a
  provider gets it. A test gives an `asker` and the loaders
  (`config.loaders`).
- `startLog` (`logs.go`) runs after the state was loaded and before the
  terminal is opened. It creates the directory of the run
  (`logcapture.OpenRun`), removes the directories of old runs, installs the
  JSON formatter of `xlog` over a `logcapture.Capture`, sets the level
  (`Settings.LogLevel`, `INFO` without one) and, in the real program,
  points file descriptors 1 and 2 at `stdout.log` and `stderr.log`. When
  the files cannot be created the log is kept in memory and the footer says
  so.
- **The log of a session** (`session_log.go`). The capture writes to a
  `tee`: the file of the run, and the log of the session that is
  attached. `sessionLog.attach`, which the Ceremony workspace gets as
  `Options.Attach`, attaches the `Log` of a session, the only one, and,
  when the streams of the run are redirected, points file descriptors 1
  and 2 at its `Streams` until it is detached: the lines of the run
  while a step runs are in the session folder, and in the files of the
  run before and after. A second session detaches the first; a detach is
  done once (a late one changes nothing); `close` detaches before the
  end, and an attach after it, of an operation that ends after the
  program, is refused: the streams stay the ones of the start. The log of a session has the redactor of the run: it is the same
  capture.
- The end has an order: the session is detached, the terminal is given
  back, the formatter is removed, the streams are restored, the files are closed, and only then an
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
- `ctrl+c` while an operation runs, or while the header has the marker of
  a request or a signing session, asks first (`Model.quitQuestion`); the
  second press ends the context of the operation and quits without
  waiting for it. A session that is left open is resumed later.
- `run` logs `started` and `returned` with the time it took. It cannot log
  the outcome: the result is a message only its workspace understands.
- The header has the marker of a session (`kit.SessionMsg`: REQUEST,
  SIGNING or REHEARSAL in reverse, the plan and the step), when a
  workspace has one, after the program and its version and before the
  provider (`Model.context`); it is not given to a workspace, and the one
  with the highest `Seq` is kept.
  Then the default provider (`kit.ProviderMsg`) or
  `no provider`, then `[running]` or `[cancelling]` and the title of the
  operation; on the right the level of the log (`Options.LogLevel`, then
  `kit.LogLevelMsg`) and the time in UTC. The clock is `Options.Clock`,
  read by a command when a minute ends; `View` reads no clock. Without a
  clock the header has no time, as in the golden files.
- What the program prints after the screen ends is kept by `app`
  outside the model (`kept`), given by the Ceremony workspace
  (`screens/ceremony.Options.Keep`), so that a panic of the screen,
  which loses its last model, does not lose it; `printKept` prints it to
  the standard output after the streams are restored, each line
  sanitized. The root model has no part in it.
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
  (`Model.helpView`): every enabled shortcut of `Workspace.Keys()` in the state the
  workspace is in and the available global shortcuts. Forms and typed
  input hide ordinary tab and digit navigation. The Help footer shows
  dismissal and quit. A dismissal key never reaches the workspace.
- While the open workspace is a `kit.Typist` that is typing, `?` is text
  and goes to the workspace; `f1` still opens the list.
- `ctrl+c` quits when nothing runs and no session is open.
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
- **A workspace hands something to another** with `kit.Show(title, msg)`
  (`kit.ShowMsg`, `Model.show`): the workspace with that title becomes the
  open one, gets `kit.ShownMsg` when it was not open, and then `msg`, which
  no other workspace gets. `msg` is a message of the package of that
  workspace, made by a function of it (`profiles.Open`), so its type stays
  unexported. A title that no workspace has does nothing. The Ceremony
  workspace opens a file of a plan in Profiles with it.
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
  `WorkDirMsg`, `ShownMsg`, `ShowMsg`, each with the function that returns
  its command.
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
`BrowserOptions.Folders`, the folder it is in. `sections` draws folders and
files separately. With `Folders` (including `form.Folder`), only folders
are in `shown`, the cursor's list, and only folders complete a location.
The separate `preview` lists file names. `refresh` filters both lists but
the status counts the whole folder including hidden entries. Home's CSR
profile folder supplies `Describe` to put profiles first with summaries.
Output folders read no file contents. `browserDirectory` follows links to
folders. A file listing is cut at its limit before following links.

- It is not a `Workspace`: a screen holds one, gives it the messages while
  it is open, and draws its view instead of its own. `PickedMsg` and
  `BrowserClosedMsg` carry the ID of the browser; a screen acts only on its
  own.
- The folder is read in a command (`listFolder`), never in `Update` or
  `View`. A listing has a sequence number: one of a folder that was left is
  dropped. While a folder is read, only `esc` acts, so a key typed ahead
  does not act on the folder that is being left.
- `BrowserOptions.Describe` says what an entry is and whether it can be
  picked (`FileInfo.Wanted`). Pickers omit other files. Without `Describe`
  any file can be picked in file mode. Home's `Look` and Inspect use
  `BrowserOptions.ShowAll` to keep unrelated files dimmed. A pickable
  entry has `*`. A signing input uses `Wanted` on session folders.
- At most 2000 entries are listed (in folder mode up to 2000 folders and
  2000 preview files separately). `describeBatch` checks up to 500 at a
  time, prioritizing the focus. In a file picker `m` checks the next batch
  without losing the filter. Folder pickers never offer or act on `m`.
  In a general browser `enter` checks a single entry on demand.
- `enter` picks or opens, `right` opens, `left` or `backspace` goes to the
  parent with the cursor on the folder that was left, `/` types a filter on
  the names, `.` shows hidden files, `s` picks the folder (folder mode),
  `esc` closes.
- `g` opens the line a location is typed in (`startGo`, `updateGo`), a
  Bubbles text input. `enter` looks for the location in a command (`goTo`):
  a folder opens, a matching file gets focus, and an unavailable file
  leaves the line open with a hint. In folder mode a typed file opens
  its parent. `tab` completes matching names in a command (`completePath`); a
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
- **Why a field cannot be left** (`Field.Validate`, sanitized when the
  field validates) is drawn by `View` in the third line of its head
  (`problemLine`), cut to the width: huh draws it below its fields, where a
  page that fills the body has no room, so the form of huh is made
  `WithShowErrors(false)` (`TestReasonOnAFullPage`).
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
- A review page that is longer than the body scrolls its values with the
  arrows and `pgup`, `pgdn` (`review.scroll`, `scrollReview`): the title
  and the lines that say what `enter` and `esc` do stay, and a line says
  which values are shown (`reviewParts`, `reviewTop`). The names of the
  values are as wide as the longest title, up to half the body
  (`labelWidth`), so that the values start in one column.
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

### `internal/tui/findings`

How the findings of `pkiconf` are drawn, for Providers and Profiles.

- `Summary` is the count by severity in the color of the worst (`None`
  without findings). `Lines` and `Finding` draw the severity, the place,
  the message and under it the suggestion, each wrapped to the width and
  never cut. The place is given by the screen: `Place` is the name of the
  file and the line.
- The message, the suggestion and the place come from a file or an error:
  they go through `kit.SanitizeLine`. The package decides nothing and
  reads nothing.

### `internal/tui/review`

How the review of an operation in which a key signs is drawn: the Sign
workspace and the steps of a ceremony session show the same page above
the prompt of the approval (DESIGN.md, section 5.6).

- `CSR`, `Root` and `Sign` draw an `ops.CSRReview`, `ops.RootReview` and
  `ops.SignReview` as lines at a width: what is signed, the key that
  signs, the files, the extensions and, for a certificate, its summary
  and the whole of it as the library signs it now. `CRL` draws an
  `ops.CRLReview`: the CRL, the last one, every entry, the key. The names are
  `NameWidth` wide; a screen adds its own hints around them.
- `Ask` is the question of the prompt, which says what the word does: a
  new key and the request it signs, a request signed with a key that
  exists, a root that signs itself, or a signing.
- `CAText`, `Stamp`, `ProviderName`, `Section` and `Warnings` are the
  pieces the screens share. `NoSubject` and `NoLimit` are the texts of a
  subject the profile does not take and of a path without a limit.
- Every value is drawn through `kit.SanitizeLine` or `kit.ValueLine`.
  The package decides nothing and reads nothing.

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

- `Info.ReleaseKey` is the ID of the key of the releases compiled into
  the binary (`release.Key`, through `releaseKeyID` of `internal/app`). It
  is on the line of the version, because the page has no line to spare.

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
- `u` checks for updates (`Options.CheckUpdate`, which `internal/app`
  gives as `checkUpdate`): an operation titled "Check for updates" with
  the settings as they were saved last, the proxy and the timeout. The
  footer gets its sentence, or the error; `esc` stops it, and `u` starts
  no second one while it runs (`checking`). Its result carries the number
  of the check (`checkedMsg.seq`); a check the root model did not start
  leaves the reason to the footer. Nothing is asked at the start or
  without the key, and without `CheckUpdate` the key is not offered.
- The workspace knows no level of `xlog`, no build tag and no rule of a
  proxy address: the names and the functions come from `internal/app`
  (`logLevels`, `setLevel`, `builtProviders`), which takes the timeouts
  and the check of a proxy from `ops` (`HTTPTimeouts`, `CheckProxy`).

### `internal/tui/screens/providers`

Opens and closes the provider session (`provider.Manager`) and shows what is
open; checks a configuration (`validate.go`) and writes a new one
(`wizard.go`). Ten stages: the list, the browser, the confirmation of a
module, the form of the PINs; of the wizard the kinds of provider, the
form, the question about the module, the tokens of the module and the
review; the result of a check.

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
  one (`kit.SetProvider` with the generation of the manager, `look`), and
  the root model tells every workspace. `Header` makes the text; Ceremony
  gives it for the providers of a session. A `kit.ProviderMsg` of a newer
  generation, from Ceremony, marks what is shown as stale
  (`Model.stale`), and the list is read again when the workspace is shown
  (`TestOpenedElsewhere`).
- The list of an open session has the providers with type, region and
  whether each lists keys, and for the one under the cursor its module and
  its tokens, the one in use marked.
- The state file gets the configuration that was picked and the folder of
  the browser. It never gets a PIN.
- Names of providers and tokens, paths and errors are sanitized. No PIN is
  in a view, a golden file, the log or the state file: the tests look.
- `v` checks the configuration that is open, or the one `enter` would open,
  with the token configurations that were added (`Model.source`,
  `pkiconf.Validate`). It is a `kit.Operation`: the live level asks the
  providers. It opens nothing: without a session of that configuration the
  live level is said not to have run. The result (`stageFindings`) has the
  three levels, each with its findings; a finding is drawn with its
  severity, the name of its file and its line, the message and the
  suggestion, sanitized and wrapped, never cut (`findings.Lines`, shared
  with Profiles; `place` says "in memory" for a token of this run).
- `n` is the configuration wizard. A list asks for the kind of provider
  (`kinds`), then a form for what that kind needs and for the file
  (`Model.wizardForm`); the folder the browser of a PKCS#11 module starts
  in is looked for in a command (`Options.ModuleFolder`,
  `pkiconf.ModuleFolder`). `moduleCandidate` filters shared library names
  without loading a module. `wizardRequest` turns the values into a
  `pkiconf.NewConfigRequest`, and the form validates with its `Validate`.
  The confirmed form is planned in a command (`pkiconf.PlanConfig`), and
  the review (`stagePlan`) shows each file with its content, the diff of a
  crypto configuration that is changed, and the check of the result.
  `enter` writes (`ConfigPlan.Save`) only when the check has no error;
  `esc` makes the form again from the answers. What was written becomes
  the selection (`state.KindCrypto`) and is not opened: the live level
  runs when the operator opens it and presses `v`.
- **The token is chosen from the module.** A PKCS#11 form that names a
  module and neither a label nor a serial number is valid
  (`TokenSpec.TokenChosenLater`) and, when confirmed, goes to the choice
  of the token before it is planned (`Model.asksToken`,
  `Model.chooseToken`): the file of the module is read
  (`provider.DescribeModule`) and shown with owner, mode and SHA-256
  (`stageModule`, `Model.moduleLines`, as where a configuration is
  opened); `y` records the answer in `Model.confirmed` and starts
  `Manager.ModuleTokens` as a `kit.Operation` (`Model.listTokens`); the
  tokens are a list (`stageTokens`), and `enter` puts the label and the
  serial number of the one under the cursor into the values and plans
  them. A module that was confirmed in this run with the same digest is
  not asked about again. `esc` at either page shows the form again.
- **Without the listing the form says why.** In a build without PKCS#11
  (`Options.NoPKCS11`, `provider.PKCS11Excluded`) the hint of the label
  says so and the form asks for the label or the serial number, as its
  review page and `pkiconf.ErrNoToken` do. When the module answers with an
  error, reports no token, its file cannot be read, or the library says
  that the provider is left out, the form comes back with the reason in
  that hint (`wizard.why`, `Model.tokenHint`) and is not sent to the
  module again.
- The values that wait for the token (`wizard.pending`) can hold a PIN
  that is to be written: it is given to `Options.Redact` before the
  module is called and goes when the token is chosen or the form is shown
  again.
- A PIN the wizard writes into a configuration is typed in a secret field
  and given to `Options.Redact` by the form. The review draws
  `PlannedFile.Shown`, which has `pkiconf.PINMask` in its place, and never
  the content of a token configuration that is replaced. The answers that
  are kept for the way back have no PIN, and the plan, which has it, goes
  when the wizard ends (`Model.endWizard`): `TestWizardWritesAPIN` looks
  for it in the model, the views, the messages and the state file.

### `internal/tui/screens/keys`

The keys of a token of the provider that is open. `keys.go` has the model
and `Update`, `forms.go` the two forms and what turns their values into
requests of `ops`, `view.go` the drawing. Seven stages: the list, the line
of the label prefix, the filter form, the description, the form of a new
key, its result, the question before a key is destroyed.

- The workspace decides nothing about a key. It fills a request of `ops`,
  starts it as a `kit.Operation` with the number of the operation, and
  draws the typed result. A late result is dropped; `esc` cancels.
- Keys reads the list on `kit.ShownMsg` when a provider is open.
  `kit.ProviderMsg` clears the old list and reloads it only if the root
  marks this workspace visible (`ProviderMsg.Active`). A hidden workspace
  waits because a listing can cost a request for every key.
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
  written, the warnings. For a certificate that is a few lines read from
  the certificate of the review (`Model.summaryLines`: subject, names,
  CA, validity) and, as the last part of the page, the whole certificate
  as Inspect prints one, sanitized line by line and wrapped, under a text
  that says what of it is of the review only (`Model.previewLines`,
  `signPreviewText`, `rootPreviewText`); for a request, its extensions
  with the content in hex (`Model.extensionLines`); for a new key, the
  token it is made on. The page scrolls; its last element is a
  `kit.Prompt`.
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
- **Forms.** A file is picked in the browser, which lists the kinds that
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
  the timeout of About (`Model.network`, through `ops.SettingTimeout`, so that a number of the state file that is too large does not overflow), and ask nothing before `enter`.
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
- **A file handed over** by another workspace (`Open(path)`, `openMsg`) is
  read as a picked one, and its view takes the place of what is shown. It
  is not taken while a file is read, an operation runs, or a form or the
  question before a fetch is shown (`busyText`). The Ceremony workspace
  gives the certificates of a rehearsal this way.

### `internal/tui/screens/ceremony`

The Ceremony workspace (DESIGN.md, section 5.2; ceremony.md, sections 4
to 6): for now its plans, their rehearsal, and the start of a session with
its preflight (PLAN.md, M6.1 to M6.3). A plan and its rehearsal need no
provider; a session loads the providers of its plan with
`Options.Manager`. The package imports `internal/ceremony` as `plan`.

- The stages: `stageStart` (the plan in use, `state.KindPlan`, read from
  the store when the workspace is shown), `stageBrowse` (a `kit.Browser`
  in which a plan file is picked, `describe`; `esc` leaves it),
  `stagePlan`, `stageRehearsal`, the session (`stageSetup`,
  `stageChecks`), and the wizard: `stageTemplate`, `stageForm`,
  `stageDraft`. `stageForm` has one of three forms and `stageBrowse` one
  of three browsers; a message is taken by the one whose ID it has
  (`form.Model.ID`, `kit.Browser.ID`).
- A plan is checked in a command (`Model.lint`, `lintedMsg` with a
  sequence number) with `plan.Lint`, at `Options.Now` and with
  `Options.Redact`, which the program makes the redactor of the log. A plan
  that was read is the plan in use, and the folder its folder is in is where the
  browser of plans starts (`state.KindPlan`), whatever its findings: they
  are what is shown. A plan file that cannot be read is an error, and an
  open plan that is gone leads to the start page. The open plan is
  checked again each time the workspace is shown, since a file of it may
  have been changed in Profiles, and with `r`; its rehearsal in the
  output folder is read in the same command (`plan.FindRehearsal`). `View` reads
  nothing.
- `stagePlan` is the head (the plan file, its name, description,
  providers, CA configuration, digest, what the check means: not
  rehearsed or run, rehearsed and not run on this machine, ready; and the
  rehearsal: none, of this plan, of an earlier version, or why it does
  not apply, `Model.rehearsalState`), the
  entries (`rowsOf`) in a table for each group (`Model.groups`: the request
  session with the CSR profile of each key, the signing session with the
  request, the issuer and the certificate profile of each, the bundles; a
  root has both profiles), the variables of its files with their values
  (`Model.variableLines`, from `Report.Variables`) and the findings, with
  their place relative to the folder of the plan (`placeIn`). One cursor
  goes over the entries, the variables (`Model.variable`) and then the
  findings (`Model.firstFinding`), and the window follows it (`window`).
- **Links into Profiles** (`Model.link`, `Model.profileFile`): `enter`
  on a root or a request gives its CSR profile to `profiles.Open` with
  `Report.RequestUse`, on a signing its certificate profile in the CA
  configuration, at its line (`Report.ProfileLine`), on a variable the file
  that has it, at its line, and on a finding
  its file at its line when the plan names that file as a CSR profile or
  as its CA configuration; another finding says that the file is changed
  in an editor (`notLinkedText`). `c` opens the CA configuration, at the
  certificate profile of a root or a signing (`Model.openCA`). Which
  file is which is told by the plan, not by reading the file, so a broken
  CA configuration is not checked as a CSR profile.
- **The wizard** (`wizard.go`). The templates are `plan.Templates()`, with
  the description of the one under the cursor. The form has a page for the
  plan (folder, name, description, prefix), the subject (organization,
  country), where the keys are (in the providers of a configuration that
  is copied, a `form.File` of a crypto or token configuration, or
  `inmem`), one page for each CA (common name, key algorithm and size, with
  the sizes of `ops.KeySizes`, provider, key label, and the validity of a
  CA whose certificate the plan makes), and the files of a CA from outside
  the plan for a template that has one. The template of a signature
  (`TemplateInfo.Sign`) has no page for a subject or a CA, and asks for the
  request, and for the CA configuration and the profile of the CA that
  signs. The template of the example
  (`TemplateInfo.Example`) has no prefix and no subject page, and one page
  with the provider of each key (`Model.exampleProviders`). `Spec.Validate` is
  `planRequest(...).Validate()`, so the form and `plan.NewDraft` agree; a
  validity is years, days or a duration of Go (`parseValidity`). The
  defaults are the ones of `plan.NewPlan`.
- The answers make a draft in a command (`Model.submitted`, `draftMsg`):
  `plan.NewDraft` reads and copies the files the plan needs and writes
  nothing. Its review (`Model.draftLines`) is the new folder, every file
  with what it is a copy of and its text as `DraftFile.Shown` has it (a
  token configuration without its PIN, a key reference not shown),
  sanitized line by line and wrapped, never cut, and the check. `enter`
  writes it (`Draft.Save`, `writtenMsg`) unless
  `Report.BlocksRehearsal`; an error about this machine does not stop
  it. The plan that was written is opened and is the plan in use. `esc`,
  or an error of the draft or of the save, shows the form again with the
  answers.
- **The fields of a plan** (`help.go`). `i` on the start page, an open
  plan, the list of templates and a draft shows what each field of a plan
  is (`Model.showHelp`, `stageHelp`): `plan.Help`, read once in `Update`
  from the example in the program, drawn by `Model.helpLines` with the
  value of each field in the example; it scrolls, and `esc` goes back to
  where it was shown from. No file is read. A plan under the page is
  checked again when the workspace is shown (`Model.checkedWhenShown`),
  and the page stays.
- The workspace is a `kit.Typist` in the form and in the location line of
  the browser, and a `kit.Modal` in the form only: the list of templates
  and the review of a draft leave `tab` and the digits to the bar, as the
  wizard of Providers does.
- **The folder of a rehearsal** (`place.go`). `h` on a plan or on the page
  of a rehearsal (`Model.rehearse`) looks at the folder first, in a command
  (`Model.look`, `placedMsg` with a sequence number: `plan.FindPlace` and
  `plan.FindRehearsal` in `Model.output`, the `state.KindOutput` of Home),
  and shows it as `stagePlace`: created, or with a rehearsal that is
  replaced, its plan and its date. `enter` starts the rehearsal, `f` picks
  another output folder (`outputID`), which becomes the one of Home. Without
  an output folder the browser comes first. A place that is refused has no
  `enter`. A plan with `Report.BlocksRehearsal` is not rehearsed.
- **The rehearsal** (`rehearsal.go`) is a `kit.Operation`
  (`Model.runRehearsal`, `rehearsedMsg` with a sequence number); `esc`
  cancels it and no other key acts while it runs. A plan whose name changed
  since the question is not rehearsed (`errPlanRenamed`): its folder is
  another one than the operator saw. The
  operation (`rehearsalJob.run`, which reads nothing of the model) checks
  the plan again, so that what is rehearsed is the plan as it is then,
  reads the rehearsal that is there (`plan.FindRehearsal`), runs
  `plan.Rehearse` at `Options.Now` with `Options.Redactor` (the redactor
  of the log in the program) in `Options.Scratch` (the folder of
  temporary files in the program, the folder of a test in a test), reads
  the new one, and compares the two (`plan.CompareRehearsals`). A run
  that fails says why on the page, and the rehearsal that was there is
  kept, as `Rehearse` keeps it; a rehearsal that is not found after its
  write is a failure too, and the page draws no rehearsal it does not
  have.
- `stageRehearsal` (also `v`, for the rehearsal that is there, without a
  comparison) is the head (its folder, what it is to the plan, and after a
  run what differs from the rehearsal before), the steps (`Model.steps`:
  the entries of the plan with what the rehearsal made of them and their
  certificate in the folder, then the entries only the earlier one had)
  and the preview of the step under the cursor (`Model.stepLines`: the
  certificate, or the request of a request, from `expect.json`; the
  extensions by their names, `ExtensionShape.Name`; the differences from
  the rehearsal before). The window keeps the cursor and as much of the
  preview as fits (`previewWindow`). `enter` hands the certificate of the
  step to Inspect (`inspect.Open`). The page stays when the workspace is
  shown again, with the plan checked again: it says when the plan changed
  since; a rehearsal that is gone leads back to the plan, and a plan that
  is gone or cannot be read to the start page. The cursor stays
  on its step when the plan is rehearsed again.
- **The start of a session** (`session.go`). `s` on a plan without an
  error that blocks a session (`Report.BlocksSession`) is `stageSetup`:
  the type of the session, the folder it is made in (`f`, a browser of
  folders; the one of the last session, `state.KindSession`, or the
  folder the folder of the plan is in), and the entries it runs. A
  session offers only the entries of its type (`Model.entries` with
  `plan.KindsOf`): roots and requests, or signings and bundles; `t`
  switches when the plan has both, and `space` says whether an entry runs
  (`Model.chosen`, the IDs in the order of the plan). A signing session
  takes the sealed sessions it signs from: `a` opens a browser in which
  a folder with a manifest or a transcript (`filekind.Session`,
  `describeSession`) is picked, `d` removes one. Nothing opens without an
  entry, or without an input when the entries need one
  (`plan.NeedsInput`: one that signs a `csr` with a CA from outside the
  plan needs none).
- `enter` reads the crypto configuration of the plan in a
  `kit.Operation` (`Manager.Inspect`, `inspectedMsg`), checks the plan
  again after it (`plan.Recheck`: the plan digest, which covers the
  crypto configuration and every token configuration, is the one of the
  check before, so what was read is of those files), and a form asks
  for what it needs (`Model.providerSpec`): for each PKCS#11 module its
  path, owner, mode and SHA-256, confirmed with yes, and the PIN of each
  token that asks for one, given to `Options.Redact` before the workspace
  has it (`form.Spec.Redact`). A module that is not confirmed loads
  nothing. The form is dropped when it reports, and the job clears its
  PINs after the load. Then one operation (`openJob.run`, `openedMsg`)
  checks the plan again (`plan.Recheck` against the check the providers
  were read with: a plan that changed while the operator confirmed loads
  nothing, `planChangedText`, and `enter` reads and asks again), loads
  the providers as they were read and confirmed with `Manager.Open`, in
  the place of the ones the program has open, opens the session with that
  check, so its plan and its providers are of the same files, reads its
  rehearsal when it
  is current (`plan.ReadRehearsal`; none is acknowledged in the
  preflight), reads the program and the machine (`Options.Machine`),
  opens the session (`plan.NewRequestSession`, `plan.NewSigningSession`)
  and asks what its preflight shows (`Survey`); a session whose survey
  fails is aborted. The header gets the providers that are open after
  it, with the generation of the manager, also when the session was not
  opened. The session folder is remembered (`state.KindSession`).
- **The preflight** (`preflight.go`). A form (`Model.preflightSpec`) asks
  for the operator and the witnesses (`participants`), the clock of the
  session in UTC, the acknowledgment of the warnings of the plan, of a
  missing rehearsal and of the keys with a planned label, and the digest
  of each request from outside the plan, as `Survey` says; `answersOf`
  makes the `Answers`. `Preflight` runs in an operation (`checkedMsg`),
  and one that did not pass is followed by a new `Survey`: the clock has
  gone on. `stageChecks` (`Model.checkLines`, scrolled with up and down)
  is the result: each check with pass or FAIL and its details, and the
  steps. A failed check blocks the session: the engine refuses a step
  with `ErrPreflight`, and `enter` answers again with what was typed,
  except the time. When it passed, `>` marks the next step and `enter`
  reviews it. `s` on the plan goes back to the open session.
- **The header.** A session (`Model.marked`) and a rehearsal tell the
  root model their marker, the plan and the position (`steps.position`:
  `step 2 of 3`, `every step done`), with a sequence number; a rehearsal
  that ended clears it. A session stays open, and marked, until it is
  aborted or closed.
- **The log of a session.** When the session is open, `openJob.run`
  attaches its log and streams (`Options.Attach`, from `app`) and keeps
  the number of the last line of the run (`Options.Log`); the detach is
  kept with the session (`start.detach`). The job of an abort or a close
  calls it before the seal, and attaches the session again when it was
  not sealed; a session that stays open is detached by `app` when the
  program ends (`sessionLog.close`). `Model.waitLog` waits for the lines after that
  one (`LogSource.Next`, the context of `Options.Context`) and `logged`
  keeps the last `maxLogEntries` of the session with the generation of
  its wait (`logGen`): the lines of a session that is gone are dropped.
- **A step** (`steps.go`). `enter` on the checks reviews the next step in
  an operation (`Model.reviewStep`, `Review` of the session,
  `reviewedStepMsg`). `stageStep` shows the review as `review` draws it
  for Sign (`reviewBody`): what is signed, the key, the files, the
  certificate in full of a root, and the warning of a step that failed
  before; a bundle lists its certificates and its file and runs with
  `enter`, since no key signs. A step a key signs asks for `approve` in a
  `kit.Prompt` (`review.Ask`): the word is checked by `ops.Approve`, a
  wrong one runs nothing (`refusedText`), and `esc` goes back to the
  checks. The run is an operation (`stepJob.run`): `esc` cancels it and
  the step is recorded as failed; while it runs the page shows the lines
  of the log (`logPane`, drawn with `logs.Row`). After the run the job
  prints what the step made as Inspect does (`ops.Inspect` of the
  certificate, or of the request), and `stageResult` (`resultBody`,
  scrolled) shows the result: done, FAILED or did not run with the
  reason, the keys the step left over, the checks, what it made, its
  files relative to the session, the print, and the log (`ctrl+l` hides
  it). `enter` reviews the next step, or the same one again after a
  failure: a new run needs a new approval.
- **A failure** (`failure.go`). A key the session left over is listed on
  the checks page from `LeftOver` of the session, which every operation
  of a session reads again (`openedMsg`, `ranStepMsg`, `destroyedMsg`).
  `d` (`Model.askDestroy`) asks for the label of one that has an ID
  (`Model.destroyables`; `up` and `down` choose another, each with a
  `kit.Prompt` of its own, `destroyPrefix`); another label
  destroys nothing (`notLabelText`), and the label goes to
  `RequestSession.DestroyLeftOver` in an operation, which checks it again
  (`ops.DestroyKey`) and records `key.destroyed`. A review refused with
  `ErrLeftOverKey` says that `d` destroys it first. `a` (`Model.askAbort`)
  asks for the reason; an empty one aborts nothing, and the abort is the
  seal of the close (below) with the reason. A prompt has its own stage (`stageAbort`, `stageDestroy`,
  `Model.asking`), is a `kit.Typist`, and `esc` goes back to the page it
  came from (`start.back`).
- **The close** (`close.go`). When the preflight passed and every step is
  done (`Model.allDone`), `enter` on the page of the session or of the
  last result shows what the close checks (`stageClose`,
  `Model.closeLines`, scrolled, `Model.closeRoom`): the steps, the
  read-back of the keys or the chains, the keys left over; `enter` there
  closes. A close and an abort are one
  operation (`Model.sealSession`, `ending`): it points the log and the
  streams back at the run first, then `Close` or `Abort` seals the
  session; one that is not sealed points them at the session again
  (a failed check of a close leaves it open), unless its end was
  recorded and only the seal failed (`ender`, `start.ending`): the files
  of the session are closed, it runs no step, has no abort or destroy,
  and `enter` seals it again as it ended (`Model.sealAgain`, without the
  reason again). A panic after the detach attaches it again, and the
  model keeps the detach of that. `stageSealed` shows the head of the
  transcript and the digest of the manifest, the session is dropped, the
  header has no marker. The lines `app` prints after the screen
  (`keptLines`, in the form of `ceremony verify`) are given to
  `Options.Keep` by the operation of the seal, before its result is
  shown: a quit right after the sealed page, which a command would race,
  loses none of them. `v` there, or on a sealed session of the list,
  verifies it in an operation (`Model.verify`: `evidence.Verify` with the
  sessions it took from, without a provider), and `stageVerified` shows
  what was found (`Model.verifiedLines`).
- **The decisions** (`decisions.go`). What the operator decides between
  the steps is recorded by the session (`Model.recorder`, `Decide` of
  the `session` interface): the result confirmed, reviewed again after a
  failure, or after a run that did not start (`resultAnswer`), once, when
  the next review or the close starts (`Model.confirmResult`,
  `steps.confirmed`, reset by a run). The review runs that record first
  in its operation and does not start without it
  (`reviewedStepMsg.unconfirmed` clears `steps.confirmed`); the close
  records it in an operation and shows its page after it
  (`Model.record` with close). The others start nothing and are an
  operation as well, which holds the keys until they are written
  (`Model.decide`, `decidedMsg` with its sequence number): the question
  of the word left with `esc` or a word refused; a bundle left; the
  question of an abort or of a destroy left, a label refused; the close
  left. Prompt and answer are constants of the file, and the label of the
  key of a destroy, never what was typed. A session that ended records
  none (`start.ending`).
- **The network** (`session.go`, `close.go`). The open of a session of a
  plan without network turns `Options.Network` off (`openJob.run`, as
  soon as the session is open; a preflight that cannot be shown turns it
  on again when its abort sealed the session), and its seal, of a close or an abort, turns it on
  (`Model.sealSession`). `app` gives the same switch to the runner of the
  workspaces, so a fetch of Inspect is `ops.ErrOffline` meanwhile.
- **The sessions** (`failure.go`). `l` on a plan lists the sessions of the
  plan in the folder of the sessions (`Model.sessionsFolder`: of the last
  session, else the output folder; `Model.listSessions`, a command:
  `evidence.LookAll`, `sessionsMsg` with its own sequence number), with
  their type, the steps done and whether they can go on
  (`Model.glanceState`); `f` lists another folder. The command also
  finds the input sessions each one recorded next to it
  (`inputsNextTo`: a name only, each once), so `Update` reads no file.
  `enter` on one that is not sealed, of the plan as it is, while no
  session is open (`Model.resumable`, `Model.resume`) shows the start of a session in its resume
  form (`Model.resumeLines`): a signing session takes the input sessions
  it recorded that are next to it, and `a` adds the others. A session is
  not resumed while another is open, or with another plan digest. `enter`
  loads the providers as for a new session, and `openJob.session` calls
  `ResumeRequestSession` or `ResumeSigningSession`; the checks page then
  says what the transcript had (`Model.resumedLines`: the last record,
  the step that ran when the program stopped, a torn line), and the
  preflight runs again. A session that had ended is sealed by the resume,
  says so (`resumeErr`; one whose seal failed again, `plan.ErrNotSealed`,
  says that instead), and the list is read again. An abort that panics
  after it detached the log points it at the session again, and the
  model keeps the detach of that attach (`TestAbortPanics`).
- `Options.fault`, unexported, is given to `plan.Options.Fault`: the tests
  fail a step at a point of the engine with it (`failure_test.go`).
- Everything from a plan is sanitized where it is drawn: the review of a
  step and its result by `review` and `ValueLine` (a label, a subject, a
  check, an error, a path, a line of the print), a line of the log by
  `logs.Row`, the values of the
  head by `ValueLine`, the cells of the entries by `kit.Table`, the
  findings by `findings`, the files of a draft by `kit.SanitizeLine`, a
  path in a notice, the values of a preview by `ValueLines`, an error, a
  problem of a rehearsal and a difference by `kit.Sanitize`.

### `internal/tui/screens/profiles`

CSR profiles and CA configurations: opened, checked, changed, previewed
and saved (DESIGN.md, section 7). It needs no provider.

- The stages: `stageBrowse` (a `kit.Browser` that is `Fixed`; a CSR
  profile, a CA configuration and a YAML or JSON file that is nothing else
  are opened, `describe`), `stageFile`, `stageProfile` (the list of the
  certificate profiles of a CA configuration), `stageForm`, `stageSource`
  (the text area), `stageSave` and `stagePreview`.
- The folder is listed when the workspace is shown for the first time, in
  the folder the run works in or the one a profile was opened in last
  (`state.KindCSRProfile`). The file is remembered by its kind
  (`state.KindCSRProfile`, `KindCAConfig`).
- A file is read and checked in a command with a sequence number
  (`Model.open`, `openedMsg`; `check` calls `pkiconf.LintCSRProfileData` or
  `LintCAConfigData`). The model keeps the content of the file (`disk`)
  and what the workspace made of it (`content`); every change is in
  `content` only, and the check runs again after each (`Model.recheck`,
  `checkedMsg`). `View` reads nothing.
- `stageFile` is the head (file, kind, state, the summary of the check),
  the findings with a cursor, and the text with line numbers, the line of
  the chosen finding marked and in view (`Model.follow`). `u` says what
  the certificate of a CSR profile is for (`pkiconf.Use`), which the rules
  of a CA and of a root need; `k` changes the kind of a file that neither
  its content nor the workspace that handed it tells (`Model.sure`); `r`
  reads the file again. A certificate profile another workspace asked for
  is the marked line until a finding is chosen (`Model.asked`), and `e`
  starts on it.
- Three ways to change a file. `e` is a form of the usual fields
  (`Model.editFields`; for a CA configuration, of one certificate profile):
  `changes` turns the values that differ from the start into
  `pkiconf.Edit`s, and `pkiconf.EditFile` applies them in a command; a
  change that had to be written from the structure of the file is said
  (`Edited.Rewritten`). `t` is the text in a `textarea` of bubbles
  (`Model.source`). `ctrl+e` is the editor of the operator
  (`Options.Editor`) on a copy in a folder of its own, mode `0600`, which
  is read back in a command and removed (`Model.copyOut`, `Model.external`, `Model.readBack`;
  `Options.Exec` is `tea.ExecProcess` unless a test gives another).
- **The text area gets and gives text only.** A content with a tab or
  with anything `kit.Sanitize` would escape is not put into it
  (`drawable`), nor one it would cut (more than ten thousand lines): the
  fields and the editor remain. The bindings of the text area that run a
  program for the clipboard are off; a paste comes from the terminal and
  loses its control characters line by line (`kit.Typed`); `tab` types
  two spaces.
- `s` shows the difference to the file (`pkiconf.NewContent`,
  `Model.saveLines`: the lines around each change, the counts, the summary
  of the check, a warning when it has errors) and `enter` writes it
  (`Edited.Save`: refused when the file changed since it was read; the
  file before is kept as `.bak`). Unsaved changes are left with a second
  `esc`.
- `p` previews: a form asks for the other file (the CA configuration of a
  CSR profile, or the reverse), the certificate profile, names in the
  place of those of the CSR profile, and whether the certificate is
  self-signed or signed by a CA the preview makes from another CSR profile
  and certificate profile. The open file is previewed as it is in memory
  (`pkiconf.ProfileSource.Data`). `pkiconf.PreviewProfiles` runs as a
  `kit.Operation`; its certificate is printed by `Runner.Inspect` with its
  extensions and shown under the word PREVIEW with the findings of the
  files and of the profiles together. No provider key signs: there is no
  approval.
- **A file handed over** by another workspace (`Open(path, line, use)`,
  `openMsg`, `Model.handedOver`) is opened as a picked one, checked with
  the use it is given, and the finding of `line` is chosen (`openedMsg.line`;
  without one, the line is in view). The use is the workspace's once the
  file is read (`openedMsg.use`): a file that cannot be read changes
  nothing. It is not taken while a form, the
  text area or a save is open (`openFormText`), while the open file has
  changes that are not saved (`unsavedOtherText`), or while a file is read
  or an operation runs (`busyText`): the notice says so and nothing
  changes. The Ceremony workspace gives the CSR profile of an entry of a
  plan and its CA configuration this way.
- **A file a session depends on is read-only.** `Options.ReadOnly` gives
  the reason, asked in the command that reads the file; `e`, `t`, `ctrl+e`
  and `s` answer with it and change nothing (`Model.refuse`). The file is
  still looked at and previewed. The program gives no `ReadOnly` yet:
  sessions come with M5.
- The workspace is a `kit.Typist` in the text area, in a form and in the
  location line of the browser, and a `kit.Modal` in a form, in the list
  of profiles and on the save page.
- Everything from a file is sanitized where it is drawn: a line of the
  text and of the difference with `kit.SanitizeLine`, a finding by
  `findings`, the path by `ValueLine`, the reason of `ReadOnly`, the name
  of a profile.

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
- `Manager.ModuleTokens` lists the tokens of a module for the wizard
  (`crypto11.ListModuleTokens`; `Options.ListTokens` for a test): no token
  is selected, no session is opened, no PIN is asked for. It takes the
  `Module` the operator was shown (`DescribeModule`), reads the file again
  and loads it only with the same digest; it holds the gate of `Open` and
  `Close`. In a build without the provider (`PKCS11Excluded`) it fails
  with `cryptoprov.ErrProviderExcluded`.
- What `ModuleTokens` loads is the file it checked (`heldModule`): the
  file is opened once, and the loader gets a path that leads to that open
  file and no other (`heldModule.loadPath`): its name in `/proc/self/fd`
  on Linux, elsewhere a copy read from it into a folder of the user
  (`privateCopy`, removed after the load). The path of the module is not
  used a second time, so a file that is renamed over it or a link that is
  changed after the check does not run. After the load the file is read
  again (`unchanged`): one that was written into gives `ErrModuleChanged`
  and no tokens. `Manager.load` of a session still checks and then lets
  the library load by path.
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
- `Manager.Current` returns the open session with its generation: the
  number of the changes so far, each `Open` and each `Close` that closed
  one. Providers and Ceremony both open the one session of the program;
  the generation is the number of `kit.ProviderMsg`, so the header and
  the workspaces keep the newer change of either.
- `Manager.Provider(ref)` finds a provider of the open session; the zero
  `Ref` is the default one. Without a session the error is `ErrNoSession`.
  `ops.Runner` works through it.
- `TypeOf` says which type of provider loads a configuration with a
  manufacturer name and a module path, alone or in a crypto configuration
  with its PKCS#11 manufacturers; `NotPKCS11` names the manufacturers that
  are never a PKCS#11 token. `Inspect` and the lint of `pkiconf` decide
  with the same function.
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
- `HSM.ModuleTokens` is the module asked for its tokens without a login,
  for `provider.Options.ListTokens`; `HSM.Listed()` counts the calls.
- A `Token` gives the URI of a key and not the key, as a token does and the
  in-memory provider of `xpki` does not. The URI has what the URI of a
  PKCS#11 provider has (manufacturer, model, serial, token, ID,
  `type=private`), so `cryptoprov.ParsePrivateKeyURI` takes it.
- The keys of every token of one `HSM` are in one store.

### `internal/pkiconf`

The files of a configuration: what is wrong with one, and how a new one is
written. No Bubble Tea, and no import of `ops`.

- What is wrong is a `Finding`: severity (`Note`, `Warning`, `Error`),
  `Rule`, file, line, a message and a suggestion. A rule belongs to a level
  (`Rule.Level`): syntax, static or live. A finding never has a PIN:
  messages quote no value of a `pin` key (`TestNoPINInAFinding`).
- A file is read twice. Its values are decoded as the library decodes them
  (`decode`: JSON when the name ends with `.json`, else YAML; the structure
  and the tags of the library), so a rule sees what the library will see.
  Its tree (`parse`: `yaml.Node`, and for JSON a tree of the same nodes made
  from the tokens of `encoding/json`, `jsonTree`) gives every key its line.
  A file is at most `MaxFile` bytes and a regular file (`ReadFile`).
  `ReadFileIn` reads the same way from a folder (`os.Root`) and from
  nowhere else: a symbolic link that leads out of the folder, or that is
  absolute, is `ErrOutside`, and the check and the read are one call of
  the system, so a link that is changed meanwhile does not get past it.
- `document.unknownKeys` walks the tree along the Go type the library
  decodes into (`schemaOf`: the yaml or json tags, inline and embedded
  structures) and reports every key the type does not have, with the key
  that was meant (`nearest`: the same letters in another case, then a
  small edit distance). A `strictness` says what the library does with
  such a key: it ignores it in a token configuration (the finding is an
  error all the same), and refuses the file of a crypto configuration.
  A type that decodes itself ends the walk. The walk is for any type: the
  lint of profiles uses it with the types of `csr` and `authority`.
- `LintProviderConfig` checks a token or a crypto configuration without
  loading a provider (DESIGN.md, section 6.1): the module of a PKCS#11
  token (exists, a regular file, not writable by group or others, an
  absolute path), a label or a serial, the file of a PIN (exists, mode
  0600) and a PIN that is written in the file; the attributes of AWS KMS
  by the rules of its provider; the key ring of Cloud KMS; a manufacturer
  no provider has; in a crypto configuration the names of
  `pkcs11_manufacturers`, each token configuration it names, and two with
  the same manufacturer and model. It looks at the module and the PIN file
  and reads neither. A literal PIN goes to `Options.Redact`. A caller
  that keeps what was read gives `Options.Read`: every file of the
  configuration is then read through it and nothing else is read, so the
  caller has the contents the findings are about (`ceremony.Lint` makes
  the plan digest of them).
- A `Tree` is the tree of a file for a package with a file of its own
  kind (`ParseTree`): `UnknownKeys` for the type the file is decoded
  into, `Decode`, `Refused` for what the decoder says, with its line, and
  `Line` and `Has` for a path of keys and list numbers. The line of a
  path that ends below what the file has is the line of the last element
  that is there, and 0, the file as a whole, when the first is missing.
- `RedactPIN` returns a token configuration for a copy others read, with
  `PINRedacted` (`<redacted>`) in the place of a PIN that is written in
  it. A file without a PIN, with `file:<path>` or with `PINRedacted`
  already comes back as it is, so the result of a second call is the
  same. The change is one of `EditFile`: in YAML the line of the PIN and
  no other. It is taken only when the file reads back with the other
  value and has the PIN in no other place: not as another value (an
  anchor, an alias), and, for a PIN of `minPINSearch` characters or
  more, nowhere in the text, a comment included. Otherwise the error is
  `ErrNotRedacted` and no content is returned; no error quotes the file.
- `Findings.Sorted` is a copy in the order findings are shown in: the
  files in the order they were first named, then the line, then the
  severity.
- `CheckLive` asks the providers of an open `provider.Session` for their
  tokens and for one page of keys (`LivePageSize`). It opens nothing: the
  session is the proof of the login. `Validate` is the three levels
  together for a `provider.Source`; the live level runs only with a
  session of the same configuration, and `Validation.NotLive` says why it
  did not.
- `LintCSRProfile` checks a CSR profile (DESIGN.md, section 7.1): the
  keys, with `csr.DecodeProfile` as the judge of the file
  (`CSRProfileReport.Refused`); the key request (`KeyRequest.Validate`),
  every SAN (`csr.ParseSAN`) and every extension (`GetValue`), each at its
  line. The values are decoded a second time without the refusal of an
  unknown key, so that the rest of such a file is checked too, and what
  the strict decoder says about a key the tree has found is not said twice
  (`document.refusals`). `CSROptions.Use` adds the rules of a CA (a
  subject without organization or country) and of a root (a small key).
- `LintCAConfig` checks a CA configuration: the keys, which the library
  ignores; every profile by itself (`CertProfile.Validate`, in the order
  of the names, because the library stops at the first it meets in an
  order that changes from run to run); then the library itself, over the
  content (`ParseCAConfig`, which may be a content that is being edited).
  `CAConfigReport.Config` is what the library read, `Profiles` the
  profiles with their lines. A panic of the library is a finding.
- The variables of a file (`variables.go`). Both checks put the values in
  first (`document.expand` with `csr.ExpandProfile` or
  `authority.ExpandConfig`, U10 of `xpki`), on the same lines, and check
  the result: `Content` and `Variables` of the report. One that is not set
  is `RuleVariable` at its line, and the rest is not checked. A nil `Lookup`
  is the environment of the process. The library is asked about every file,
  since it reads a variable with escapes (`"\u0024{NAME}"`) as one as well
  (`TestEscapedVariables`). `DecodeCSRProfile` does the same for
  `ops`. With `CAOptions.Plan`, what the loader would take from the
  environment later, `env://` or a variable in a key, is an error.
- `ParseCAConfig` gives a content with the values of its variables
  (`expandCAConfig`) to `authority.ParseConfig` (U8 of `xpki`) with an
  expander that replaces `env://`, as `authority.LoadConfig` does, and
  refuses a value from a file or from a
  store of secrets with an `OutsideValueError` (`contentOnly`, `noSecrets`):
  nothing is read from there. The name of the file says the format and is
  not read. The lint calls it after its own check of such values; `ops`
  reads every CA configuration with it.
- A CA configuration with a value the loader takes from another place
  (`file://`, `secret://`, also inside a variable of the environment) is
  not loaded and not expanded: `RuleOutsideValue`, an error, and no other
  rule of the values runs. The check of a file reads no other file, and
  nothing of another place gets into a finding
  (`TestCAConfigOutsideValue`). `ops` refuses such a configuration for a
  signature for the same reason (`inputs.config`, through
  `ParseCAConfig`).
- The rules of one file: a key usage RFC 9881 forbids for an ML-DSA key
  in a profile that allows such keys (an error when it allows no other
  key, a warning when it allows others too; `keyUsageOf` takes a key
  usage extension of the profile in place of its usages, as the library
  does), a CA profile without `cert sign`, `${...}` in a URL template of
  an issuer, and an `issuer_label` that is not among `CAOptions.Issuers`
  when the file has no issuers of its own.
- `CAConfigReport.Pair` checks a profile together with what it is used for
  (`Pairing`: the use, the algorithm of the key, the issuer): a CA made
  with a profile that makes none, a key the profile does not allow, an
  ML-DSA key with a forbidden usage, an issuer of path length 0 that
  signs a CA, and a validity that ends after the issuer. An `IssuerInfo`
  comes from a certificate (`IssuerOf`) or, for an issuer a plan has not
  made yet, from its profile (`IssuerOfProfile`). `PreviewProfiles`
  calls it, and so does the check of a ceremony plan (`ceremony.Lint`),
  which puts each finding on the line of the plan that names the profile.
- A `Preview` issues with a profile to show what it makes (DESIGN.md,
  section 7.2). `NewPreview` creates an `inmemcrypto` provider that only
  the preview has: every key is made there, so no key of a provider of
  the operator signs, no approval is asked, and nothing is written.
  `Root` calls `authority.NewRoot`, as `ops.CreateRoot` does, and refuses
  a profile that is not one of a CA; `Sign` makes the issuer with
  `authority.CreateIssuer` from an earlier `PreviewCert` and signs as
  `ops.SignCSR` does. A `PreviewRequest` has the configuration the lint
  loaded, the name of the profile, and either the CSR profile the lint
  read (a key is made for it; the profile is not changed, and one
  without `key` gets `DefaultKeyAlgo` and `DefaultKeySize`) or a request
  that exists in PEM. A certificate made for a request that exists
  cannot sign another (`CanSign`, `ErrNoPreviewKey`). `StandIn` makes an
  issuer for a certificate that exists and whose key the preview does
  not have: a key of the same kind and size (RSA, ECDSA, ML-DSA; another
  one is `ErrNoStandIn`), and a certificate for it with the subject, the
  issuer, the validity and every extension of the real one, written as
  they are (`ExtraExtensions`), so that what the stand-in signs has the
  issuer name, the authority key identifier and the `ISSUER_ID` of the
  real CA. A key that names its signature algorithm, as one of a KMS
  does, has a stand-in that signs with it (`standIn`,
  `csr.SignatureAlgorithmer`). A chain of the preview below a CA that
  exists is signed with it (the template check of `ceremony`); the review
  of `ops` asks the library instead (U9). `Request` makes the request of
  a CSR profile with a key in memory, which is what `ops` reviews before
  the request exists. A rule of a profile that refuses the request is the
  error of the preview, and a panic of the library is an error (`guard`). The key the library exports for a
  root is parsed into a signer and cleared. An RSA key of 4096 bits takes
  seconds to make: a screen starts a preview as an operation.
- `PreviewProfiles` is the preview from files (`PreviewPlan`): it checks
  the CSR profile and the CA configuration (`ProfileSource`: a file, or a
  content in memory under the name of its file), says what the
  certificate is (`UseRoot` without an issuer, `UseCA` for a profile of a
  CA, `UseLeaf`), checks the profiles together (`Pair`), makes the CA
  that signs as a root of the preview from its own CSR profile and
  certificate profile, and issues. The `PreviewResult` has the findings
  also when nothing was made (`ErrNotPreviewed`: a file the library does
  not read); the findings of a file that is used twice are said once.
- `EditFile` changes a file by `Edit`s (`Set`, `Remove`, `SetList`; a
  path of keys and list numbers) and writes nothing. For each edit it
  works out what the file has to read back as (`Edit.applyTo`, on the
  decoded values), and skips an edit that changes nothing. A YAML file is
  changed in its text first (`Edit.inText`, a list of `step`s, each on
  the tree of the text as it is then): the text of a scalar is replaced
  on its line (`source.setScalar`), a key is added after the last line of
  its mapping with the indentation of the keys (`source.addKey`,
  `source.endLine`), the lines of a key or a list item are removed
  (`removeAt`), a list item is added after the last. The text is not
  changed where it does not say for sure what a line is: an alias or an
  anchor on the path, a key that is written twice, a scalar over several
  lines, brackets that do not end on their line, the first key of a
  mapping in a list, the last key or item of its parent. Then, and for
  JSON, the tree is changed and the file written from it (`Edit.inTree`,
  `Edit.patch`; YAML with the encoder of the library, which keeps
  comments and order; JSON with `writeJSON`, in the order of the keys and
  with the indentation of the file): `Edited.Rewritten`. Either result is
  taken only when it reads back as expected; a change below an alias is
  refused (`ErrEdit`). What is above a key that is added is made with it:
  a list for the path element `0`, a mapping otherwise.
- `Edited.Save` writes the content when the file is still the one that
  was changed (`ErrChanged`, also for a file that is gone or one that
  appeared), with the mode the file had, a new one with `FileMode`, and
  keeps the file as `<name>.bak` (`writeFileMode`), with no permission
  the new file does not have. `NewContent` is an
  `Edited` for a content an editor made, saved the same way. Whether the
  file was there is `Edited.New`, which the caller sets, and not what an
  empty content is taken to mean: a file that was not there is created
  and never put in the place of one that appeared, also an empty one,
  and a file that was there and is gone is not made again, also one that
  was empty (`TestEditSaveOfNothing`).
- A new configuration is a `NewConfigRequest`: a `TokenSpec` (the kind of
  provider and what it needs), the format, the file, and optionally a
  crypto configuration that gets it as default or as another provider.
  `PlanConfig` writes nothing: it renders the token configuration
  (`TokenSpec.Render`, with the keys of the library and no key for an
  empty value), works out the crypto configuration, and checks the result
  as it will be, with the planned content in the place of the files
  (`linter.files`). `ConfigPlan.Save` writes the files only when the check
  has no error (`ErrHasErrors`), when no token configuration appeared that
  the request does not replace (`ErrFileExists`), and when every file that
  is replaced is still the one the plan read (`ErrChanged`). The files are
  saved as one: each is staged, then they are committed in their order,
  the token configuration first, and a commit that fails takes the ones
  before it back (`staged.abandon`). With an error no file is written.
- A crypto configuration in YAML that exists is changed in its text
  (`apply`, `setKey`, `addToList`): the tree says where a value is, and
  only that line changes or a line is added, so comments and order stay.
  The result is taken only when the library decodes from it what was meant
  (`sameCrypto`); otherwise, and for JSON, the file is written from its
  values, and `PlannedFile.Rewritten` says that the comments are lost.
- `writeFile` writes through a temporary file next to the target, with
  `FileMode` (0600) set on the file. A new file is linked into place, so
  one that appeared meanwhile is never replaced; a file that is replaced
  is kept as `<name>.bak` first.
- A write is a `staged` file: `stage` writes next to the place and
  changes nothing, `commit` puts the file in its place, `rollback` takes
  the commit back (a file that was created is removed when it is still
  that file; one that was replaced has its name, its mode and the backup
  of an earlier replacement again), `finish` ends it. A call that fails
  leaves what was there. "Still that file" is `os.SameFile`, which
  compares the number of a file: `staged.held` keeps the file open from
  `stage` to `rollback` or `finish`, because a file system gives the
  number of a file that was removed to the next one it creates (ext4
  does, tmpfs does not), and a rollback would remove a file of another.
- The backup is for nobody the new file is not for (`staged.keep`): a
  regular file that is replaced loses the permissions the new file does
  not have before it gets its second name, and is not replaced when it
  cannot lose them. A configuration others could read may have a PIN.
  What a symbolic link leads to is left as it is.
- `PlannedFile.Content` of a token configuration can have a PIN the
  operator asked to write. `PlannedFile.Shown` has `PINMask` in its place
  and is what a screen draws; `Before` of a token configuration is not
  drawn either.
- `Diff` gives the lines of two texts as kept, removed or added (the
  longest common list of lines; texts too large for it are one block
  removed and one added).

### `internal/ceremony`

The plan of a key ceremony (ceremony.md, section 4), its check, the
templates a new plan is made from, and the engine of the two sessions that
run it (ceremony.md, sections 2 and 6), and the rehearsal of a plan
(section 5), the preflight of a session (section 6), and the resume of a
session after the program stopped (section 6, "Failure and resume"). No
Bubble Tea.

- A plan is a folder with `ceremony.yaml` (`PlanFile`) and the files it
  names. `Plan` is the schema, version 1 (`Version`): `Root`, `Request`,
  `Signing`, `Bundle`, `CRL`, with the YAML keys of ceremony.md. An `Issuer` is
  the ID of a root or of a signing, or the `cert` and `key` of a CA that
  is not in the plan; it decodes itself and refuses any other key
  (`Issuer.UnmarshalYAML`). A plan is YAML only.
- `Lint(path, LintOptions)` takes the file of a plan or its folder and
  returns a `Report`: the plan, the findings (`pkiconf.Finding`, the ones
  of the plan file first), the files and the digest. The error is for a
  plan file that cannot be read; everything else is a finding. It loads
  no provider and no PKCS#11 module and reads no PIN file.
  `LintOptions.Now` is the time the validity rules are worked out for
  (a test gives it), `LintOptions.Redact` gets a PIN that is written in a
  token configuration.
- The decoder is strict: `pkiconf.Tree.UnknownKeys` against `Plan`, an
  error with the key that was meant; what the YAML decoder refuses is one
  `rejected` finding with its line, and no rule runs after it.
- Every file is read once (`linter.read`, a cache by cleaned path: a
  regular file of at most `pkiconf.MaxFile`), and the checks of `pkiconf`
  get the same bytes (`Options.Read`, `LintCSRProfileData`,
  `LintCAConfigData`). A file the plan names is inside the folder of the
  plan by its path (`filepath.IsLocal`, `linter.file`), and so is every
  token configuration a crypto configuration names (`linter.inPlan`):
  `plan-file` otherwise.
- Nothing of another place gets into a report. A file whose path is in
  the folder is read from the folder (`linter.root`,
  `pkiconf.ReadFileIn`), the plan file included: a symbolic link that
  leads out of it is not followed and is `plan-file`
  (`pkiconf.ErrOutside`; for the plan file the error of `Lint`), so a
  plan from somebody else cannot make a session copy a file the operator
  may read into evidence that others get. A link that stays in the folder
  is followed, and the file has the name the plan gives it. A file whose
  path is outside the folder is read to be checked; such a plan has no
  files and no digest.
- The rules of the plan have the names `plan-version`, `plan-name`,
  `plan-empty`, `plan-id`, `plan-output`, `plan-file`, `plan-provider`,
  `plan-request`, `plan-issuer`, `plan-key-label`, `plain-key`,
  `key-support`, `plan-bundle`, `plan-address` and `plan-crl` (`lint.go`);
  the rules of a profile
  with its use are the ones of `pkiconf` (`ca-profile`, `path-length`,
  `expiry`, `key-algorithm`, `no-profile`, `san`), and the findings of
  `CAConfigReport.Pair` are put on the line of the plan that names the
  profile, with the entry in front (`linter.pair`). A finding that two
  entries cause with the same file is said once (`linter.addFinding`).
- A provider is named `default` (the first of the crypto configuration),
  `<manufacturer>` when one provider has it, or `<manufacturer>/<model>`
  (`linter.provider`). `crypto: inmem` is one provider that is in no file.
- An ID is a part of file names: `idPattern`, at most `maxName`
  characters. Roots and requests write `<prefix><id>.csr`, roots,
  signings and bundles `<prefix><id>.pem` (`ops.ExtRequest`,
  `ops.ExtCertificate`): two of them with one ID are `plan-id`, and two
  whose IDs differ only by case `plan-output` (`linter.ids`).
- `last` and `revoke[].cert` of a CRL are the ID of an entry when they can
  be one (`isEntryID`), a file otherwise, and a file only for a CA that is
  not in the plan. A file of a request, a certificate or a CRL that has a
  private key too is refused (`linter.holdsKey`). The CRLs come last in the order of the entries, in the
  order of the plan, so that a CRL can name an earlier one and any signing.
- A signing is a CA when its profile makes one or another signing names
  it as its issuer (`linter.uses`). What its certificate allows as an
  issuer is what its profile says within what the issuers above it allow:
  the path length goes down by one at each CA and the validity ends with
  the one of the issuer (`linter.certificate`); a chain that leads back
  to a signing is found (`linter.signer`). A CA that is not in the plan
  is its certificate (a CA, not expired at `Now`) and a file with the
  `pkcs11:` URI of its key, which names a provider of the plan and is
  never a key (`linter.externalIssuer`); nothing of the URI but the
  manufacturer and the model is in a finding. A `csr` is a request in PEM
  whose signature verifies (`linter.externalRequest`).
- The URI of such a key can have a PIN (`pin-value`, in its query or, as
  the library still reads it, in its path; `uriPINs` finds it without
  parsing more, also in a URI the library refuses). The file is a file
  of the plan, which a session copies: the PIN goes to
  `LintOptions.Redact`, as it is written and without its percent
  escapes, the plan has an error (`plan-issuer`), and the report has no
  files and no digest (`linter.withheld`). `pin-source` names a file and
  is left alone.
- A key label is required, has no control character, and is given to one
  key unless it ends with `ops.LabelSuffix`. A label in the `key` of the
  CSR profile is the one `ops` uses: a warning, and that label is the
  one compared (`linter.key`, `linter.labels`).
- `plain_key` on the request of a CA is an error; a provider that keeps
  its keys in memory for the key of a CA or a root is a warning.
- `keySupport` (`support.go`) is what the KMS providers of `xpki`
  v2.1.338 make, read on 2026-12-10: AWS KMS RSA 2048, 3072, 4096, ECDSA
  256, 384, 521, ML-DSA 44, 65, 87; Cloud KMS the same RSA, ECDSA 256 and
  384, and ML-DSA with a warning (not for a key in an HSM on 2026-11-12);
  both make keys that sign only. Nothing is said about a PKCS#11 token
  and about the provider in memory.
- `Report.RequestUse(id)` is what the CSR profile of a root or a request
  is checked as: `pkiconf.UseRoot` for a root, the use of the certificate
  of its signing for a request (`linter.uses`: a CA when another signing
  names it as its issuer or its profile makes one), `UseUnknown` without
  either. The Ceremony workspace gives it to Profiles with the file.
- `Report.BlocksSession` is a plan with an error. `Report.BlocksRehearsal`
  leaves out what a rehearsal does not meet: the rules about the machine
  (`SiteRule`: `module-missing`, `module-writable`, `pin-file`,
  `pin-file-mode`) and `plain-key`.
- `Report.Files` are the files a session copies (`File`: the path in the
  folder with `/`, the content, `Redacted`): the plan and every file that
  was read for it, sorted by path, a token configuration through
  `pkiconf.RedactPIN`. It is empty, and so is the digest, when a file was
  not read, is outside the folder, or has a PIN that cannot be taken
  out, in a token configuration or in the URI of a key.
  The file of a PIN and a PKCS#11 module are named and are no part of a
  plan; a file of the folder the plan does not name is none either.
- `Report.Digest` is `evidence.Digest` of the files, and `File` is
  `evidence.File`: the folder of a session has the same files and the same
  digest. The files have the values of their variables (`linter.expanded`
  puts them into the cache the files are made of; `Report.Variables`), so a
  changed variable is a changed plan and a sealed session needs no
  environment (`TestPlanVariables`). Because a PIN is taken out before, the digest says nothing about
  the PIN.
- A new plan is made from a template (`template.go`). `specs` are the
  six of ceremony.md, section 4, in the order they are offered in
  (`Templates`, `TemplateInfo`): `TemplateHierarchy` (`root`, `l1_ca`,
  `l2_ca` and the bundle `cabundle`), `TemplateIssuingCA` (`issuing_ca`,
  signed by a CA that is not in the plan), `TemplateRoot`,
  `TemplateRequest` (`ca`: a request and no signing), `TemplateSign` (a
  signing of a `csr`, no slot: it makes no key) and `TemplateExample`, the example of etc/dev/ceremony as
  it is (`exampleFiles`, embedded from `internal/ceremony/example`, which
  `TestExampleFiles` keeps the same as etc/dev/ceremony): `builder.example`
  puts its own first paragraph in the place of the one about etc/dev,
  sets the name, the description, the crypto and the provider of each key
  with `pkiconf.EditFile`, so that every comment stays, and copies its CA
  configuration and CSR profiles; `NewPlanRequest.validateExample` refuses
  any other answer. `Help` reads the comments of the example into a
  `PlanHelp`: the comment above a key, or above the item of a list for its
  first key, says what the field is, and a comment after an entry of the
  form `field: what it does` says it of a field the example does not use;
  `TestHelpCoversThePlan` compares the fields with the schema of `Plan`. A `slot` is a CA of a template: its ID, its profile
  (`ROOT`, `L1_CA`, `L2_CA`, `ISSUING_CA`) with its path length, its
  issuer, and the key and the validity it gets when nothing else is
  asked: ML-DSA 65 for a root and ML-DSA 44 below it, as `trustyca` has
  them, and 20, 10 and 5 years, each level shorter than the one that
  signs it (`TestTemplateValidity` says why).
- A CA configuration belongs to the CA that signs with it:
  `templateSpec.config` is its file (`RootConfigFile`, `L1ConfigFile`, and
  `CAConfigFile` for a plan with several CAs), and `later` the profiles no
  entry of the plan uses, of the CAs its CA signs in other ceremonies.
  `TemplateSign` writes none: it copies the one of the CA that signs to
  `issuer/` as it is, and the request to `request/` (`builder.issuer`).
- `NewPlan(template)` returns a `NewPlanRequest` with these values, and
  the wizard fills in the rest: the folder and the name, the
  organization and the country, where the keys are (`Crypto`:
  `provider.InMemory` or the path of a configuration), and for each CA
  (`NewCA`) the common name, the key, the provider, the key label and
  the validity. `Validate` reads no file: a text has no control
  character and is at most `maxText` bytes, the name is one a session
  folder can have, a path is absolute, the country is empty or two
  capital letters (`countryPattern`: all the country of a certificate
  holds), and the files of a CA that signs
  are given for the template that takes them and for no other, and so are
  the request, the CA configuration and the profile of a signature
  (`validateSign`, `refuseSign`). What is
  left empty is worked out (`NewPlanRequest.complete`): the description,
  the prefix `<name>_`, a common name `<organization> <title>`, a key
  label `<name>_<id>*`.
- `NewDraft(request, LintOptions)` writes nothing. The folder of the
  plan is `<Folder>/<Name>` and is not there yet
  (`pkiconf.ErrFileExists`). A `builder` writes the plan, the CA
  configuration and a CSR profile for every key
  (`csr_profile/<id>.yaml`) line by line, with comments; a value of the
  request is a `scalar`, written as the YAML encoder writes it, so the
  file reads back as the answer whatever its characters are, on one
  line. No file has a date or a version: the same answers give the same
  plan digest.
- What a plan needs from other places is copied into the draft, because
  a plan has its files in its folder. A token configuration goes to
  `tokens/<its name>`; a crypto configuration becomes `crypto.yaml` or
  `crypto.json` with its token configurations copied the same way and
  named where the copies are (`pkiconf.EditFile`: the two lines change,
  the comments stay), each resolved as the library resolves it. The
  certificate and the key reference of a CA that signs go to `issuer/`.
  A file is copied only when it is what it is taken for
  (`filekind.DescribeContent`: a token or a crypto configuration, a
  certificate, a `pkcs11:` URI); otherwise the error is `ErrNotCopied`,
  with the kind of the file and nothing of its content, and the bytes of
  a key in plain are cleared (`refuse`). A key reference whose URI has
  a PIN (`uriPINs`) is not copied either: the redactor gets the PIN and
  the bytes are cleared. Two files that would get one name are refused.
- `Draft.Files` are the files, the plan first (`DraftFile`: the path in
  the folder, `Content`, `Shown`, `Secret`, `Source`). A token
  configuration and a key reference are `Secret`: a screen draws
  `Shown`, which for a token configuration is the file with
  `pkiconf.PINRedacted` in the place of a PIN (`Draft.show`, after the
  check has given the PIN to the redactor) and for a key reference a
  line that says it is not shown. The copy of a token configuration is
  the configuration as it was, PIN included, with mode 0600. `Shown` is
  without a PIN and is not sanitized: it has the characters of the
  answers and of the copied files, a direction mark among them
  (`TestDraftValues`), and a screen draws it through `kit.Sanitize` as
  it draws every file.
- `Draft.Report` is the check of the plan as it will be: `lintFiles`
  runs the rules of `Lint` over the contents of the draft
  (`linter.planned`) and reads nothing of the folder from the disk. The
  findings name the files the plan will have, and the digest is the one
  of the written plan (`TestTemplatePlans` compares both with a `Lint`
  of the folder).
- `Draft.Save` writes what was checked and nothing else. `Files` and
  `Dir` are exported and a caller can change them, so `NewDraft` keeps a
  seal of them (`Draft.seal`: a SHA-256 over the folder and the path
  and the content of every file, in their order), and a draft that does
  not have its seal any more, or never had one, is
  `pkiconf.ErrChanged`. It writes only a plan a rehearsal would take
  (`Report.BlocksRehearsal`, `pkiconf.ErrHasErrors`): an error about
  this machine, a module that is not here, does not stop it.
- The folder is created with mode 0700 and must not be there
  (`os.Mkdir`, `pkiconf.ErrFileExists`). Everything in it is created
  through the folder itself (`openMade`: an `os.Root`, which is the
  folder that was made and not what a link at its path leads to), by
  `writeInto`: a folder of the plan with `Root.Mkdir` and a file with
  `O_EXCL` and `pkiconf.FileMode`. Nothing that is there is used: a
  folder, a link or a file that appeared where the plan puts one is an
  error, and a path that leads out of the folder is refused by its text
  (`filepath.IsLocal`) and by the system. When a file cannot be
  written, what was made is removed again in the other order
  (`takeBack`), a folder only when it is empty. Not closed: who may
  write to the folder the plan is created in can put another folder in
  its place between `os.Mkdir` and `os.OpenRoot`; the files are then
  written into that folder and stay in it.

- **The engine** (`engine.go`, `request.go`, `signing.go`, `guard.go`).
  `NewRequestSession(Options)` and `NewSigningSession(Options)` open a
  session on a `Report` that does not block one and the providers of the
  plan (`Providers`: `*provider.Session`), and create its evidence
  (`evidence.Create`, with `Report.Files`). Its steps are the entries of
  its kinds (`KindRoot` and `KindRequest`, or `KindSigning`,
  `KindBundle` and `KindCRL`) that `Options.Steps` names, all when it is empty, in the
  order of the plan. The two types share `core`; each has only its own
  `Review`, `Run` and `Close`, and the request session `DestroyLeftOver`.
  Every method holds the lock of the session: one thing at a time.
- **The split is by construction.** A session runs the operations of
  `ops` with its own `ops.Runner`, whose providers are `guard`: a provider
  behind it (`guarded`) keeps exactly the optional interfaces of the one it
  wraps (`guardedWithKeys`, `guardedWithTokens`, `guardedAll`), since `ops`
  asks for them. The guard of a signing session refuses `GenerateKey`
  (`ErrNoKeyCreated`) and `ExportKey`. The guard of a request session
  gives and exports only a key it created (`ErrNoKeyLoaded`), and tells
  the session of each new key (`keyMade`) before `GenerateKey` returns it:
  the session records `key.created` with the provider, the ID, the label,
  the URI and the SHA-256 of the public key, and a key it cannot record is
  not used. Neither destroys a key, but the left-over key the operator
  chose (`guard.destroy`, `DestroyLeftOver`). A key a request makes in
  plain is made by `ops` in a provider of its own and is recorded from
  its file (`plainKeyMade`).
- A step is reviewed (`Review`: the review of `ops`, its request in
  `Review.Request`), then run with the approval of that request
  (`ops.Approve`) and the last review of the step to run
  (`Review.seq`, `ErrStepOrder`). `core.approve` checks the approval
  (`ops.Approval.Check`) before anything is recorded, and an approval is
  given to one run (`core.used`). Then `approval` and `step.start` are
  recorded, the operation runs with its files in `out/`, each file is
  recorded as it is (`evidence.AddFile`, a key in plain with
  `AddPlainKey`), the checks are recorded one by one, and `step.finish`.
  A failure at any point is `step.fail` with the error and the keys the
  step left over (`core.fail`), and the step is reviewed again: a run that
  started makes its review old. A bundle needs no approval: its review has
  the SHA-256 of each certificate (`BundleReview.Digests`), and its run
  writes nothing when a certificate is not what was reviewed
  (`ops.ErrInputChanged`).
- **Retry.** A request step signs again with the key it created
  (`keyOf`, `ops.CreateCSRRequest.KeyID`): no second key. A root step
  makes another key, since the library makes the key and signs in one
  call; with a label without `ops.LabelSuffix` the review is
  `ErrLeftOverKey` until the left-over key is destroyed. A step that ran
  replaces its files (`Force`). A key the provider could not identify has
  no ID, and a request makes another; it can be destroyed only outside the
  session.
- The checks of a request (`requestChecks`): the request parses and its
  signature verifies, it is for the new key, `KeyInfo` of the key has the
  label, the type and the size that were asked, and is neither
  extractable nor readable when the token reports it, with the attributes
  of U5 in the details (`keyInfoCheck`, `protection`), and the
  key file has the `pkcs11:` URI of the key (`keyRefCheck`); a key in plain
  passes the last two by saying so. A root adds the certificate, that it
  is signed by its own key and has its subject as its issuer, and that it
  is for the new key (`rootChecks`). A signing: the certificate, that it is
  for the key of the request, that the issuer signed it, and that the
  certificates after it are the chain (`signingChecks`). A CRL: it is
  complete and signed by its CA, its number is the next one, and it has
  every entry of the last one and the new ones (`crlChecks`). With a
  rehearsal, each step adds the check `rehearsal` (`core.rehearsalCheck`).
- `Close` checks once more and seals (`core.seal`); a failed check is
  `ErrCheck` and the session stays open. A request session reads the key
  of every result back from its provider, or from its file, and compares
  it with the request and the certificate (`readBack`). A signing session
  verifies the chain of each certificate with the `certutil` bundler, to a
  root of the plan or to the certificate of a CA from outside it, which is
  trusted as it is (`anchors`, `chainCheck`). `Abort` seals as aborted.
- A signing session takes its inputs before its evidence is created
  (`readInput`, `takeFiles`): sealed sessions (`manifest.json`, closed, of
  a plan with the same name), and from their `out/` the request and the
  key reference of each signing and of each issuer, from a request
  session only, and the certificates of the issuers up to the root and of
  a bundle or a CRL that it does not sign itself, from a request or a signing
  session; and the last CRL, from a signing session only. A file that is in two inputs, or that is needed and in none, is
  `ErrInput`. Then it records each session (`input`) and copies each file
  to `in/`, read through the folder of its session and checked against
  its manifest; a copy that fails aborts the new session. A key in plain
  of an issuer (a plan in memory) is not copied: the signing reads it in
  the folder of its session (`SigningSession.plainKeys`), after its
  digest is checked against the manifest (`checkPlainKey`), and the
  review pins that digest. The
  issuer of a signing is a root (`in/`), a signing of this session
  (`out/`) or of another (`in/`), or a CA from outside the plan (its files
  in `plan/`); `chain` lists the issuers without the root
  (`chainFiles`). A key reference of the request of a certificate goes
  into `step.finish`, and so into the handover.
- `Log` and `Streams` are the log and the standard streams of the
  evidence, which the program points `xlog` and the file descriptors at
  while the session is open (M6). The engine does not.
- A test fails a step at a point (`Options.Fault`, kept in `core.fault`:
  `PointApproval`, `PointStart`, `PointRun`, `PointFiles`, `PointChecks`,
  `PointFinish`); a program leaves it nil. `faults_test.go` fails the
  provider too.
- `Ended` says how a session ended once its last record is written, also
  when its seal failed after it: it runs no step, and `Abort` or `Close`
  seals it again (`core.closedAgain`: a `Close` without its checks, and
  an aborted one is `ErrEnded`).
- **Resume** (`resume.go`). `ResumeRequestSession` and
  `ResumeSigningSession` take the folder of a session that was not sealed.
  Everything that can refuse it runs in `evidence.ResumeOptions.Check`,
  before a byte is written: the type, the name and the plan digest of the
  session against the report, the program (`evidence.ErrOtherTool`), the
  steps of `session.open` against the plan, the copy of the rehearsal, the
  keys (`core.replay`), and for a signing session the sealed sessions it
  is given against its `input` records (`core.sameInputs`). A session that
  is refused is left as it is, to be resumed with the right plan and
  inputs. `core.replay` rebuilds each step (`Attempts` from `step.start`,
  the state), the keys of the guard from `key.created`, a result from
  `step.finish` and a destroyed key from `key.destroyed`; a key no result
  has is read from its provider (`core.readPublic`), and one whose public
  key is not the one recorded refuses the resume. A key its provider does
  not have stays without a public key, and `RequestSession.keyOf` does not
  sign with it: the step makes another. After `session.resume`, a signing
  session copies a file it had not copied (`SigningSession.takeInputs`;
  a copy that fails aborts, as at the opening), and the step that started
  and has no end gets its `step.fail` (`core.interrupted`, `stoppedError`)
  with its left-over keys. The preflight runs again. A session whose last
  record was written and whose manifest was not is sealed as it ended,
  and is `ErrEnded`; when that seal fails, `ErrNotSealed` (an
  `ErrEnded`) with the error of the seal. At the close, a key of a provider that its provider
  does not have and whose file has it in plain (the provider in memory,
  after a resume) is read back from its file (`RequestSession.readBack`).
- **The preflight** (`preflight.go`). A session refuses a step until its
  preflight passed (`core.reviewing`, `ErrPreflight`); a rehearsal has it
  passed when it opens. `Survey` records nothing; `Preflight(Answers)`
  runs every check and records the participants, the answers
  (`decision`), the modules, the providers with their tokens and the
  checks, and can run again until it passes, then not. A signing session
  keeps the digest of each input manifest (`core.inputDigests`) and of
  each file it took (`core.takenDigests`) when it opens; the check
  `inputs` compares each manifest with the digest that was recorded and
  verifies the input sessions together with `evidence.Verify`, so that
  the links between them are checked too. It does not read their keys
  back: the check `issuers` does that for the keys the session signs
  with. A key in plain of an issuer is read in place
  after `core.checkPlainKey`, as a step reads it (`core.plainKeys` moved
  to the core for it). The runner of a plan without network is offline
  (`ops.Options.Offline`), and the check `network` asks it. The check
  `labels` (`core.labelsInUse`) lists the keys that have a planned label
  for the operator to acknowledge; a resumed session leaves out its own
  keys, each once, by provider, ID and label together
  (`TestResumeLabelsOfOthers`), so that a key that was there before is
  still asked about.
- `Decide(step, prompt, answer)` records a decision of the operator
  between the steps (`evidence.Decision`); a session that ended refuses it
  (`ErrEnded`). The screen gives texts of the program only.
- **The rehearsal** (`rehearse.go`, `expect.go`). `Rehearse(ctx, Report,
  RehearseOptions)` runs the whole plan through the engine: a request
  session and a signing session, each step reviewed, approved by the
  rehearsal and run, and each session closed, in a folder under
  `RehearseOptions.Folder` that is removed at the end. It takes a plan
  that `Report.BlocksRehearsal` lets through (`Options.rehearsing`, which
  no other package can set). Its providers are its own
  (`rehearsalProviders`): one `inmemcrypto` provider under the name of
  each provider of the plan (`Report.Providers`, which the lint fills),
  whose type is a token's and whose `ExportKey` gives a `pkcs11:` URI with
  the serial `rehearsal` and never the key (`rehearsalToken`). So no key
  of the rehearsal is written, no provider of the plan is loaded, and the
  approval of a step in a rehearsal is for a key no one else has. A
  request with `plain_key` gets its key there too, on the default
  provider, whatever its unused `provider` says (`CreateCSRRequest.Plain`
  is off in a rehearsal).
- A CA from outside the plan is stood in for (`standIns`, `standIn`): a
  certificate with its subject, its issuer, its serial number, its
  validity and its extensions as they are (`ExtraExtensions`: name
  constraints too), signed by a new key of the kind of its key on the
  provider its key reference names, or by another new key when the CA is
  not self-signed. One stand-in for each certificate: every key file of
  a signing by it gets its URI. The session copies these files in the
  place of the files of the CA; the files of the plan do not change. The
  last CRL of such a CA and the certificates a CRL revokes are signed again
  by the stand-in (`outsideCA.crlAgain`, `certAgain`).
- `rehearsalOf` reads the requests and the certificates the sessions
  made, and `write` puts the folder of the rehearsal in place
  (`RehearsalPath`: `<output>/rehearsal/<plan name>`, `place.go`): the
  certificates of the roots, the signings and the bundles, the CRLs,
  `expect.json` and
  `plan.digest` (`ExpectFile`, `DigestFile`). The files are written
  through the output folder into `.<plan name>-new` (`newDir`), which then
  takes the place of the folder; the old one goes to `.<plan name>-old`
  (`oldDir`), is put back when the new one cannot take its place, and is
  removed after. `recoverRehearsal` puts right an interrupted replacement
  first: a folder moved aside without a successor is put back, the rest
  removed. The program runs one operation at a time, so no reader sees the
  moment between the two moves.
- What is there is looked at before the plan runs and again before the write
  (`RehearseOptions.place`, `FindPlace`): a rehearsal is replaced only with
  `RehearseOptions.Replace` (`ErrRehearsalThere`), and a folder with
  anything a rehearsal does not write (`filesOf`), a file or a link is
  `ErrNotRehearsal` and never removed. The same is said of what is in
  `.<plan name>-new` and `-old` (`leftIn`): a certificate there without
  `expect.json` and `plan.digest` is not of a rehearsal. An interruption
  leaves none, since `write` writes these two first and `removeFiles`
  removes them last. The folder of the plan is not written
  to, and `outsideOf` refuses a rehearsal when one of the three folders has
  a file of the plan.
- `Expect` is `expect.json`, version 1 (`ExpectVersion`): the name and the
  digest of the plan, and an `Expectation` for each root, request, signing
  and CRL (`CRLShape`) in the order of the plan, with a `RequestShape` (subject, key
  algorithm and size, names, extensions with their criticality) and a
  `CertShape` (subject, issuer, key, CA, path length, key usages,
  extended key usages, names, extensions, lifetime). No key, serial number
  or date. A certificate that ends with its issuer has the lifetime
  `LifetimeOfIssuer` (`certShape` with the issuer: the library cuts the
  validity there, at a time from the signature that changes by the
  day); the check of a signing reads its issuer (`SignCSRRequest.CACert`)
  and the rehearsal the issuer of each signing (`issuerOf`).
- `ReadRehearsal(Report, output)` reads the folder of the rehearsal
  through the output folder and returns `expect.json` for `Options.Rehearsal`; it is
  `ErrNotRehearsed` when there is none, when `plan.digest` is not the
  digest of the plan (a file of the plan changed since), or when
  `expect.json` is not a whole rehearsal of the plan (`parseExpect`: the
  version, the name, the digest and an entry for each root, request and
  signing, decoded strictly). A session parses it when it opens, a
  signing session before it reads its inputs. `core.rehearsalCheck`
  compares a step with its entry, field by field as `expect.json` names
  them (`differences`, through `changes` with the words "rehearsed" and
  "made"): a field that differs fails the check
  `rehearsal`, and the step fails. Without a rehearsal the check is not
  made; that the operator acknowledges it is the preflight (M5.6).
- `FindRehearsal(Report, output)` (`compare.go`) reads the rehearsal of a
  plan in an output folder, of whatever version of it, for the screen: nil
  without one; `Found` has its folder (`Dir`), its `expect.json` decoded strictly (`decodeExpect`: one value, of
  this version), whether it applies to the plan as it is (`Current`, by
  `ReadRehearsal`), whether it is of another version (`Stale`), why it
  does not apply (`Problem`), and its certificates by the ID of their
  root, signing or bundle (`CRLs` for the CRLs), of the plan and of the
  rehearsal, with the
  prefix the rehearsal was written with (`rehearsedPrefix`: the plan's
  when every certificate of `expect.json` is there with it, else the one
  they all have in the folder; a stale rehearsal may have another). A link
  out of the output folder is an error. `CompareRehearsals(before, after)` lists the entries that differ
  between two rehearsals (`Change`: `ChangeNew`, `ChangeGone`,
  `ChangeChanged` with each field, "was" and "is"); keys, serial numbers
  and dates are not in a rehearsal, so the same plan gives none.

- **Keys read back** (`verify.go`). `PublicKeys(ProviderFinder)` is the
  `evidence.VerifyOptions.PublicKey` of the program: the key that the
  `pkcs11:` URI of a result names, in the provider of its manufacturer
  and model (`provider.Manager.Provider`). A key without a URI is not
  looked for by its label. `ApprovalDigest` is the
  `evidence.VerifyOptions.ApprovalDigest` of the program: the request of
  a `step.start`, decoded strictly into the `ops` request of its
  operation, and `ops.Digest` of it. The command and the preflight
  check `inputs` give both.

### `internal/evidence`

The record of a ceremony session (ceremony.md, section 7). No Bubble Tea,
no provider and no signature. It is below `ceremony`, whose engine (PLAN.md,
M5.4) writes it, and `Verify` checks a session that is sealed (M5.8).

- `Create(Options)` makes `<type>-<UTC time>-<name>` with mode 0700 in a
  folder that exists, and in it `plan/` (the files of a `ceremony.Report`,
  and `plan/rehearsal/expect.json` when there is one), `out/`, `xpki.log`,
  `stdout.log`, `stderr.log` and `transcript.jsonl`, each with mode 0600.
  Everything is created through the folder (`os.Root`) and nothing that is
  there is used. When it fails, what it made is removed. The folder of the
  session is made and opened through the folder of the sessions; what is
  opened has to be empty and the user's, with no mode for others
  (`openMade`, `onlyUser`), because another folder can be put at its name
  in between.
- **A glance** (`glance.go`). `Look` reads the transcript of a session
  strictly, as a resume does, and writes nothing: its type, plan name and
  digest, steps, the steps that finished, its inputs, its first and last
  records, how it ended, whether it has its manifest and a torn line.
  `LookAll` does it for every folder with a transcript in a folder, and
  gives the folders that cannot be read with their error. It is not a
  verification: the files are not compared with the transcript.
- **Resume** (`resume.go`). `Resume(ResumeOptions)` opens the folder of
  a session without a manifest, the user's with no mode for others, and
  reads its transcript strictly (`readTranscript`: the type and the fields
  of every record, `seq` without a gap, each `prev`, the first `prev` the
  plan digest of `session.open`, no record after the last one). A last
  line without its line feed was not written whole: it is cut off, and
  `session.resume` has its length (`Torn`). The plan in `plan/` has the
  plan digest (`Session.planNow`, which `unchanged` uses too), and the log
  begins with what its last anchor has (`Session.anchored`). The program
  is the one of `session.open` (`ErrOtherTool`): the manifest names one.
  Then `ResumeOptions.Check`, and only then is anything written: the
  files are opened again for appending (`reopenFiles`). A session whose
  last record is `session.close` or `session.abort` gets no other record
  (`Session.Ended`), and `Close` or `Abort` seals it. A session is opened
  at the time of its first record, also when it is created, so that a
  resumed one has the same manifest. The manifest lists a participant who
  was entered again once, and the report has each resume.
- `Session.Record(step, Entry)` adds a line to the transcript. `Entry` is
  closed: the types of `record.go`, as values (`isValue`: a pointer is
  refused, the records are told apart by their types). The caller gives
  the exported ones;
  `session.open`, `file.written`, `log.anchor`, `session.close` and
  `session.abort` the session writes itself. The line is synced when the
  call returns. A `Session` has a lock: a step and the screen may record
  at the same time.
- A record that was not written whole, also by a write that returned no
  error, is cut off again (`transcript.append`), so the next one follows the one before. When it
  cannot be cut off, `transcript.broken` refuses every later record.
- `step.start`, `step.finish` and `step.fail`, and the last record, have a
  `log.anchor` before them (`Session.bind`): the length and the SHA-256 of
  `xpki.log`, synced. A log that is not written stops a step from starting
  and from succeeding, and a session from being closed. A step that failed
  and a session that is aborted are recorded all the same, with a `check`
  named `log` that failed.
- `WriteFile` and `AddFile` take a file in `out/` or `in/` and record its
  digest (`Session.takes`); `AddFile` one that an operation wrote to
  `Session.Path`, which gets mode 0600 and must not be a link. A file with
  a private key (`filekind.PlainKey`) is `ErrPrivateKey`, but for
  `AddPlainKey`. `HANDOVER.md` is not taken: the session writes it.
- **No PIN.** Every text of a record is redacted, at any depth
  (`redacted`: the entry is copied through JSON, the copy is changed). A
  text that is a SHA-256 stays, unless all of it is a secret: a PIN of
  four digits is in one digest of a thousand by chance, and a digest with
  a mark in it fails its verification. `Session.Log` is a
  `logcapture.Capture`. The manifest and the report are made of the
  redacted records. The two streams are redacted at the seal.
- `Close` wants every step done (`ErrStepsLeft`) and every file as it was
  recorded: results, plan, transcript (`Session.unchanged`, `ErrChanged`),
  and no other file (`Session.strays`: one that `AddFile` refused stays
  where the operation wrote it). A refusal changes nothing. `Abort` checks
  none of it: the report names first the files that no record names, and
  which of them have a private key (`reportStrays`).
- `Session.seal` closes the files, writes the streams anew without secrets
  (a new file each, so a descriptor that is still pointed at the old one
  does not reach the evidence), then `REPORT.md`, then `manifest.json`,
  each by rename. The manifest says that a session is sealed. A seal that
  failed is repeated with the same call; `session.close` is recorded once,
  and a session that ended as closed cannot be aborted. The caller points
  the descriptors 1 and 2 elsewhere before.
- `Manifest.Files` is every file but the manifest and the report. A link
  in the folder is an error.
- A key is left over (`Session.leftOver`) when a session created it, or a
  failed step named it, in a provider, and no result has it and the
  operator did not destroy it (`Key.same`: by the URI, the ID or the
  label).
- `REPORT.md` and `HANDOVER.md` (a signing session only, at the close) are
  Markdown that is read as it is. Every value from outside goes through
  `quote`: in backquotes, with what cannot be seen and the backquote as
  escapes, so a subject cannot begin a line that looks like one of the
  report. The package cannot use `kit.Sanitize`, which is a screen's.
- `ReadHost` records of the environment the value of `SOFTHSM2_CONF` and
  the names of the credential variables that are set.

- **Verify** (`verify.go`). `Verify(ctx, VerifyOptions)` checks sealed
  sessions without a provider and returns a `Verified` for each folder:
  the `Seal` as the files have it, the `Findings` (a check of the
  `Verify*` constants and the problem), `Notes` of what was not
  checked, `KeysChecked` when the keys were read back, and `KeysRead`, the
  keys read back that are the keys of their results, which
  `ceremony verify --crypto` prints, 0 included. What cannot be read is a finding, not an error. The session
  is rebuilt from its transcript as a `Session` that writes nothing
  (`openVerifier`), so the checks use the code of the seal: `files`,
  `planNow`, `anchoredAt` (every anchor, not the last one), `manifest`,
  `report`, `readStrays`, `written`, `strays`. The manifest, its list of
  files included, and `REPORT.md` are compared byte for byte with what
  the program would write of the records: a change of how either is
  written is a new `Version`. A transcript is read as resume reads it
  (`readTranscript` refuses a type of a session that is not one), but a
  last line without its line feed is a finding. An anchor binds
  `xpki.log` and no other file (`anchoredAt`, which resume uses too). A file that a record names is as
  it was recorded last; a closed session has no file that no record
  names. The requests in `out/` and `in/` are parsed and their
  signatures checked. A file of them with a certificate or a request has
  PEM blocks of these types without headers, blank lines and, before a
  certificate, the comment `certutil.EncodeToPEM` writes for it
  (`pemBlocks`, `readFile`, `comment`). Each `step.finish` has the
  request or the certificate with its digest among the files its step
  wrote, and each result in `out/` is one its step makes
  (`checkResultKinds`): a root its certificate and a request of its key,
  a request step its request, a signing its certificate and after it
  issuers of the session or the plan, each signing the one before, a
  bundle certificates of the session or the plan (`known`), a CRL step the
  CRL of its `step.finish` (`madeCRL`); a CRL is signed by a certificate of
  the session or the plan, whose chain is followed, and is the next one
  after the CRLs the session took, with every entry of the last (`checkCRL`,
  `follows`), from `plan/` in DER too (`readDER`); the chain
  of each certificate in `out/` is followed by signature
  (`chainUp`, `maxChain`) to a certificate that signs itself or to a
  certificate in `plan/` (a CA from outside the plan, trusted as it is),
  and not checked at a time: a session is verified after its
  certificates expire. The records: an `approval` of the step before
  each `step.start` but of a bundle, with the operation of the start
  and, with `VerifyOptions.ApprovalDigest`, the digest of its request
  (`checkApproval`; the raw records are kept for it, `verifier.raw`); a
  closed session has every step done and the last record has the states
  the records make (`checkStates`); the kinds of the type of the
  session (`KindRoot` and the others, which `ceremony` uses too), no
  `key.created` in a signing session, a `key.created` of the key of each
  result of a request session, which has no file in `in/` and no
  certificate but a root its step's key signs. The links: an input that
  is among the folders has the recorded manifest digest, type, head and
  plan name, and each file in `in/` of a signing session is the file of
  that name in `out/` of an input, when every input is given.
  `VerifyOptions.PublicKey` reads the key of each result back: the
  caller gives it, `ceremony.PublicKeys` with the providers. A key
  without a URI is a note.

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
  a request and create nothing. A review has what the operator approves,
  for a certificate the certificate itself (`CertPreview`), and the
  request as it will run: the label the key gets is decided, so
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
  does not use the approval up. `Approval.Check` says the same without
  using it: a ceremony records the approval before the call that uses it.
- `CreateCSRRequest.KeyID` signs a request with a key that exists in the
  place of a new one: the key of a request step that failed after its key
  was made. The review describes the key (`keyThatExists`, a
  `cryptoprov.KeyManager`), which keeps its label and has the type and
  the size of the profile (`sameKind`); not with `Plain`.
  `SignCSRRequest.Chain` are files with certificates written after the
  certificate, read and pinned as the other inputs (`roleChain`), and
  shown in `SignReview.Chain`. A request with text that is not UTF-8 is
  not valid and has no digest (`checkText`): JSON writes every such byte
  the same way, so two requests would have one digest.
- A file that is read at the signature must have the digest of the review
  (`inputs.read`: `ErrInputChanged`), and a request without digests was
  not reviewed (`ErrNotReviewed`). A file is a regular file of at most 1
  MiB, looked at again when it is open, and read into one buffer
  (`readInput`): the content of a key file is cleared after use.
- **A CA configuration is its file and nothing else** (`inputs.config`),
  so that the digest of the file stands for it. The file is read once,
  and its content goes to the library (`pkiconf.ParseCAConfig`, over
  `authority.ParseConfig`, U8 of `xpki`): the path is not given to the
  library, so a variable or a `~` in it is not replaced and no other file
  is read. A value the library would take from a file or a store of
  secrets (`file://`, `secret://`, also behind a variable) is refused
  with `pkiconf.OutsideValueError`; a value under a key the library does
  not read is not taken, and is not refused. A variable of the
  environment in a value is replaced, in a CSR profile too, and one that is
  not set is an error. A file the
  library fails on with a panic is an error, and so is a profile that is
  empty.
- **The review of a certificate is the certificate** (`preview.go`,
  `signPlan.try`, `planRoot`; DESIGN.md, section 4.2). The library makes
  it without a signature (U9 of `xpki`), with the calls of the library
  the operations make, so no key signs before the approval, and what the
  library refuses is the error of the review (`libraryPreview`, with
  `previewFailed`; a panic is an error):
  - `ReviewSign` asks the issuer that `SignCSR` signs with
    (`authority.Issuer.Preview`, the same `signRequest`): the library
    takes the public key of the CA and signs nothing. The certificate
    differs from the one the key of the CA signs in its serial number and
    its signature, which is empty, and in its dates when the minute
    changes in between. A CA of any key is reviewed: no key is made for a
    review.
  - `planRoot` asks `authority.PreviewRoot`, in the review and again in
    `CreateRoot`, before the key is made: a request no review has seen
    makes no key for a root the library refuses. The key of that
    certificate is one nobody has the private key of.
  - `ReviewIssue` makes a request of the CSR profile with a key in memory
    (`pkiconf.Preview.Request`; the library checks the signature of a
    request) and asks the issuer about it (`checkIssuer`): a rule of the
    profile about the key or the names is found before the key of the
    request is made. That certificate is not shown.
  - `CertPreview` has the description of the certificate (`CertInfo`),
    its text as `CertInfo` of Inspect prints one with every extension
    (`print.Certificate`), and its PEM, with an empty signature. It is
    never written.
  - A profile that sets an extension as bytes is signed, whatever the
    extension.
  - The library logs no certificate for a review: it logs the ones it
    signs (`TestReviewSignsNothing`).
  - `previewed` compares the text of the preview with its PEM rendered
    again. `stableCertText` keeps the absolute dates and ignores only the
    relative durations that change with the clock (`TestPreviewAcrossMinute`).
  - The tests compare the whole certificate with its review (`agrees` in
    `review_test.go`: the subject, the issuer, the key, the algorithms,
    every extension in its order with its value, and the text), and count
    the signatures of the key of a CA: none at a review, one at
    `SignCSR` (`rules_test.go`); with the key of the CA on the SoftHSM
    token as well (`TestSoftHSMReview`).
  - Not shown: the dates of the certificate that is signed, which are of
    its own minute. The estimate of M3a.1 with the clock of the `Runner`
    is gone: the dates of a review are those of the certificate the
    library made.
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
- `SignCRL` (`crl.go`) signs the next CRL of a CA. The number is one more
  than the one of `Last`, every entry of it is kept, and the date is later by
  a second at least, for which it waits. `CheckCRL` refuses a last CRL that
  is not complete, has no number or is not signed by the CA. The next update
  is never after the certificate of the CA. As `SignCSR`, it takes the
  approval of the reviewed request, whose files have not changed since.
- A review warns (`Warnings`) about a key of a CA that is or will be in a
  file in plain, a signing certificate that is not one of a CA, that is
  not valid now, or that allows no CA below it for a CA profile.
  `ops.Warnings` says the same about what was made. The warnings go by
  the clock of the `Runner`; the library dates a certificate, the one of
  a review too, with the clock of the machine.
- `ReviewIssue` is `ReviewCSR` for a certificate that is issued in a row.
  It also checks what `ReviewSign` checks, with a request made in memory
  in place of the one that does not exist yet (`checkIssuer`), and that
  the signature signs the request that is written. `Profiles` lists the
  profiles of a CA configuration for a form (`ProfileInfo`: the name, the
  description, whether it is one of a CA).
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
  command). `Pending` has `softhsm install`, which this program does not
  offer; `PendingXPKITool` is empty. `parity_test.go` compares the tables with the `kong`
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
  files of the streams are searched for registered secrets before a ceremony
  session is sealed (`evidence.Session.Close`).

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
- A row (`Row`, which the Ceremony workspace draws the log of a step
  with) has the time of day, the level letter, the package, the message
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
  person types. `tea.Quit` ends the drive. 500 steps without rest fail
  the test.
- `Run` drops a timer without running it and runs every other command to
  its end. No time of a clock decides what a test sees: a command that
  works is waited for however busy the machine is. (Until 2026-12-10 a
  command that did not return in 50 ms was taken for a timer, and a test
  of any screen failed at random on a busy machine.) A timer is known by
  the function it was made in (`IsTimer`, `timers`): `tea.Tick`,
  `tea.Every` and the blink of a cursor, taken at the start from commands
  the libraries make, so that the names are the ones of the versions in
  `go.mod`; `TestTimers` says when a new version makes them elsewhere. A
  command that waits for something a test does not give has to end by
  itself, as the wait of the Logs workspace does with a context that has
  ended; after `commandLimit` (a minute) `Run` panics with its name.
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
  of the log, the provider, the working folder, a request to cancel, a
  request to show another workspace (`kit.ShowMsg`), whose message a test
  gives to that workspace itself, and the marker of the header.
  `kit.ProviderMsg` and `kit.WorkDirMsg` are given to the workspace too, as
  the root model gives them to every workspace; `kit.SessionMsg` is not.
  `Notices`, `Provider` and `Session` read the returned messages.
- `Holds(v, secret, skip...)` returns the paths of the texts in a value
  that contain a secret, through pointers, interfaces, unexported fields,
  slices and maps. A test of a workspace that is given a PIN shows with it
  that the model does not keep the PIN. It does not see what a function
  has captured; `skip` are the pointers it does not follow, such as the
  manager, whose token has to know its PIN.

### `internal/release`

The files of a release (`Documentation/release.md`): the archives,
`checksums.txt` in the format of `sha256sum`, and `checksums.txt.minisig`,
the signature of minisign (decision D4). Nothing here reads a file or
imports Bubble Tea: the caller gives the bytes. Release 2 checks an
upgrade with it (DESIGN.md, section 13).

- `minisign.pub` is the public key of the releases, compiled in with
  `go:embed`; `Key` parses it once. Its ID is pinned in the tests
  (`releaseKeyID`), so a new key is a change of the tests and of
  `release.md`. The secret key is not in the repository.
- `PublicKey.Verify` checks a signature of minisign in both formats: the
  default one, which signs the BLAKE2b-512 of the file (`ED`), and the
  legacy one (`Ed`). It refuses a signature of another key
  (`ErrOtherKey`) before anything else. It checks the global signature,
  so that the trusted comment, which names the version, is the one that
  was signed.
- `Verify` checks the signature of a checksum file with the compiled key
  (`VerifyWith`, to which the tests and the tests of an upgrade give another key), then parses the file,
  and returns the trusted comment: the caller compares it with the version
  it asked for. It refuses a signature in the legacy format
  (`ErrLegacy`), as `minisign -H` does: a release is prehashed.
- `ParseChecksums` reads the digest by its length, so a name may hold the
  separators, and accepts the name of a file alone: valid UTF-8, not a
  folder, not `.` or `..`, no separator and no control or invisible
  character, each name once (`ErrNotChecksums`). A hostile name is refused
  and quoted in the error, so it comes out escaped.
- `TestReleaseDir` checks a folder of a release, and is skipped without
  `XPKITUI_RELEASE_DIR`. With `XPKITUI_RELEASE_VERSION` the archives must
  be the three of the version, with `XPKITUI_RELEASE_SIGNED` the
  signature must verify with that trusted comment, and with
  `XPKITUI_RELEASE_PUBKEY` it verifies with that public key in place of the
  compiled one (a candidate, or the release that brings a new key, which
  the previous key signs). The workflow of a release runs it on the
  checksum file it writes, and `scripts/sign-release.sh` on what it signs.
- `testdata/` was made with minisign 0.12 (`testdata/README.md`): a key
  of the tests with signatures in both formats, and a signature made with
  the key of the releases.

### `internal/upgrade`

Release 2 (DESIGN.md, section 13). It asks only when it is called:
`NewClient` sends nothing, and nothing calls it at the start.

- `Client.Latest` asks `GET /repos/effective-security/xpkitui/releases/latest`
  of the API (`ClientOptions.API`, `DefaultAPI` when empty) with the
  headers GitHub documents. The proxy is the one of the settings, or of
  the environment; a request ends after the timeout of the settings
  (`DefaultTimeout`, 10 seconds, when none; `internal/app` gives the
  timeout of About, `ops.SettingTimeout`: `ops.DefaultHTTPTimeout`, as
  About shows it, for none, and the longest duration for a number of
  seconds of the state file that would overflow), or with
  the context of the caller. Its idle connections are closed when the
  request ends: a check is one request. A redirect is followed to HTTPS or the scheme of the request
  only, five at most (`safeRedirect`). An answer is read up to 1 MiB.
- A draft, a pre-release, or a tag that is not `v<major>.<minor>.<patch>`
  (`ReleaseVersion`) is refused, so the tag that is drawn is one; a 404
  is `ErrNoRelease`, and a 403 or 429 says the limit of requests may be
  reached (`ErrRefused`). The status is named by its number and the text
  of `net/http`, not by what the server sent.
- `Compare` orders the version of the build and a tag as semantic
  versions (`golang.org/x/mod/semver`): a build of a commit after a tag,
  `v0.1.34-dirty` or a pseudo-version, is a pre-release of the next
  version. A build without a version (`devel`) is `ErrNotRelease`, and
  `Check` gives it as `Status.Unknown`.
- `Status.Text` is the sentence the command line prints and About shows;
  `Release.Page` is the address of the page of the release, made from the
  tag and not taken from the answer.
- `Installer.Upgrade` (M8.2) installs the latest release when it is newer
  than the build, and downloads nothing otherwise (`ErrUpToDate`,
  `ErrOlder`, `ErrNotRelease`). It downloads `checksums.txt` and its
  signature (1 MiB each at most) and verifies them with the key
  (`release.VerifyWith`, the key of the releases in `NewInstaller`); the
  trusted comment must be `xpkitui <tag>`, so that an older checksum file,
  or one of a candidate, is refused (`ErrWrongRelease`). Only then is the
  archive of the platform (`ArchiveName`, `Platform`) downloaded, 256 MiB
  at most, to a file next to the executable, and checked against the
  checksum file. The binary, the regular file
  `xpkitui_<tag>_<platform>/xpkitui` of the archive (`extract`), is
  written next to the executable with its mode, synced and closed, run
  with `--version` without an environment (`runs`, 30 seconds; it must
  report the tag, or it is `ErrDoesNotRun`; a run the system refuses as
  busy, `ETXTBSY`, is tried again, since a fork of another goroutine may
  hold the file until it runs its own program, golang/go#22315; a run
  that was stopped is the error of the context), and renamed over it
  (`replace`). The executable is linked to a name of the upgrade first,
  so that its name is never missing, and the link is renamed to
  `xpkitui.old` after the rename: an earlier one is replaced only then,
  and when it cannot be, the previous one keeps the name of the link
  (`Result.Old`). The rename holds the lock of the folder (`lockDir`,
  flock; none where there is no flock) and is made only when the
  executable is still the one that ran when the upgrade started
  (`os.SameFile`), or it is `ErrReplaced`: an upgrade that waited does
  not put an older release, or its copy of the previous one, over
  another.
  Where the file system has no links (`noLinks`: `EPERM`, `EXDEV`,
  `ENOTSUP`), the executable is renamed to `xpkitui.old` and back when
  the rename fails (`replaceWithoutLink`; `ErrHalfway` names where it is
  when it cannot be moved back). Every file the upgrade wrote is removed
  by a `defer`, and the executable is not touched before the rename.
- `Installer.Ready`, when it is set, is asked once the release is known
  to be newer (before the probe of the folder, a download or a copy), and
  again under the lock of the folder after the check of the executable,
  just before the rename; its error stops the upgrade as it is. Nothing
  asks it when there is nothing to upgrade.
- The refusals of M8.4 (`manual.go`): a folder of the executable that
  cannot be written, found by a file created and removed there
  (`Installer.writable`) after the version is compared and before a
  download or a copy (`ErrNotWritable`, for a permission error or a
  read-only file system; the reason of the system without the name of
  the probe), and `ErrOlder` and `ErrNotRelease`, are returned as a
  `Manual`: the release, its archive, the binary in it (`Manual.Binary`),
  the executable, and for `InstallFrom` its files (`offlineManual`), which
  `errors.Is` still finds by its reason. The probe is of the folder: an
  executable that cannot be renamed over in a folder that can be written
  fails at the rename. A read-only file system is `readOnly`
  (`readonly_unix.go`, `EROFS`; `readonly_other.go`).
- `Installer.InstallFrom` (M8.3, `offline.go`) is the upgrade without a
  network, from the files of `xpkitui upgrade --from <archive>
  --checksums <file>`: the checksum file and its signature, next to it as
  `<file>.minisig` (`release.SignatureSuffix`), 1 MiB each at most, are
  verified as in `Upgrade` (`verifyRelease`): the release is the one the
  trusted comment names, `xpkitui <tag>` and nothing more, and it must
  be newer than the build (`newer`, which `Upgrade` uses too). It need
  not be the latest, which only a network tells: an older signed release
  on the media is the operator's to see, from the tag it prints. The
  archive must have the name of that release for the platform
  (`ErrWrongArchive`; the name of a link given in its place is the one
  checked), and the checksum file must list it (`ErrNoArchive`) before
  it is copied next to the executable, 256 MiB at most; from there it is
  `install`, as a downloaded one: the digest is checked on the copy, so
  what was checked is what is installed. The files that were given are
  only read, opened without waiting (`openFlags`, `O_NONBLOCK` on unix)
  and refused when they are not regular files (`openRegular`): a FIFO
  would wait for ever.
- A file of a release is downloaded from an address of HTTPS, or of the
  scheme of the API for a test server (`Client.download`), with a size
  the limit allows, within `DownloadTimeout`; an answer that is cut or
  longer than the limit is an error. The address and the size are what
  GitHub said: what a file is, the signature and the digest decide.

### `internal/upgrade/upgradetest`

Imported by tests only (`internal/upgrade`, `internal/app`).

- `Signer` signs a checksum file as `minisign -S` does, in its default
  format, with a key the test makes; `Signer.Key` verifies it, in place
  of the key of the releases (`upgrade.Installer.Key`).
- `Release` returns the files of a release: the archive of each platform
  as `make release` builds it (`ReleaseArchive`), with the binary of
  `Binary`, a script of the shell that reports its version as
  `xpkitui --version` does, `checksums.txt` and its signature with the
  trusted comment `xpkitui <tag>`. `Archive` and `Checksums` make a broken
  one.
- `NewServer` is a GitHub with that release: the latest release with the
  addresses and sizes of its files (`Options.Sizes` says other sizes), and
  the files. `Options.Mirror` redirects a download to a server of another
  host, as GitHub does; `Options.Cut` sends half of a file and closes the
  connection; `Options.Stall` sends half and waits until the request
  ends, after it closes `Options.Stalled`. `Server.Downloads` counts the
  downloads.

### `internal/version`, `internal/testenv`

Taken from `xpki`. `version.Current()` returns the version linked in by
`make build`, or what the Go build recorded.

`testenv` gates a test on an external fixture. `RequireSoftHSM` returns the
token configuration of `make hsmconfig` (`~/.xpkitui/softhsm_unittest.json`)
and points SoftHSM at the `softhsm2.conf` of the fixture; `RequireTCP` asks
for a local-kms container of `make start-local-kms` (`LocalKMS` and
`LocalKMS2`, the ports 14565 and 24566). Without the fixture the test is skipped, or fails when
`XPKI_INTEGRATION=required`, as in CI. The gated tests are in
`internal/provider` (`provider_pkcs11_test.go`, `provider_aws_test.go`),
`internal/ops` (`ops_pkcs11_test.go`), `internal/ceremony`
(`dev_pkcs11_test.go`, which needs both fixtures) and
`internal/tui/screens/keys` (`keys_pkcs11_test.go`). A file that needs a provider has the build
constraint of that provider, so it is not in a build that leaves the
provider out. `RequireSoftHSM` gives a test the token to itself: it takes
the lock of the fixture (`softhsm.lock` next to its configuration,
`lockFile`, a no-op where there is no flock) until the test ends, across
the test processes of `go test ./...`, since a listing of the token fails
when another test destroys a key during it. A gated test that creates keys on the token of the fixture,
which other tests and `xpki` share, gives them a label of its run and
destroys them at its end.

## Tests

| What                             | Where                                                                                            | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| State file                       | `internal/state/state_test.go`                                                                   | Round trip in a temporary directory, strict decoding                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Frame, sanitizer                 | `internal/tui/kit/*_test.go`                                                                     | Exact sizes, table of hostile inputs, `FuzzSanitize`; the bar of nine workspaces at 80 columns for each open one (`tabs_80.golden`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| File browser                     | `internal/tui/kit/browser_test.go`                                                               | A temporary folder; hostile names; 2000 entries                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Viewer, tree, panes              | `internal/tui/kit/viewer_test.go`                                                                | Scrolling, lines longer than the window, the search, hostile text; golden file of a tree                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| File kinds                       | `internal/filekind/*_test.go`                                                                    | Objects made with `crypto/x509`; a pipe; a large file                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Picking and saving               | `internal/tui/screens/home/pick_test.go`                                                         | Keys through the browser to the state file on disk                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Root model                       | `internal/tui/model_test.go`                                                                     | The marker of a session in the header, a late one, hostile text in it, its clear (`TestSessionMsg`); fake workspaces, golden files at 80x24 and 120x40; every key of the workspaces, with a workspace that keeps them; a provider, a level and a working folder that arrive late |
| Forms                            | `internal/tui/form/form_test.go`                                                                 | A model around a form that keeps what it reports; one key per drive, because huh moves between fields with commands; a form under the root model is in `internal/tui/model_test.go`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Workspaces                       | `internal/tui/screens/*/*_test.go`                                                               | Golden files, hostile and long paths                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Providers workspace              | `internal/tui/screens/providers/*_test.go`                                                       | `screentest.Drive` over a `provider.Manager` with the token of `providertest`: the module confirmation, a PIN that is in no view, golden file, log or state file, and in no field of the model after the form (`screentest.Holds`); a wrong PIN that is tried once. `wizard_test.go`: a configuration of each kind written through the forms, opened and checked; a PIN that is written is in the file and in no view; a configuration with an error is not written; a crypto configuration that is new, and one that is changed with its diff. `validate_test.go`: the three levels, a hostile key, files that are no configuration                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Keys workspace                   | `internal/tui/screens/keys/*_test.go`                                                            | The same; a key of each algorithm made, described and destroyed in the in-memory provider through the form; pages and filters; hostile labels and tags. `keys_pkcs11_test.go` does it on SoftHSM (gated)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Sign workspace                   | `internal/tui/screens/certs/certs_test.go`, `forms_test.go`                                      | The same over the in-memory provider and the token of `providertest`: golden files of every page; a hierarchy made through the forms and checked with `crypto/x509`; everything but the word at each approval, after which no key and no file is there; the source of the package, in which only `approve` names a function that signs; a file that changes between the review and the approval; an operation the root model does not start; a change of the providers at each moment; the word of one approval that arrives at the next one; Issue with the name of its CA for its files; every value of every page with hostile text; the lines only some reviews have (extensions, policies, addresses of the CA); a small screen; the requests the values of a form become, and what a form refuses                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Inspect workspace                | `internal/tui/screens/inspect/inspect_test.go`, `fetch_test.go`                                  | `screentest.Drive` over a folder with a file of every kind and the server of `pkitest`: golden files of the pages at 78x19, 118x35 and a wide body; pasted text, with the line ends of a terminal; a key that is not shown; the filter, the tree, the issuer of a response; Validate with and without requests; the addresses shown before a fetch, and the count of the requests the server got; cancellation and late results; what is saved; a certificate and a file name with escape sequences on every page. A read that prints every extension is waited for (`read`, `again`): the driver would take it for a timer under the race detector                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Profiles workspace               | `internal/tui/screens/profiles/profiles_test.go`                                                 | `screentest.Drive` over a folder with a profile that has a finding, the root profile and the CA configuration of `trustyca`; golden files of every stage; the editor is a function of the test (`Options.Exec`); a file whose name and content have escape sequences; a file that is read-only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Ceremony workspace | `internal/tui/screens/ceremony/ceremony_test.go`, `rehearsal_test.go`, `session_test.go`, `steps_test.go`, `failure_test.go`, `close_test.go`, `decisions_test.go` | Golden files at 80 by 24 and 120 by 40 of the start page, the templates, the form, the draft, a plan with a finding chosen, a rehearsal and a rehearsal compared with the one before, the start of a request and of a signing session, the form of a preflight, one that failed and one that passed; a request session of a new plan on `inmem` (`TestSessionRequest`): only the entries of its type, no entry or no input refused, the folder picked, a preflight without the time that fails and blocks the steps (`ErrPreflight`), answered again and passed, both runs in the transcript; a signing session that takes a sealed request session picked in the browser, a folder that is no session refused, and passes (`TestSessionSigning`); a module confirmed and the PIN of a token of `providertest.HSM`, known to the redactor before the login, one login, and a module not confirmed that loads nothing (`TestSessionProviders`); a plan with an error, none of the entries of a session and no manager (`TestSessionRefused`); a plan file changed before the providers are read and while the operator confirms them, which loads nothing (`TestSessionPlanChanged`, `TestSessionProviders`); a rehearsal run to its end in the folder of the test, its certificate handed to Inspect, a plan changed after it (stale, compared entry by entry, seen when the workspace is shown again), a run that fails, is cancelled or meets a plan broken since its check, a result that is late, hostile text from a rehearsal escaped; each template made and written on `inmem` (and the one with a CA from outside on a token of a module that is not there); a PIN of a copied token configuration not drawn and given to the redactor; the links handed to a Profiles workspace, which opens the file with its use and line; a plan that changed, that is not read, that is gone; hostile text from a plan and a copied file escaped; the steps of a request session of a new plan on `inmem` reviewed, refused without the word, approved and run to the end, with the marker of the header at each step and the approvals in the transcript (`TestStepsRequest`), and of a signing session on its sealed request, with its bundle run without a word (`TestStepsSigning`); a step that fails, with its left-over key, a check and an error with hostile text, and a step that did not run (`TestStepFails`); the page while a step runs, the log of the session, its cap and a wait of a session that is gone (`TestStepRunning`, `TestStepLog`); the log and the streams of the session attached when it opens, a refusal of the streams shown, the detach kept with the session (`TestAttach`); golden files of a review, a bundle, a run, a result and a failure, without the times, labels and digests that change; driven by the points of the engine (`plan.Options.Fault`): a root step that fails after its key was made, run again with a new key and approval, and its left-over key destroyed when its label is typed, another label refused (`TestFaultRetry`), a request step failed once at each of the six points and run again (`TestFaultEveryPoint`), an abort without a reason refused and one with a reason sealed, the log detached before the manifest is written, the header cleared (`TestAbort`), an abort whose seal fails in a folder that cannot be written, nothing attached again, and sealed with `a` and the first reason (`TestAbortSealFails`), two keys left over and the one destroyed chosen with `down`, the label of the other prompt not taken (`TestDestroyChoice`), the inputs of a session that goes on (`TestResumeInputs`, `TestInputsNextTo`), a folder with a hostile name that cannot be read (`TestSessionsList`), a step stopped by a panic as a killed program leaves it, the session listed in a new workspace, resumed with its providers, its interrupted step failed, the preflight again and the step run (`TestResume`); golden files of the list of the sessions and of a sealed session; the close of a request session from the screen, the log detached before the seal, the head of the transcript and the digest of the manifest on the screen and in the lines kept for after it equal to those `evidence.Verify` reads, and its verification on the screen (`TestClose`), a signing session closed and verified with the request session it took, and the verification failed when a byte of that one changed (`TestCloseSigning`), a close whose seal fails sealed again with `enter`, without the preflight again (`TestCloseSealFails`), a close whose check fails on a changed request, recorded, the session open with its log attached again (`TestCloseCheckFails`), a sealed session of the list verified after a byte of its report changed (`TestVerifyList`); golden files of the close, a closed session and a verification; every decision between the steps of a request session, in order, each before what it starts, with none of what was typed, and the session verified after them (`TestDecisions`), a bundle left (`TestDecisionBundle`), a review and a close whose record failed, recorded again by the next, and a late record (`TestDecisionNotRecorded`), the network of the workspaces off from the open of a session of a plan without network to its close and to its abort (`TestNetworkOff`) |
| A glance at a session            | `internal/evidence/glance_test.go` | A session that goes on, a torn last line, a broken transcript, an aborted session, and the list of a folder without what is no session (`TestLook`) |
| The review of what is signed     | `internal/tui/review/review_test.go` | The CA field, the provider name, the question of each kind of signing (`TestAsk`), the warnings |
| Findings on the screen           | `internal/tui/findings/findings_test.go`                                                         | The summary by severity; a finding with escape sequences in its file name, message and suggestion comes out escaped, wrapped to the width and whole                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Provider session                 | `internal/provider/provider_test.go`, `module_test.go`, `module_held_test.go`                    | The in-memory provider and the token of `providertest`; the gated files open SoftHSM and local-kms. `TestModuleIsLoadedAsItWasChecked` changes the path of a module between the check and the load (a file renamed over it, a link changed, the file removed): the file that was checked is loaded; a file that is written into gives no tokens. `TestHeldModule`: the name of the open file and the copy; the gated `TestSoftHSMModuleTokens` loads SoftHSM under both                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Configuration files              | `internal/pkiconf/*_test.go`                                                                     | A test for each rule of DESIGN.md, section 6.1, on files in a temporary folder; the attributes AWS KMS refuses against its loader (`providerconf_aws_test.go`), the key ring against the loader of Cloud KMS (`providerconf_gcp_test.go`); no PIN in a finding; a configuration of each kind written and read with `cryptoprov.LoadTokenConfig` and `loader.Load` (`TestWizardConfigurationLoads`), and opened with the token of `providertest`; a crypto configuration changed with its comments kept, and written from its values when it cannot be; the save: a file that exists, one that changed after the plan, the `.bak` copy, mode 0600; the lint of profiles (`profile_test.go`): the `trustyca` profiles of 2026-12-08 give one error for each key in capitals (`TestTrustyCAProfiles`), a test for each rule of DESIGN.md, section 7.1, every profile the library refuses named in every run, a value from another file not read (`TestCAConfigOutsideValue`), the steps of the `trustyca` bootstrap paired with its profiles; the preview (`preview_test.go`): the chain of `trustyca` previewed and verified, the profile with `O:` in capitals previewed without an organization, what a profile refuses, a request that exists; the stand-in of an issuer (`standin_test.go`): one request signed by a key and by its stand-in, for RSA, ECDSA and ML-DSA keys, gives the same certificate but for the serial number and the signature. `TestPreviewIsTheCertificate` in `internal/ops/preview_test.go` compares every preview with the certificate `CreateRoot` and `SignCSR` make of the same files; editing (`editfile_test.go`): every `trustyca` profile with one field changed differs in one line (`TestEditTrustyCAProfiles`), keys and list items added and removed with comments, empty lines and line ends kept, what is written from the tree and why, JSON in the order and the indentation of the file, a value with an escape sequence, the save with its copy, its mode and a file that changed. `files_test.go`: the backup of a configuration others could read is for the owner (`TestBackupIsNotForOthers`, `TestBackupOfAPlan`); a save whose second file fails takes the first back (`TestSaveIsAllOrNothing`, which fails the rename of the package and does not run in parallel); `TestStagedFile` |
| Ceremony plan                    | `internal/ceremony/*_test.go`, `internal/pkiconf/tree_test.go`, `redact_test.go`                 | A plan in a temporary folder with a crypto configuration of three providers, a CA configuration and CSR profiles, which has no finding; `TestRules` changes it once for each rule of ceremony.md, section 4, and compares the rule, the severity, the line and the message, and that nothing else is found; a CA that is not in the plan (`TestExternalIssuer`); the plan of ceremony.md with the profiles of `ops/testdata/trustyca` (`TestExamplePlan`); the digest against the listing of `sha256sum`, changed by every file the plan names and by no other, and the same for a plan and its copy without the PIN (`digest_test.go`). Every check of the fixture asserts that no finding and no file of a report has the PIN, and that a message is one line                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Ceremony rehearsal | `internal/ceremony/rehearse_test.go`, `template_test.go`, `compare_test.go` | `TestFindRehearsal`: none, of this plan, of an earlier version, of another version of the program, a link out of the folder, no output folder; `TestFindPlace`: a folder that is missing, empty, a rehearsal, and six that are something else, each rehearsed into; `TestCompareRehearsals`: the same plan twice, a changed profile (its request and certificate, and the issuer of the next CA), an entry new and gone; `TestExtensionName`. The plan of `newEngine` is rehearsed and run with its rehearsal: every step passes `rehearsal`, the rehearsal wrote no key and no URI, its sessions are removed, a rehearsal again replaces `rehearsal/`, and the plan digest stays (`TestRehearse`). A profile changed after the rehearsal is `ErrNotRehearsed` for `ReadRehearsal` and for both sessions, and so is an `expect.json` of another version, plan or entries, or with an unknown field or anything after its object (`TestNotRehearsed`). A rehearsal with another subject, key or path length fails the step of a request session and of a signing session (`TestNotAsRehearsed`). The plan in memory with a key in plain (`TestRehearseInMemory`), a CA from outside the plan (`TestRehearseExternalIssuer`, and with ML-DSA `TestStandInMLDSA`), its extensions (`TestStandInKeepsExtensions`) and two key files of it (`TestStandInForTwoKeyFiles`), what is refused, and a step that fails. A plan file that is a link into `rehearsal/` (`TestRehearsalFolderIsReserved`), an interrupted replacement (`TestRehearsalRecovers`), a certificate cut by its issuer on two days (`TestLifetimeOfIssuer`), and the unused provider of a key in plain (`TestRehearsePlainKeyProvider`). Each template is rehearsed in `TestTemplatePlans` |
| Ceremony resume | `internal/ceremony/kill_test.go`, `resume_test.go`, `internal/evidence/resume_test.go` | `TestResumeAfterKill` runs the test binary again as a child (`TestMain`, `stopInStep`): a request session of the plan in memory, killed with `Process.Kill` at the checks of its step `l1`, after its key and its files were recorded; the session is resumed in the test, its step runs again with a new key (the one of the child is gone with it, and is left over), it is closed and a signing session takes it. In one process a step is stopped by a fault that panics (`stopAt`, `runStopped`): a request that signs again with the key it made (`TestResumeRequest`), a root with a fixed label whose left-over key is destroyed first (`TestResumeFixedRoot`), a stop between two steps (`TestResumeBetweenSteps`), a signing session with its inputs, and refused with none, another plan digest or as a request session, with nothing written (`TestResumeSigning`), a sealed session and one without its manifest (`TestResumeSealed`), and a plan in memory with an issuer in plain (`TestResumeInMemory`). In `evidence`: a resume and a close with one chain (`TestResume`), a torn record (`TestResumeTorn`), a session that ended before its seal (`TestResumeEnded`), every type of record read back as it was written (`TestResumeEveryType`), a check that refuses with nothing written (`TestResumeCheck`), and 16 cases that are refused (`TestResumeRefused`, `TestResumeAfterTheLastRecord`) |
| Ceremony preflight | `internal/ceremony/preflight_test.go`, `internal/ops/offline_test.go` | Each check fails once with every other passing (`fails`): the tool without its version, a clock not confirmed and ten minutes off, a plan not rehearsed and warnings not acknowledged (`TestPreflightWarnings`), a session folder of mode 0750, no operator, an unknown role, an empty, too long or escaped name, an online runner of a plan without network (`TestPreflightRequest`); a module not confirmed (`TestPreflightModules`); keys with a planned label (`TestPreflightRequest`), and a listing of keys cut by the limit of pages (`TestPreflightLabelsCut`); a changed file and a changed manifest of an input session, a changed request in `in/`, a key reference of an issuer that leads to another key (`TestPreflightSigning`); a request from outside the plan with no digest, another digest and a bad signature, and a key reference to a provider that is not loaded (`TestPreflightOutsideRequest`); a key in plain of an issuer that changed (`TestPreflightPlainIssuer`). A step before the preflight is `ErrPreflight`, and a rehearsed plan needs no acknowledgment (`TestPreflightRehearsed`). The helpers `answers` and `pass` give every other session of the tests a preflight that passes. In `ops`, an offline runner refuses the fetches and the online validation (`TestOffline`), and so does one whose `NetworkSwitch` is off, until it is on again (`TestNetworkSwitch`). |
| Ceremony sessions | `internal/ceremony/session_test.go`, `guard_test.go`, `faults_test.go`, `inputs_test.go`, `internal/ops/retry_test.go` | A plan of a root, two issuing CAs and a bundle on a token of `providertest.HSM` (`newEngine`), with a clock a second later at each call. `TestCeremony` runs a request session and a signing session to their seals and asserts that the only certificate of the request session is the root, signed by the key its step created, and that the signing session has no `key.created`. The guard keeps the interfaces of a provider and refuses what its session may not do (`TestSigningGuard`, `TestRequestGuard`), and so do the runners of the sessions with a reviewed and approved request (`TestSigningSessionCreatesNoKey`, `TestRequestSessionLoadsNoKey`). `TestNoSignatureWithoutApproval`. `faultyProviders` fail the token at `generate`, `identify`, `export`, `getkey`, `sign` and `keyinfo`, and `core.fault` (`Options.Fault`, `TestOptionsFault`) fails the engine at each of its points (`PointApproval`, `PointStart`, `PointRun`, `PointFiles`, `PointChecks`, `PointFinish`): every point of a root, a request and a signing step is failed once, then the step runs again to the close, or the session is aborted (`TestRootFaults`, `TestRequestFaults`, `TestSigningFaults`). A plan in memory with a key in plain, a CA and a request from outside the plan, the inputs that are refused, and the options that are refused (`inputs_test.go`). In `ops`: `Approval.Check`, a request signed again with its key, and a chain (`retry_test.go`); a close whose seal fails after its last record runs no step, is not aborted, and is sealed again by `Close` (`TestCloseSealedAgain`); decisions recorded with their step, refused after the end, and a session with them verified (`TestDecide`) |
| CRLs of a ceremony | `internal/ceremony/crls_test.go`, `internal/ops/crl_test.go`, `internal/tui/screens/ceremony/crl_test.go`, `internal/evidence/verify_test.go` | `TestRehearseCRLs`: a first CRL and a second one that revokes a certificate, taken in order by `importer`, which repeats the rules of `trustyca`; `TestCRLSession`: the steps, the evidence, and a later session that takes the last CRL from it; `TestExternalCRL`: a CA that is not in the plan, and `TestExternalLevel1CRL` one that did not sign itself; `TestExternalCRLFiles`: a key next to a certificate, files in DER; `TestResumeCRL`, `TestCRLFaults`; `TestVerifyCRL`: CRLs that do not follow the last one; `TestAddresses` |
| Ceremony of `etc/dev` | `internal/ceremony/dev_test.go`, `dev_aws_test.go`, `dev_pkcs11_test.go`, `dev_crypto_test.go` | `TestDevFiles` checks both emulator endpoints and the profiles and CSRs of `ceremony/ca-config.bootstrap.yaml` and `certs/ca-config.l2.yaml`. `newDevCeremony` copies the plan with unique key labels. `runDevCeremony` rehearses, runs and verifies the linked request and signing sessions and checks the chain and bundle. `runDevFixtures` checks key URIs, output permissions and secrets, then `destroyKeys` checks counts and removes run keys. Root and L1 use kms1, L2 uses kms2. `TestDevCeremonyOnKMS` also matches L2’s key to its certificate through a separate kms2-only session. Alternatives use SoftHSM for all three or just Root. The in-memory run needs no fixture. |
| Ceremonies of `etc/prod` | `internal/ceremony/production_test.go` | `TestProduction` runs the four ceremonies of `etc/prod/README.md`, each from a plan of its own, on two machines (`machine`: a `providertest.HSM`, a manager and folders of its own): the root, the request of the Level 1 CA, its signature by the root and the signature of a Level 2 CA whose key is on neither, the last two from `TemplateSign`. The subjects, path lengths and validities, the chain with `crypto/x509`, and with `openssl verify` when openssl has ML-DSA (3.5). `TestProductionFiles`: the plans as they are have findings of the machine only, and the profiles of the templates. `TestTemplateSign`, `TestTemplateSignRefused`, `TestNeedsInput` |
| Plan templates                   | `internal/ceremony/template_test.go`, `draft_test.go`                                            | A site in a temporary folder: a crypto configuration with a token and a KMS, the certificate and the key reference of a CA. Each template gives a draft without a finding, whose files are compared with golden files (`testdata/templates`, `go test ./internal/ceremony -update`), and the folder it writes is checked again: the same plan, files and digest, modes 0700 and 0600; `issue` makes every certificate of the plan with `pkiconf.Preview`, and the plan is rehearsed (`Rehearse`): its CAs have the subjects and path lengths of the template. Values YAML would read as something else come back as they were typed (`TestDraftValues`); a file that is not what it is taken for, a key in plain among them, is not copied and is in no error (`TestDraftNotCopied`); a PIN of a copied token configuration is in the copy and in nothing that is shown; a key reference with a PIN is not copied; a save that fails leaves nothing, and a draft that was changed after its check is not written (`TestDraftSave`); a link, a folder or a file that is in the new folder already, and a path that leaves it (`TestWriteInto`, `TestOpenMade`). `TestKeyURIWithAPIN` in `lint_test.go`: a `pin-value` in the query or in the path of the URI of a key is an error, is redacted, and leaves a report without files                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Evidence of a session              | `internal/evidence/*_test.go` | Sessions in a temporary folder with a clock of the test; the transcript, the manifest, the report and the handover are golden files (`go test ./internal/evidence -update`). `chain` reads a transcript without the code of the package, and every anchor is compared with the log. `TestNoPIN` searches every file of a session for a PIN that is written in a configuration and one that is typed, after a library printed and logged both. A transcript whose file fails (`failing`): a part of a record, a sync, a truncation; a seal that fails at each file and is repeated (`TestSealAgain`); files that were changed or that no record names (`TestNotClosed`, `TestStrays`); another folder at the name of the session (`TestCreateErrors`); a pointer as an entry (`TestEntryValues`); a descriptor that still writes after the seal (`TestSealedFilesStay`); hostile text in the report (`TestHostileReport`) |
| Operations                       | `internal/ops/ops_test.go`, `certs_test.go`, `review_test.go`, `rules_test.go`, `inputs_test.go` | Table tests on the in-memory provider and a provider that answers in pages; `ops_pkcs11_test.go` on SoftHSM (gated). `certs_test.go`: the approval (missing, of another request, used twice); the development hierarchy of `trustyca` from the files in `testdata/trustyca`, the root with `CreateRoot`; a file that changes after the review; the key of a CA in a token with another serial. `review_test.go`: certificates signed with profiles that take, add and leave out what a request has and that set extensions as bytes, the whole of each compared with its review (`TestReviewIsTheCertificate`, `agrees`); a request and a root the library refuses, refused before a key is made; `rules_test.go`: a rule of a profile about the key and the names, found at the review of a root, of a signature and of a certificate issued in a row, with no key made and no signature of the key of the CA, and a CA key nothing stands in for; a session that changes between a review and its operation; a file that cannot be written when the key exists; text that is not UTF-8; requests of another program with a name twice and with a name that is not valid, the second also given to the library; output files that are input files, by name and by a link. `inputs_test.go`: a CA configuration with a value from another file, which is never read; a path the library would change; a file the library panics on                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Parity with `hsm-tool`           | `internal/ops/parity_test.go`                                                                    | The `kong` model of the tool against `ops.HSMTool`; a copy of the command line with other flags has to give the differences                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Parity with `xpki-tool`          | `internal/ops/parity_test.go`                                                                    | The same for `ops.XPKITool` (`TestXPKIToolParity`, `TestXPKIToolRoot`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Inspect operations               | `internal/ops/inspect_test.go`, `fetch_test.go`, `validate_test.go`, `selfissued_test.go`        | The text of a view against `x/print`; the filters with a fixed clock; a key that is refused without its content; the server of `pkitest` for CRL, OCSP and AIA: a revoked certificate, a CRL of another signer and of another issuer, a redirect to another host, a proxy, a timeout and a cancelled context; a certificate of a key rollover (its own name as the issuer, the signature of another key) in the tree, a fetch and the revocation checks; a SHA-1 signature in the tree; the status of a check that failed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Providers of the build           | `internal/provider/built*_test.go`                                                               | `Built()` against the loaders, in the full build and in each reduced one (`make test-tags`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Terminals                        | `internal/app/terminal_test.go`                                                                  | The keys of `xterm-256color`, `tmux-256color`, `screen`, `linux` and `vt220`, as their terminfo has them, through the input of the program (a pipe, read as Bubble Tea reads the terminal) arrive as the keys (`TestTerminalKeys`); the rewrites and a read that leaves room for them (`TestRewriteKeys`); a sequence a full read cuts, at every place, held for the next read, and an escape alone not held, at the end of a read that is not full or after which nothing waits (`TestRewriteKeysSplit`, and on a pipe with `FIONREAD`, `TestKeyFileWaiting`); the locale (`TestUTF8Locale`); a locale without UTF-8 draws with ASCII (`TestASCIILocale`); the whole program with `--ascii` and the keys of the Linux console, through a plan, its rehearsal, a form, the help and every workspace, sends no byte that is not ASCII (`TestProgramASCII`); a read of the terminal can be cancelled (`TestTerminalKeys`); the editor gets the terminal as its input (`TestTTYExec`) |
| Whole program                    | `internal/app/app_test.go`, `logs_test.go`, `program_test.go`, `program_softhsm_test.go`, `trace_test.go`                                  | `run` on a terminal that is a buffer; `operator` types a key when the screen shows what a person waits for. The keys of the workspaces are given as the bytes a terminal sends; the lines kept for after the screen, sanitized (`TestPrintKept`). A ceremony on `inmem` in three runs of the program on one state file (`TestProgramCeremony`): a rehearsal of a plan of the hierarchy template, its request session and its signing session, which picks the sealed request session in the browser; the preflight typed field by field, every step approved with the word or written, each session closed, the result of each step a recorded decision, the head of the transcript and the digest of the manifest on the last frame and printed after the screen, equal to those `evidence.Verify` reads. Its operator reads the last frame the root model drew (`frames`, `framed`, through `config.observe`): the terminal gets differences between frames, in which a text is not whole; and it types a key that moves to another field, or a choice, only when the field and its options are drawn, since huh moves in a command. On the SoftHSM token (`program_softhsm_test.go`, `TestProgramCeremonyOnSoftHSM`, gated): the same three runs on a plan whose token configuration has no PIN, the PIN typed in the form of the providers; each run is the test binary again as a child (`ceremonyChild`, `softHSMChild`, dispatched by `TestMain` on `childCeremonyEnv`) with its streams redirected and its `TMPDIR` in the folder of the test, and keeps every frame drawn (`frames.keep`); then every byte the terminal got, every frame, what the child printed and every file under the folder of the test have neither the PIN nor a private key, and the files are 0600 in folders 0700; the keys of the run are destroyed at its end. `TestUntraced` (`trace_test.go`): a run with `TEA_TRACE` set writes the keys typed to the trace; after `untraced` nothing is written and the notice is on the first screen. `TestMainUntraces`: `Main` with `--help` removes both variables; the SoftHSM child calls `untraced` as `Main` does |
| Log capture                      | `internal/logcapture/*_test.go`                                                                  | The real JSON formatter of `xlog`; a child process that writes to file descriptor 2; a secret across the limit of a line, in one write and in two; secrets that overlap, and a line that is nothing but secrets, of which only marks are stored                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| The log of a session             | `internal/app/session_log_test.go`, `session_log_unix_test.go` | The tee with and without a session; one session at a time, a late detach that changes nothing, `close`; a child whose streams are redirected writes while a session is attached and after: the files of the session have what came while it was, the files of the run what came after, and the log of the run all of it |
| Streams of the program           | `internal/app/logs_unix_test.go`                                                                 | The test binary runs again as a child with `redirect`; the parent reads its streams and files. One child panics in the screen: the terminal is restored and the trace is in `stderr.log`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| The built binary and `--version` | `internal/version/cli_test.go`                                                                   | Builds `cmd/xpkitui`; skipped with `-short`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Releases                         | `internal/release/*_test.go`                                                                     | Fixtures made with minisign: both formats, a key of the tests and the key of the releases; a changed file, trusted comment or signature, another key, malformed keys and signatures; hostile names in a checksum file                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| Version check | `internal/upgrade/*_test.go`, `internal/app/update_test.go`, `internal/tui/screens/about/about_test.go` | A server of the GitHub API (`httptest`): the latest release, a redirect, a proxy, a timeout and a cancel, every refusal (no release, the limit of requests, a draft, a tag that is not a release, an answer too large), hostile text escaped; a client and the start of the program send nothing (`noAPI` fails the test of any run of the program that asks); `version` and `version --check` with the settings of the state file; `u` in About, on the screen of the program (`TestAboutCheck`) |
| Upgrade | `internal/upgrade/install_test.go`, `internal/app/upgrade_test.go` | Releases of `upgradetest`, signed with a key of the test, on its fake GitHub: an upgrade replaces the executable with its mode and keeps the previous one, and a second replaces the kept one; every refusal leaves the old binary and nothing next to it (`assertUntouched`): a tampered archive, a tampered checksum file, another key, an older checksum file or a candidate also signed, no signature, no archive of the platform, a download or a checksum file cut in the middle, an archive larger than its limit, no binary or a link in its place, not a tar.gz, a binary that reports another version or does not run, ctrl+c before the download (`TestUpgradeCancelled`) and while the archive comes from the host a download is redirected to (`TestUpgradeStopped`); a download redirected to another host, as GitHub does (`TestUpgradeMirror`); an earlier `xpkitui.old` kept by a failed rename, the previous one kept under the name of its link, and the rename without links (`TestReplace`, `TestReplaceWithoutLink`); an executable another upgrade replaced meanwhile (`TestUpgradeReplacedMeanwhile`); a run of the new binary that was stopped (`TestRunsStopped`); a zero key verifies nothing (`TestVerifyWithoutKey`); nothing is downloaded for the latest release, an older one or a build without a version; a download from an address that is not HTTPS; `xpkitui upgrade` with its output. Without a network (`internal/upgrade/offline_test.go`, `offline_unix_test.go`, `TestUpgradeCommandOffline`): the files of a release in a folder install it and stay, and an archive given by a link of its name; every refusal of `TestInstallRefused`, `TestInstallFiles` and `TestInstallFIFO` leaves the old binary: a tampered archive, a tampered checksum file, another key, a candidate or the comment of another program, an older checksum file also signed, the archive of another release among the files of a newer one or of another platform, a release signed without the archive of the platform, no signature, no archive, the build's own release, a build without a version, a binary that does not run, a checksum file too large, an archive that is a folder, a FIFO in place of any of the three files, ctrl+c before the copy; a copy stops between two reads (`TestCopyStopped`); no request, a state file that cannot be read is a notice, `--from` without `--checksums`, and a hostile path escaped. Refusals of M8.4 (`internal/upgrade/manual_unix_test.go`, `TestUpgradeManual`, `TestUpgradeSessionOpen`, `TestUpgradeCommandManual`): a folder of the executable that cannot be written, with and without a network, a release older than the build and a build without a version are a `Manual` before anything is downloaded, and print the steps with the key of the test; `Ready` before a download and again before the rename (`TestUpgradeReady`); a session of the executable that is not sealed refuses both upgrades before a download, and not when there is nothing to upgrade, found in the folder of the sessions, as the session of the state file, or as a recent one, and a sealed one does not; a session of another executable is named and the upgrade runs; a hostile folder escaped; the steps from the files of `--from`, and from an archive that is not next to the checksum file; a transcript that is a FIFO is refused at once (`TestLookFIFO`); `release.PublicKey.String` is the line of the key file (`TestKey`) |

## Build and CI

`Makefile` includes `.project/gomod-project.mk`, which has `test`, `lint`,
`covtest`, `fmt`. The `Makefile` adds `tools`, `build`, `version`,
`release`, `check-imports`, `hsmconfig`, `start-local-kms` and `test-tags`. A plain
`make` prints the help.

- `make hsmconfig` copies SoftHSM with the post-quantum algorithms out of
  the image of the `softhsm` service of `docker-compose.yml` into
  `~/.xpkitui/softhsm2pqc`, creates the token `xpkitui_unittest` and
  writes its configuration to `~/.xpkitui/softhsm_unittest.json`, and
  copies it into the examples of `etc/dev` that name the token (ignored
  by git). The token that was there is erased. `make start-local-kms`
  starts the two local-kms containers as the project `xpkitui-kms` on the
  ports 14565 and 24566, and `make stop-local-kms` removes them. The
  scripts are those of `xpki`, and the locations are apart from its own
  (`~/.xpki`, `xpki-kms` on 14555 and 14556), so the tests of the two
  repositories share no token and no emulator.
- `make test-tags` vets and tests every package with each of
  `xpki_without_aws`, `xpki_without_gcp` and `xpki_without_pkcs11`, with
  the three together, and with `CGO_ENABLED=0`. It clears
  `XPKI_INTEGRATION` and needs no fixture.
- `make build` writes the SHA-256 of the binary to `build_log.txt`.
- `make release` builds the archive of the platform of the machine in
  `dist/` (ignored by git): the binary with cgo and `-trimpath`, with
  `RELEASE_VERSION` (by default `GIT_VERSION`) as its version, which it
  must report, and `LICENSE` and `README.md`, without the owner of the
  builder or the extended attributes of macOS.

CI is `.github/workflows/unittest.yml`: `make lint`,
`make vars generate build hsmconfig start-local-kms`, `make covtest` with
`XPKI_INTEGRATION=required`, `make test-tags`, `git diff --exit-code`, and
a total coverage above `MIN_TESTCOV` (50). `cmd/xpkitui/main.go` is left out
of the coverage total (`COVERAGE_EXCLUSIONS`). `settag.yml` tags a version
that is given by hand: the tag is checked as a name before it is used and
reaches the shell only through the environment. It then calls
`release.yml`, since a tag that a workflow makes starts no workflow.
`release.yml` runs for a tag `v*`, the input of a call or of a run by
hand; a pushed tag starts nothing, since its workflow would be the one of
its commit. The job `commit` resolves the tag once, refuses a commit that
is not in the history of the commit of the run, and every job builds that
commit: the archives of linux/amd64 and linux/arm64 on Ubuntu 22.04 and of
darwin/arm64 on macOS 15, then `checksums.txt` and `TestReleaseDir` on
them. Its job `sign`, the only one that reads the secret
`XPKITUI_RELEASE_KEY` (environment `release`, contents read), signs
`checksums.txt` with `scripts/sign-release.sh`, which refuses a checkout
that is not at the tag and a secret key that is not the key of the tag,
or of the latest published release when the tag brings a new key. The job `draft` makes a draft release of
the signed files, which a maintainer publishes. A pull request that
changes how a release is built, or a run by hand without a tag, builds a
release candidate into the artifact `xpkitui_<version>` and signs and publishes
nothing; `sign-release.sh --candidate` signs it with a key it makes and
throws away, never with the key of the releases.
