# RULES OF CONDUCT

This module (`github.com/effective-security/xpkitui`) is a terminal UI for
`xpki`: key ceremonies, provider configurations, profiles, and what
`hsm-tool` and `xpki-tool` do. It is one program, `cmd/xpkitui`, and the
packages under `internal/`. It has no library for other modules, no service
and no generated code.

The design is in [`Documentation/design`](Documentation/design/README.md) and
the order of work is in [`PLAN.md`](PLAN.md). Most of the design is not
implemented yet: `PLAN.md` says what is, and
[`Documentation/codemap.md`](Documentation/codemap.md) describes only what
exists.

## RULES OF THE DESIGN

These rules come from the design. A change that breaks one of them needs a
change of the design first.

1. **Packages, not programs.** `xpkitui` calls the `xpki` packages in its
   own process. It never runs `hsm-tool` or `xpki-tool`, and no package
   imports `xpki/v2/cmd/...`; only the parity test, a `_test.go` file, may.
   No test runs those programs.
2. **Inputs are picked, not passed.** A file or folder is picked in the
   program and remembered in the state file. Do not add a flag or an
   argument for an input of an operation. The command line has `--version`,
   `--help`, `--ascii`, and one optional path that says where the browser
   starts. The commands without a screen are `ceremony verify` (the
   folders of sealed sessions, which it only reads, and `--crypto`),
   `version [--check]` and, in release 2, `upgrade [--from <archive>
   --checksums <file>]` (DESIGN.md, sections 5.5 and 13).
3. **A ceremony is two executions; a root is one step.** A request session
   creates a key and the request the key signs. A signing session, in
   another run, takes a request and signs it with an issuing key, or signs
   the next CRL of an offline CA. A request session never loads a key and a
   signing session never creates one. A
   root, which no other key signs, is the exception: a request session
   creates its key and its self-signed certificate in one approved step.
4. **No signature without the typed approval.** Before an operation in
   which a provider key signs, the operator types `approve`. The check is in
   `internal/ops`, not in a screen: a function that signs takes the approval
   as an argument and returns `ErrNotApproved` without it.
5. **Secrets stay in memory.** A PIN and a private key are never logged,
   drawn, stored in the state file, a transcript or the evidence of a
   session. Code that reads a PIN registers it with the redactor of the
   log (`logcapture.Redactor`) before a library gets it. `internal/state`
   has fixed keys so that a secret has no place in it. Files with keys are
   written with mode `0600`.
6. **Text from outside is sanitized.** Everything that did not come from
   the source code goes through `kit.Sanitize`, `kit.SanitizeLine` or
   `kit.FitPath` before it is drawn: the content of a file, a field of a
   certificate, a key label, a path, an error, a log line.
7. **A screen holds no PKI logic.** A screen turns form values into a
   request, starts it as a command and draws the typed result. What decides
   something is in a package that does not import Bubble Tea.
8. **Bubble Tea stays in the screen packages.** Only `cmd/xpkitui`,
   `internal/app`, `internal/tui/...` and `internal/tuitest` import
   `charm.land/*` and `github.com/charmbracelet/*`; only `internal/tui/form`
   imports huh. `make lint` checks it (`scripts/check-imports.sh`).

## NAVIGATION

Do not start by grepping the tree.

1. Open [`Documentation/codemap.md`](Documentation/codemap.md). Use the
   concept index to find the owning file, then the package section for
   entry points and invariants.
2. Open that file and its `_test.go` before searching elsewhere.
3. Grep or glob only if the concept is missing from the map. When you find
   it, add it to the map in the same change.
4. For a symbol of `xpki`, read the code map of `xpki`
   (`Documentation/codemap.md` in that repository) and the package itself.
   Do not write an `xpki` call from memory.

## CODING GUIDELINES

### Style

- Target the Go version of `go.mod`. Use the standard library where it
  covers a helper: `slices`, `maps`, `cmp.Or`, `strings.SplitSeq`,
  range-over-int, `min` and `max`.
- Do not use long one-liners for map or struct population; split key-value
  pairs on new lines.
- Define a `const` for a string or number that is used as a value; do not
  repeat literals.
- Use `any`, not `interface{}`.
- A model is a value: `Update` returns the changed copy and does not change
  what another copy shares (copy a slice before writing to it). A
  `form.Model` is the exception: huh changes it in place.
- `View` does no work: no file access, no call into `xpki`, no clock. What
  it needs is loaded by a command and kept in the model. `Update` does not
  read files either: it starts a command.
- A message of a command carries what tells a late result from a current
  one (the ID of its component, a sequence number), and `Update` drops the
  late one.
- Commands return in any order: each runs on a goroutine of its own. What a
  key changes is changed in `Update`, in the order of the keys; a command
  only saves or reports what the model has by then.
- A call that may wait for a device or the network is a `kit.Operation`,
  started with `kit.StartOperation`: the root model runs one at a time and
  can cancel it. A workspace does not start such a call as a command of its
  own.
- A workspace lists its keys with the most important first: the footer
  shows the ones that fit.
- `tab`, `shift+tab` and the digits move between workspaces. A workspace
  that needs them says when: it is a `kit.Typist` while keys are text and a
  `kit.Modal` while it shows a form or a question. Do not bind them in a
  list, and do not bind `alt` with a digit or a function key at all.
- A source file has no invisible characters and no characters that change
  the direction of text. Spell them with the escapes of Go (`"\U0000202e"`).

### Errors

- Use `github.com/cockroachdb/errors` for all error creation and wrapping.
- Wrap external errors (file system, YAML, JSON, network, PKCS#11, KMS)
  with `errors.WithMessage(err, "read state")` for static context or
  `errors.Wrapf(err, "open %s", path)` for dynamic context.
- Compare errors with `errors.Is` and `errors.As`.
- The program does not panic on bad input, a bad file or a bad
  configuration. It shows the error and goes on.
- A problem that does not stop the program is shown on the screen
  (`kit.NoticeMsg`), not printed: the standard streams are not the screen.
- Every outgoing HTTP call takes a `context.Context` and a client with a
  timeout.

### Tests

- Use `assert` and `require` from `github.com/stretchr/testify`.
- Add `t.Parallel()` to a test that can run in parallel. A test that
  changes the environment, the directory or a limit of the process cannot.
- A screen is tested without a terminal: give messages to `Update`
  (`tuitest.Drive`, `tuitest.Key`) and compare the text of `View` with a
  golden file (`tuitest.Golden`). Create or update golden files with
  `go test ./internal/tui/... -update`, and read the changed file before
  keeping it.
- A golden file has no temporary path, time or version of the build in it:
  replace them in the test, and draw without the frame when a path is in
  the text, so that no border cuts it.
- A test types a key when the result of the one before has arrived, as a
  person does. A key typed ahead of a listing is dropped by design.
- A workspace that starts operations is driven with `screentest.Drive`,
  which runs an operation to its end; a provider with tokens and a PIN, and
  no module to load, is in `internal/provider/providertest`.
- A test reads and writes nothing in the folders of the user: it gives the
  program the path of its state file and the folder of its logs.
- A test does not redirect its own standard streams. The test binary runs
  again as a child for that (`TestMain` in `internal/logcapture` and
  `internal/app`).
- The formatter of `xlog` is one for the process: a test that reads what
  was logged does not call `t.Parallel()`.
- Test what a hostile value does: a path, label or subject with an escape
  sequence must come out escaped.
- Unit tests use no network, no HSM and no KMS. A test that needs a
  fixture is gated with `internal/testenv` and is skipped without it,
  unless `XPKI_INTEGRATION=required`.
- The SoftHSM token and the local-kms emulators of the fixtures are shared
  by the tests of this module (not with `xpki`, which has its own). A test
  that creates keys on them gives them a label of its run and destroys
  them at its end. Do not run `make hsmconfig` to repair a test:
  it erases the token.
- A file that needs a provider has the build constraint of that provider
  (`//go:build cgo && !xpki_without_pkcs11`, `//go:build !xpki_without_aws`),
  so that `make test-tags` builds without it.
- Run `make test RACE=true` before proposing a change to shared state.

### Tools

- `make tools`: install golangci-lint, cov-report and govulncheck at the
  versions pinned in the `Makefile`
- `make build`: build `bin/xpkitui` with the version of `make version`
- `make fmt`: apply go fmt; `make fmt-check` fails on an unformatted file
  without changing it
- `make test`: test the module; `make test RACE=true` with the race detector
- `make lint`: `fmt-check`, go vet, govulncheck, `check-imports`,
  golangci-lint. It never modifies the checkout
- `make covtest`: the coverage run; `make coverage` shows the report
- `make test-tags`: vet and test the builds that leave a provider out (each
  of `xpki_without_aws`, `xpki_without_gcp`, `xpki_without_pkcs11`, the
  three together, and `CGO_ENABLED=0`)
- `make hsmconfig`: SoftHSM with a new token under `~/.xpkitui`, for the
  gated tests, and its configuration copied into `etc/dev`. It erases the
  token that was there
- `make start-local-kms`: the local-kms containers of the gated tests, on
  the ports 14565 and 24566; `make stop-local-kms` removes them
- `etc/dev`: the provider configurations of the fixtures, profiles and a
  ceremony plan, which the end-to-end tests run (`etc/dev/README.md`)

CI (`.github/workflows/unittest.yml`) runs `make lint`, `make build`, the
two fixture targets, `make covtest` with `XPKI_INTEGRATION=required` and
`make test-tags`, checks that the build left the checkout unchanged
(`git diff --exit-code`), and requires more than **50%** total coverage
(`MIN_TESTCOV`). The gate is low because a part of a screen program cannot
be tested without a terminal; code that decides something (`internal/state`
and, later, `ops`, `pkiconf`, `ceremony`, `evidence`) is expected to be far
above it. CI does not run the race detector.

### Documentation

- Every package has a `doc.go` with a package comment.
- Document all exported types, functions, interfaces and interface
  methods. Say what a symbol is for.
- When you add a package, add `doc.go` and a section and concept rows in
  `Documentation/codemap.md`.
- When a task of `PLAN.md` is finished and verified, mark it in the same
  change. Say what was verified and what was not; do not mark a task whose
  acceptance check did not run.
- A change of behavior that the design describes changes the design in the
  same change.

#### Keep `Documentation/codemap.md` current

Update the code map in the same change when you add, remove or rename a
package or a file that owns a concept, an exported entry point, or an
invariant: what is stored, what is sanitized, what a model may do in `View`,
which package may import which.

## IMPORTANT

- Do not commit or ask to commit any changes unless you have explicit
  instructions to do so.
- Review your changes before declaring the current task as DONE.
