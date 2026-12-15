# Security review of release 1

M7.2 of [`PLAN.md`](../PLAN.md), done on 2026-12-13 on the commit after
c28dca2. It covers four things:

- the secrets in every output of the integration ceremony;
- the modes of the files the program writes;
- the modules of the Charm stack and what they do outside the process;
- `make vulns`.

Each finding below is either fixed or recorded with a decision. The
threats and their measures are in
[DESIGN.md, section 9](design/DESIGN.md#9-security). This document
records what was checked against them and how.

## 1. Secrets in the outputs of a ceremony

Two tests run a whole ceremony on the fixtures and then scan everything
it left behind. They look for the PIN of the token and for the text
`PRIVATE KEY`, which every PEM file of a private key contains. Both
tests are gated by `internal/testenv`, and CI runs them with
`XPKI_INTEGRATION=required`.

| Test                                                                    | What runs                                                                                                                                                                                                                                                                                                 | What is scanned                                                                                                                                                                                                                                       |
| ----------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TestProgramCeremonyOnSoftHSM` (`internal/app/program_softhsm_test.go`) | The whole program in three runs on one state file. The runs are a rehearsal, a request session and a signing session of a plan of the hierarchy template on the SoftHSM token. The configuration of the token has no PIN, so the operator types it in the form of the providers of each session, and presses enter once the field shows it masked. Each run is a child process started as `Main` starts the program: its standard streams are redirected to the files of the run and of the session, and its `TMPDIR` is in the folder of the test | Every byte the terminal got; every frame drawn (the terminal gets only the differences between frames, in which a text need not be whole); what the child process printed; and every file under the folder of the test (72 files): the state file, the logs and redirected streams of each run, the temporary files, the plan, its rehearsal, and the evidence of the two sessions with their logs and streams |
| `TestDevCeremonyOnSoftHSMAndKMS` (`internal/ceremony/dev_crypto_test.go`) | The ceremony engine on the example plan of `etc/dev/ceremony`, with the root on the token and the issuing CAs in local-kms                                                                                                                                                                                  | Every file of the rehearsal and of the sessions, for the PIN, the secret key the AWS SDK gets (a value apart from the ID of the key, which a request carries), and `PRIVATE KEY` |

**Result.** No output has the PIN, the secret of the emulator or a
private key.

The whole-program test was checked once by hand on 2026-12-13, against
two leaks planted in the code and then taken out:

- **A PIN field without its mask.** The test failed on the frames of
  both sessions. The bytes the terminal got did not have the PIN whole,
  which is why the frames are kept.
- **A line with the PIN written to file descriptor 2 while a provider
  opens, as a library in C would write it.** The test failed on the
  redirected `stderr.log` of both runs.

What the tests cannot see, by decision:

- **Memory.** A PIN is a Go string while it is in use (DESIGN.md,
  section 9). Core files are disabled at start (`RLIMIT_CORE` 0). Swap is
  the machine's: the operator guide (M7.4) is to say that a ceremony
  machine has no swap, or encrypted swap.
- **The terminal emulator.** The program draws a PIN as asterisks, and the
  terminal got no byte of the PIN. A terminal that logs what is typed
  (`script`, a logging option of tmux or screen) records the keys before
  the program gets them. This is a matter for the ceremony machine and goes
  in the operator guide.
- **The PKCS#11 module.** SoftHSM and a vendor module log by their own
  configuration (syslog for SoftHSM). The program does not control them.

**Finding F10, fixed.** `ceremony verify --crypto` asks for the PIN of a
token without the screen. The command returned before the core file
limit was set, so a crash while it ran could leave a core file with the
PIN. Now the limit is set before the command runs, and a limit that
cannot be set is printed on the standard error (`internal/app/app.go`,
`TestVerifyHardens`).

## 2. File modes

Every `os.WriteFile`, `os.OpenFile`, `os.Create*`, `os.Mkdir*` and
`os.Root` write outside the tests was read. Both tests of section 1 also
assert the modes: each file of the plans, the sessions, the state and the
logs is 0600, and each folder under them is 0700.

| What                                                         | Where                                                          | Mode                                                                                                                         |
| ------------------------------------------------------------ | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| A key in plain, a key reference                              | `ops/files.go` `writeSecret`                                   | 0600                                                                                                                         |
| A certificate or request outside a session (Sign, Keys)      | `ops/files.go` `writePublic`                                   | 0644, by design: neither is a secret                                                                                         |
| A file of a session (out, in, transcript, manifest, log)     | `evidence/session.go`                                          | 0600 in 0700. A file an operation wrote into `out` is set to 0600 when the session records it (`addFile`)                     |
| A plan, a configuration, a profile, a rehearsal              | `pkiconf/files.go`, `pkiconf/editfile.go`, `ceremony/draft.go`, `ceremony/rehearse.go` | A new file is 0600 (`pkiconf.FileMode`) in 0700. An edit keeps the mode of the file it replaces (F9), and the backup keeps only those permissions that the new mode allows |
| The state file                                               | `state/state.go`                                               | 0600 (`CreateTemp`) in 0700                                                                                                   |
| The logs of a run                                            | `logcapture/run.go`                                            | 0600 in 0700                                                                                                                 |
| The copy of a PKCS#11 module that is loaded                  | `provider/module.go`                                           | 0500 in a new 0700 temporary folder                                                                                          |
| The copy of a profile that the editor opens                  | `tui/screens/profiles/profiles.go`                             | 0600 in a new 0700 temporary folder                                                                                          |

**Finding F1, recorded.** The bundle of a signing session
(`ceremony/signing.go`, `runBundle`) is written with `os.WriteFile`
to its path in the `out` folder of the session. It does not go through
the `os.Root` of the session, as the files of `evidence` do. The
session created the folder with mode 0700 a moment earlier, and the
mode of the file is 0600 both when it is written and when it is
recorded. A link put in its place would need a process of the same user
inside a folder that only that user can enter. Decision: accepted for
release 1; the bundle stays as it is.

**Finding F9, recorded.** An edit of a file that exists (`pkiconf`,
`EditFile`) writes the new content with the mode the file had. A
provider configuration with a literal PIN that others can read stays
readable by them after the program edits it. Decision: accepted. The
mode is the operator's: a profile or a plan may be shared on purpose,
and changing it without being asked would surprise them. The program
says where a PIN is exposed. A literal PIN is a warning of the lint of
a provider configuration (`RulePINLiteral`). A PIN file that others can
read is an error (`RulePINFileMode`). A ceremony session copies the
configuration with the PIN replaced (DESIGN.md, section 9).

## 3. The Charm stack

The modules of the stack in the binary of `make build`, as
`go version -m` lists them:

| Module                                   | Version                              | How it is required                     |
| ---------------------------------------- | ------------------------------------ | -------------------------------------- |
| `charm.land/bubbletea/v2`                | v2.3.0                               | direct                                 |
| `charm.land/bubbles/v2`                  | v2.2.2                               | direct                                 |
| `charm.land/lipgloss/v2`                 | v2.1.1                               | direct                                 |
| `charm.land/huh/v2`                      | v2.0.3                               | direct                                 |
| `github.com/charmbracelet/ultraviolet`   | v0.0.0-20261204153200-39a299002c94   | through bubbletea; `go.mod` requires it directly for a test of M7.1 (`terminal_test.go`) |
| `github.com/charmbracelet/x/ansi`        | v0.12.0                              | direct                                 |
| `github.com/charmbracelet/x/term`        | v0.2.2                               | direct                                 |
| `github.com/charmbracelet/colorprofile`  | v0.4.3                               | through lipgloss and bubbletea         |
| `github.com/charmbracelet/x/termios`     | v0.1.1                               | through bubbletea                      |
| `github.com/charmbracelet/x/windows`     | v0.2.2                               | through bubbletea                      |
| `github.com/charmbracelet/x/exp/ordered` | v0.1.0                               | through huh                            |
| `github.com/charmbracelet/x/exp/strings` | v0.1.0                               | through huh                            |
| `github.com/catppuccin/go`               | v0.3.0                               | through huh                            |
| `github.com/mitchellh/hashstructure/v2`  | v2.0.2                               | through huh                            |
| `github.com/dustin/go-humanize`          | v1.1.0                               | through huh and bubbles                |
| `github.com/atotto/clipboard`            | v0.1.4                               | through bubbles                        |
| `github.com/muesli/cancelreader`         | v0.2.2                               | through bubbletea                      |
| `github.com/xo/terminfo`                 | v1.3.1                               | through colorprofile                   |
| `github.com/lucasb-eyer/go-colorful`     | v1.4.1                               | through lipgloss                       |
| `github.com/clipperhouse/displaywidth`   | v0.11.0                              | through lipgloss                       |
| `github.com/clipperhouse/uax29/v2`       | v2.7.0                               | through lipgloss                       |
| `github.com/mattn/go-runewidth`          | v0.0.33                              | through bubbles                        |
| `github.com/rivo/uniseg`                 | v0.4.8-0.20261110175422-3a370411ca06 | through lipgloss                       |

`go.sum` pins each module. The `charm` group of `.github/dependabot.yml`
updates `charm.land/*` and `github.com/charmbracelet/*` together. The
golden files of the screens show what a bump changes.

The source of each package was read for what it does outside the
process: programs it starts, files it writes, the network, and the
variables of the environment it reads. No package of the stack opens a
network connection.

| Finding                                                                                                                                                                                                                                                                                                                                                  | Decision                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **F2.** With `TEA_TRACE` set to a path, Bubble Tea writes every byte of input to that file, and so every key of a PIN, and also every byte drawn (`tea.go`, `logf("input: %q")` of ultraviolet). With `TEA_DEBUG` true, a panic is written to `bubbletea-panic-<time>.log` in the working folder.                                                       | **Fixed.** `Main` removes both variables from its environment before the program of the screen is made, and shows a notice at start when it removed one (`internal/app/trace.go`). `TestUntraced` shows the keys in the trace of a run without the fix, and no trace, with the notice on the screen, after it                                                                                                     |
| **F3.** The text input and the text area of Bubbles read and write the system clipboard by running `xclip`, `xsel`, `wl-copy` or `wl-paste` (`atotto/clipboard`)                                                                                                                                                                                         | Already closed. `ctrl+v` reaches no field of a form (`form/theme.go`, `TestClipboardKeyAndUnsafeText`). The browser unbinds it in its input. The text area of CSR Profiles disables paste and copy. A paste comes from the terminal (bracketed paste) and is sanitized                                                                                                                                             |
| **F4.** The text field of huh opens `$EDITOR` on a temporary file with `ctrl+e`                                                                                                                                                                                                                                                                         | Not reachable: `internal/tui/form` makes inputs and selects only, and a secret is an input with the echo of a password                                                                                                                                                                                                                                                                                    |
| **F5.** Under tmux (`TMUX` set), `colorprofile` runs `tmux info`, found on `PATH`, to learn the colors. This happens when lipgloss is initialized and when the program starts                                                                                                                                                                              | Accepted. It runs only inside tmux, the tmux of the operator, with the `PATH` of the operator. The output only chooses colors. A hostile `tmux` on that `PATH` already runs as that user. The operator guide (M7.4) is to say that the program draws without tmux too                                                                                                                                       |
| **F6.** `x/ansi` imports `unsafe`, and `ultraviolet` and `rivo/uniseg` are untagged pseudo-versions                                                                                                                                                                                                                                                       | Accepted. `unsafe` turns byte slices into strings without a copy. The pseudo-versions are the ones the stack requires: `ultraviolet` from Bubble Tea v2.3.0, `rivo/uniseg` from Bubbles v2.2.2. `go.sum` pins them                                                                                                                                                                                              |
| **F8.** With `UV_DEBUG` set, the terminal screen of ultraviolet writes what it draws to a file of mode 0644 (`terminal_screen.go`) | Not reachable: that screen is made by `uv.NewTerminal`, which Bubble Tea v2.3.0 does not call. The program reads input with the terminal reader of ultraviolet, whose log is the one of F2 |

**F7, recorded for the operator guide.** Libraries outside the Charm stack
also read the environment for debug output. With `GODEBUG=http2debug=2`,
Go's HTTP client logs the headers of a request, and so the bearer token of
a cloud KMS. gRPC logs by `GRPC_GO_LOG_SEVERITY_LEVEL`. Such output goes
to the redirected standard streams, which are the files of the run (mode
0600), and never to the screen. None of it has a PIN. Decision: the
environment is the operator's. The operator guide (M7.4) is to say that a
ceremony starts from a clean environment.

## 4. `make vulns`

`make vulns` runs govulncheck v1.8.0 with Go 1.27.5 against the database
of 2026-12-11. It reports **No vulnerabilities found**.
`govulncheck -show verbose ./...` also lists no vulnerability in a module
that is required but not called. CI runs the same target in `make lint`.

## What was not reviewed

- The `xpki` packages the program calls, beyond what goes in and out of
  them. They have their own review.
- A vendor PKCS#11 module and a real HSM. Only SoftHSM was run.
- macOS. The tests ran on Linux only.
