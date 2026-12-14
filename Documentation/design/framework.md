# ADR-001: TUI framework

**Status:** Accepted on 2026-12-08, with the start of implementation
**Date:** 2026-12-08
**Deciders:** xpkitui maintainers

Versions, repository figures and measurements in this document were taken on
2026-12-08 with Go 1.27.4 on linux/amd64. Recheck them before relying on them
later.

## Context

`xpkitui` is a terminal UI for [`xpki`](https://github.com/effective-security/xpki).
Its main purpose is the key ceremony: creating root and CA keys and
certificates on an HSM or KMS, with the configuration and profile files
validated first and the `xpki` logs kept as evidence. It also covers every
command of `hsm-tool` and `xpki-tool` ([DESIGN.md](DESIGN.md)).

The project brief asks to choose between the two most used Go frameworks:

- [Bubble Tea](https://github.com/charmbracelet/bubbletea), with its component
  library Bubbles, the styling library Lip Gloss and the form library huh
- [tview](https://github.com/rivo/tview), a widget toolkit on top of tcell

What this project needs from a framework, in the order of weight:

1. **Tests.** `.github/workflows/unittest.yml` requires total coverage above
   50%, a clean `make lint`, and an unchanged checkout. The gate was 90% when
   this ADR was first written; it was lowered on 2026-12-08, because not
   every line of a screen can be tested. The screens that matter still need
   tests that run without a terminal, deterministically, and under the race
   detector: a ceremony step, a key destruction, a PIN prompt.
2. **Wizard flows.** A ceremony and the configuration generators are
   sequences of validated forms where later choices depend on earlier ones
   (the key sizes of an algorithm, the fields of a provider type).
3. **Long operations with streamed logs.** A key generation on an HSM or a
   KMS call takes seconds; the UI must stay responsive, show the `xpki` log as
   it is written, and allow cancellation.
4. **An auditable interaction model.** Every operator decision of a ceremony
   goes into the transcript. A framework where every state change is an
   explicit message makes this a property of the architecture, not of
   discipline in each handler.
5. **Widgets:** a file and folder browser (inputs are picked, not passed as
   flags), key tables, a scrollable viewer with search (certificates, logs),
   a tree (certificate chains), text input with masking (PINs), a multi-line
   editor (YAML source), modal dialogs.
6. **Maintenance and supply chain.** The binary runs on the machine that
   holds a root key. Dependencies must be maintained, pinned and few enough
   to review.
7. **Terminals of ceremony rooms:** the Linux console, serial consoles,
   `tmux`/`screen`, 16 colors or none.

## Decision

Use **Bubble Tea v2** (`charm.land/bubbletea/v2`) with **Bubbles v2** and
**Lip Gloss v2**. Forms use **huh v2** behind an internal package
(`internal/tui/form`), so that only one package depends on it.

Tests call `Update` and `View` directly and compare `View` output with golden
files. A few whole-program tests run the program itself (`run` of
`internal/app`) on a terminal that is a buffer, and read the frames the
root model draws. `teatest` (`github.com/charmbracelet/x/exp/teatest/v2`,
experimental) was the plan for them and is not used (M6.8): it drives a
model, not the program with its terminal, state file, logs and the lines
it prints after the screen; and the bytes it reads are the differences
between two frames, in which a text of the screen is not whole.

Start on v2, not v1: v2 has been stable since v2.0.0 (2026-02-24), v1 only
receives fixes, and v1 to v2 is a breaking migration (new import path, `View`
returns a struct, renamed key messages) that a new project should not take on
later.

Reviewed on 2026-12-08 after two decisions of the maintainer. The coverage
gate is 50%, not 90%: that weakens the testability argument, which no longer
decides alone. Inputs are picked in a file and folder browser and remembered,
not passed as flags: Bubbles has a file picker to build on, and tview has
none. The decision stands.

## Options considered

### Option A: Bubble Tea v2

Elm architecture: a model, `Update(msg) (model, cmd)` and `View()`. All state
changes happen in `Update` on one goroutine; I/O runs in commands that return
messages.

| Dimension            | Assessment                                                                                                                                                              |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Testability          | High. `Update` and `View` are plain functions: messages in, state and a string out. No terminal, no goroutine                                                           |
| Wizards and forms    | High with huh: groups are pages, per-field validation, options computed from other fields. Verified in the spike                                                        |
| Async and logs       | High. Commands and `Program.Send` are the native model; no locks in UI code                                                                                             |
| Audit of interaction | High. One choke point (`Update`, or `tea.WithFilter`) sees every message                                                                                                |
| Widgets              | Medium. Bubbles has table, tree, viewport with search highlights, textinput, textarea, list, filepicker, help. The table is simple; there is no layout or focus manager |
| Complexity           | Medium. Layout sizes, focus routing and modal overlays are application code                                                                                             |
| Maintenance          | High. Company backed, several maintainers, 16 stable v2 releases in 9 months; last push on the day of this check                                                        |
| Dependencies         | Medium. 19 modules linked (25 with huh)                                                                                                                                 |
| Team familiarity     | Unknown. The model is less familiar than a widget toolkit and takes a few days to learn                                                                                 |

**Pros**

- The UI is testable the way the rest of the code is. In the spike the same
  screen reached 94% coverage with a test that never starts a program.
- Unidirectional data flow fits a ceremony: the transcript records the same
  messages the UI acts on.
- huh gives multi-page forms with validation and dependent options, and an
  accessible line-based mode.
- Renders inline or full window. After the TUI exits, a ceremony summary can
  stay in the scrollback of the terminal.
- Color downsampling is built in (`colorprofile`): truecolor to 256, 16 or no
  color by terminal, and `NO_COLOR`.
- Lip Gloss v2 has layers and a compositor, which is what modal dialogs need.

**Cons**

- More glue: no layout manager, no focus chain, no modal stack. This project
  writes a small kit for them (`internal/tui/kit`).
- The Bubbles table has a row cursor and fixed-width columns, and no sorting,
  cell selection or horizontal scrolling.
- The v2 line is young. huh v2 (v2.0.3, 2026-03-10) is released less often
  than the rest of the stack.
- Bubbles text inputs bind `ctrl+v` to `atotto/clipboard`, which runs
  `xclip`, `xsel` or `wl-paste`. Secret fields must unbind it.
- The modules are served from the vanity domain `charm.land`.

### Option B: tview

A widget toolkit: primitives (`Form`, `Table`, `TreeView`, `TextView`,
`TextArea`, `Pages`, `Flex`, `Grid`, `Modal`) with callbacks, drawn by an
application event loop on a tcell screen.

| Dimension            | Assessment                                                                                                                                                           |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Testability          | Low to medium. A handler only runs inside the event loop; tests drive a simulated screen and read cells back                                                         |
| Wizards and forms    | Medium. `Form` is one flat page; pages, validation flow and dependent fields are application code                                                                    |
| Async and logs       | Medium. Goroutines must go through `QueueUpdateDraw`; touching a widget from another goroutine is a race, and queueing from the event loop goroutine deadlocks       |
| Audit of interaction | Low. State changes are spread over callbacks of individual widgets                                                                                                   |
| Widgets              | High. The richest set of the two: tables with fixed rows and columns, cell selection and virtual content, tree view, text area, grid and flex layout, focus handling |
| Complexity           | Low for a first screen, growing with shared state across callbacks                                                                                                   |
| Maintenance          | Medium. One maintainer; one tagged release (v0.42.0, 2025-08-27); last commit 2026-08-11; `master` still requires tcell v2.8.1 while tcell is at v2.13.10 and v3.6.0 |
| Dependencies         | High. 9 modules linked                                                                                                                                               |
| Team familiarity     | Unknown. The model is the familiar one of desktop toolkits                                                                                                           |

**Pros**

- Most widgets needed here exist and are mature, including layout and focus.
- The smallest dependency set.
- tcell has long experience with old and unusual terminals.

**Cons**

- No way to test a handler without the event loop. Tests are timing based:
  inject keys, poll the screen, compare cells.
- The simulated screen hands out the cell buffer the draw loop writes to: the
  straightforward test fails under `-race` (see the spike).
- Full window only.
- No file picker. No form pages or validation flow; the form submit callback
  exists only on `master` (2026-08-05), not in a release.
- Bus factor of one, and a tcell major version behind.

### Not considered further

- **Bubble Tea v1** (`github.com/charmbracelet/bubbletea` v1.3.11): maintained,
  but new work goes to v2.
- **gocui, termui, tcell alone:** smaller communities or lower level; outside
  the choice the brief asks for.

## Evidence

### Repository and release facts

| Fact                         | Bubble Tea                                   | tview                                         |
| ---------------------------- | -------------------------------------------- | --------------------------------------------- |
| Latest release               | v2.2.0, 2026-11-26 (v1.3.11, 2026-11-30)     | v0.42.0, 2025-08-27 (the only tag)            |
| Stable releases of the major | 16 since v2.0.0 (2026-02-24)                 | 1                                             |
| Last push to default branch  | 2026-12-08                                   | 2026-08-11                                    |
| Stars / forks                | 46,109 / 1,780                               | 14,169 / 702                                  |
| Open issues and PRs          | 240                                          | 114                                           |
| License                      | MIT                                          | MIT (tcell: Apache-2.0)                       |
| Companion libraries          | Bubbles v2.2.2, Lip Gloss v2.1.1, huh v2.0.3 | tcell v2.8.1 (required), v3.6.0 not supported |
| `go` directive               | 1.26.0                                       | 1.18 (`master`: 1.25.0)                       |

Sources: `proxy.golang.org/<module>/@latest` and `@v/list`, the GitHub
repository API, and `go.mod` of `rivo/tview` `master`.

### Spike

The same screen was built in both frameworks: one ceremony step, "generate
key". It has a label field with validation, an algorithm selector, an
operation that runs on a goroutine and streams two log lines, a key table and
a log pane. Each has a test that enters an invalid label, corrects it, runs
the operation and checks the result.

| Measure                               | Bubble Tea v2                          | tview                                            |
| ------------------------------------- | -------------------------------------- | ------------------------------------------------ |
| Application / test lines (non-blank)  | 120 / 69                               | 94 / 88                                          |
| Test style                            | `Update` calls, plus one `teatest` run | event loop on `tcell.SimulationScreen`, polling  |
| First run of `go test -race -count=3` | pass                                   | **fail: data race**                              |
| After a fix                           | n/a                                    | pass, with screen reads queued on the event loop |
| Statement coverage of the screen      | 94.0%                                  | 89.2%                                            |
| Modules linked into the binary        | 19                                     | 9                                                |
| Modules in the build list             | 30                                     | 19                                               |
| Binary, default / `-ldflags "-s -w"`  | 6.5 MB / 4.5 MB                        | 5.5 MB / 3.8 MB                                  |

The tview race is between `(*Application).draw` and the test goroutine:
`SimulationScreen.GetContents` returns the buffer the draw writes to. It
disappears when every screen read is wrapped in `app.QueueUpdate`. That is a
rule every UI test of this project would have to follow, and
[AGENTS.md of xpki](https://github.com/effective-security/xpki/blob/main/AGENTS.md)
asks for `make test RACE=true` before a change to shared state.

A third spike checked huh v2.0.3 against Bubble Tea v2.2.0 and Bubbles v2.2.2:
a two-page form with a required field and a size selector whose options
follow the algorithm chosen on the first page. It passes under `-race` when
driven through `Update`, with one caveat: huh moves between fields with
commands, so the test needs a pump that runs the returned commands and drops
timers (the cursor blink). That pump is `internal/tuitest` in the plan.

The size difference does not matter here: `hsm-tool`, which links the same
providers `xpkitui` will, is 38 MiB.

The spike sources are not part of the repository. The two test styles, which
carry the argument:

```go
// Bubble Tea: no program, no goroutine.
m = typeText(m, "root_ca*")
m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
require.Equal(t, []string{"root_ca*/ML-DSA"}, started)
m, _ = m.Update(keyGenerated{id: "id-1", label: "root_ca*", algo: "ML-DSA"})
assert.Contains(t, m.View().Content, "generated id-1")
```

```go
// tview: the application runs; the test injects keys and polls the screen.
go func() { stopped <- u.app.Run() }()
typeText(screen, "l1_ca")
screen.InjectKey(tcell.KeyTab, 0, tcell.ModNone) // to the selector
screen.InjectKey(tcell.KeyTab, 0, tcell.ModNone) // to the button
screen.InjectKey(tcell.KeyEnter, 0, tcell.ModNone)
waitFor(t, u, screen, "generated id-l1_ca") // reads cells inside app.QueueUpdate
```

## Trade-off analysis

**Widgets against testability.** tview would deliver the first screens
sooner: its table, tree and layout need no glue. Bubble Tea makes this
project write a kit of a few hundred lines. The gate of 50% does not force a
test on every screen, so this weighs less than it did at 90%. It still
weighs: the screens of a ceremony need tests whatever the gate is, and the
cost of a test style is paid on each of them. With tview each test starts an
application,
waits on wall-clock polls and must follow a threading rule the compiler does
not check. With Bubble Tea a screen test is a table of messages and expected
output. The kit is written once.

**Maturity against momentum.** tview's API has been stable for years, and
tcell is the more proven terminal layer. Bubble Tea v2 is nine months old
and its companions move at different speeds. Against that: tview has one
maintainer and has not followed tcell v3, while Bubble Tea has a team, a
maintained previous major, and the larger user base. For a tool that must
still build in five years, the second risk profile is the better one.

**Dependencies.** Ten more modules is a real cost on a ceremony machine. It
is small next to what `xpki` already brings (the AWS and Google Cloud SDKs,
gRPC, OpenTelemetry), and it is contained by the measures below.

**Ceremony fit.** The Elm model matches what a ceremony needs to prove: an
ordered list of events, each of which changed the state in a defined way.
With callbacks the transcript would be a second, parallel bookkeeping.

## Consequences

Easier:

- Screen tests without a terminal; golden files give reviewable diffs of
  what the operator sees.
- Recording operator decisions: the workspace that asks feeds the
  transcript (M6.7). A message filter sees keys, not what they decide, so
  it is not used for it (DESIGN.md, section 3.2).
- Wizards: huh groups map to ceremony steps and configuration pages.

Harder:

- Layout, focus and modal handling are ours: `internal/tui/kit`.
- The file browser: the Bubbles file picker lists a folder and filters by
  extension. Recognizing what a file is, the summary and the preview are
  ours.
- The key table needs wrapping: columns that follow the window width and a
  detail pane instead of wide rows.
- Dependencies need active management.

Risks and how they are contained:

| Risk                                        | Containment                                                                                                                            |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Breaking changes in the Charm stack         | Versions pinned in `go.mod`; a `charm` group in `.github/dependabot.yml`; golden tests show rendering changes in a bump                |
| huh falls behind Bubble Tea                 | Only `internal/tui/form` imports it. The package can be reimplemented on Bubbles text inputs and a select list                         |
| Clipboard helper processes from text inputs | The paste binding is disabled in every field of this application; terminal paste (bracketed paste) keeps working and starts no process |
| Vanity import domain                        | `go.sum` pins content; builds use the module proxy; release builds may vendor                                                          |
| A terminal of a ceremony room renders badly | A compatibility pass in the plan (Linux console, serial `vt220`, `tmux`, `screen`); `--ascii` borders and `NO_COLOR`                   |
| The glue costs more than estimated          | Milestone M1 of [PLAN.md](../../PLAN.md) builds the kit and one real screen first; this ADR is reviewed at its end                     |

Revisit this decision when Bubble Tea v2 stops receiving releases, when the
kit grows beyond what a widget toolkit would have cost, or at the end of M1
if the first real screen contradicts the spike.

## Checkpoint at the end of M1 (2026-12-08)

The decision is **confirmed**. What it rests on, and what it does not:

**Built.** The root model with the operation runner, the kit (theme, frame,
sanitizing, the file browser), the forms package, the test pump, and three
workspaces: Home, Logs and About. No screen calls `xpki` yet.

**Coverage.** `make covtest`: 97.6% of 2025 statements, against a gate of
50%. By package: `internal/tui` 99.4%, `kit` 97.9%, `form` 94.1%,
`screens/home` 100%, `screens/about` 100%, `screens/logs` 99.4%. The
argument of the spike held: a screen is tested through `Update` and `View`,
and a golden file shows what the operator reads.

**Size.** The kit is 1265 lines without its tests, about 750 of them the
file browser, which no toolkit would have given us (kind and summary of a file,
the working folder, a typed location). The screen packages
(`internal/tui/...`) are 3850 lines without tests. The table, the viewer, the tree and the modal stack are not
built: each comes with its first user (M2.5, M2.6, M3b), and the size is
looked at again then.

**Problems met.**

| Problem                                                                  | What was done                                                                                                                         |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| huh changes a form in place, against the rule that a model is a value    | `form.Model` is the one exception, and says so                                                                                        |
| huh computes dependent options on another goroutine than `Update`        | The values of a form are behind a lock; the function gets a copy                                                                      |
| The input of huh keeps the key that reads the system clipboard           | The form gives `ctrl+v` to no field; the browser unbinds it in its own input                                                          |
| huh has no field that opens our browser                                  | `pathField`, a field written here against the interface of huh: 18 methods, most of them one line                                     |
| huh draws a page only when it gets a message                             | A message without content after a pick                                                                                                |
| huh brings 5 modules (itself, a color scheme, a hash, two small helpers) | Accepted; they are in the `charm` dependabot group or pinned by `go.sum`                                                              |
| The renderer writes only the cells that changed                          | A test of the whole program waits for a text and does not compare lines                                                               |
| A key typed before the result of a command arrived is lost in the pump   | A test types one key per drive, as a person does                                                                                      |
| A library that panics inside a command ends a Bubble Tea program         | An operation recovers: the panic is its failure. The terminal is restored on a panic of the screen itself (tested in a child process) |

**Not verified.** A table of keys with a detail pane (M2.6), which the ADR
names as work of our own; a form inside a real workspace (M2.5); the
terminals of the compatibility pass (M7).

**When forms are looked at again.** The declaration of a form (`form.Spec`)
does not show huh. If the Providers or Keys workspace needs one more
workaround of the kind above, `internal/tui/form` is written on the text
input and a list of Bubbles, and no screen changes.

## After M2 (2026-12-09)

The decision stands. What the checkpoint named as not verified, and what
M2 found:

**A form in a real workspace.** Providers asks for the PINs with a form,
and Keys has two: the filter and the new key. No further workaround of huh
was needed, so `internal/tui/form` stays on huh. Two things of huh are left
as they are:

- When the options of a list change with another field (the sizes of an
  algorithm), huh keeps the place of the cursor and not the value. The size
  after a change of the algorithm is the one at that place, not the usual
  one. The form and the review page show the size before anything is made.
- `up` on the first option of a list goes to the last.

**A table of keys with a detail pane.** `kit.Table` is 121 lines and keeps
no state; the description of a key is lines of names and values
(`kit/text.go`, 66 lines). The table of Bubbles is not used: the page of
the cursor and the cut of a cell are a few lines, and every cell has to be
sanitized anyway.

**No modal stack.** The PIN, the confirmation of a module and the question
before a key is destroyed are stages of their workspace, drawn in place of
the body. Nothing is drawn over something else, and no compositor is used.

**Keys of the workspaces.** Function keys alone were not enough: a
terminal, or a program around it, may take them. A workspace is now opened
with `tab` and `shift+tab`, its digit, `alt` with the digit, or a function
key. `tab` and the digits belong to a form while one is shown, which a
workspace says with `kit.Modal` and `kit.Typist`. This is the routing of
our own root model: Bubble Tea gives the key, and nothing of the framework
had to be worked around.

**Tests.** A workspace that waits for a device cannot be tested with a pump
that drops a slow command as a timer. `internal/tui/screentest` runs an
operation to its end instead. Bubble Tea runs every command on a goroutine
of its own, so results arrive in any order: a model is changed in `Update`,
and a message that sets something shared has a number.

**Coverage.** `make covtest` with the fixtures: 98.2% of 3655 statements.
By package, with its own tests: `internal/tui` 99.0%, `kit` 97.4%, `form`
94.2%, `screens/providers` 99.4%, `screens/keys` 99.2%, `provider` 96.3%,
`ops` 98.2%.

**Size.** The kit is 1535 lines without its tests, 746 of them the file
browser. The screen packages (`internal/tui/...`) are 6825 lines without
tests, of which Providers is 892 and Keys 1551.

**Verified since.** The compatibility pass (PLAN.md, M7.1, 2026-12-13)
ran the program in tmux and GNU screen at 80 by 24 with every key, and put
the bytes of `xterm-256color`, the Linux console and a `vt220` through its
input; the console and the `vt220` needed a rewrite of some keys before
Bubble Tea reads them. [terminals.md](../terminals.md) has the matrix and
what was not run: a real console, a real VT220, macOS Terminal.

## Action items

1. [x] Approve or reject this ADR (status `Accepted`).
2. [x] Add the modules at the versions above; add the `charm` dependabot group.
3. [x] Build `internal/tui/kit`, `internal/tui/form` and `internal/tuitest`
       in M1 and check the coverage of the first screen against the gate.
4. [x] Run the terminal compatibility pass before the first release
       (M7.1, [terminals.md](../terminals.md)).
