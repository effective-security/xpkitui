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

| Path                          | Purpose                                                                                                                            | Imports Bubble Tea |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `cmd/xpkitui/`                | `main`: calls `app.Main`, exits with its code                                                                                      | no                 |
| `internal/app/`               | Command line, state, core file limit, terminal, the program                                                                        | yes                |
| `internal/tui/`               | Root model: frame, workspace bar, global keys, routing                                                                             | yes                |
| `internal/tui/kit/`           | Theme, key map, frame, `Workspace`, notices, `Sanitize`, `FitPath`, the file browser                                               | yes                |
| `internal/tui/form/`          | Forms from a declaration: pages, validation, dependent options, files picked in the browser, review page. The only importer of huh | yes                |
| `internal/tui/screens/home/`  | Home workspace: files in use, files used last, picking and browsing                                                                | yes                |
| `internal/tui/screens/about/` | About workspace: version, settings (log level, borders), state file, Forget                                                        | yes                |
| `internal/tui/screens/logs/`  | Logs workspace: the lines logged in this run, level, follow, one record                                                            | yes                |
| `internal/tuitest/`           | Test helpers: keys, command pump, golden files                                                                                     | yes                |
| `internal/state/`             | The state file: selections, recent files, folders, choices, settings                                                               | no                 |
| `internal/filekind/`          | What a file is, by its content, and one line about it                                                                              | no                 |
| `internal/logcapture/`        | The capture of the `xlog` log, redaction, the log files of a run, redirection of the standard streams                              | no                 |
| `internal/version/`           | Build version                                                                                                                      | no                 |
| `internal/testenv/`           | Gate for tests that need an external fixture                                                                                       | no                 |
| `scripts/check-imports.sh`    | The import rules, run by `make lint`                                                                                               |                    |

Dependency direction: `cmd/xpkitui` → `app` → `tui`, `screens/*`, `form` →
`kit`;
`app`, `screens/*` → `state`; `screens/home` → `filekind`; `app`,
`screens/logs` → `logcapture`. `kit` imports no package of the module: what
it shows about a file is given to it by the screen. `state`, `filekind`,
`logcapture`, `version` and `testenv` import no screen package. `app`, `tui`
and `logcapture` import `xlog`. No package imports `xpki` yet; it comes with
`internal/provider` and `internal/ops` (PLAN.md, M2).

## Concept index

| Concept                                            | File                                                          | Entry point                                                                                                       |
| -------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Command line (`[path]`, `--version`, `--ascii`)    | `internal/app/app.go`                                         | `cli`, `run`, `locate`                                                                                            |
| Exit codes                                         | `internal/app/app.go`                                         | `exitOK`, `exitError`; kong gives 80 for usage                                                                    |
| Controlling terminal                               | `internal/app/app.go`                                         | `controllingTerminal`, `terminal`                                                                                 |
| Core files disabled                                | `internal/app/harden_unix.go`                                 | `disableCoreDumps`                                                                                                |
| Loading the state at start                         | `internal/app/app.go`                                         | `openState`                                                                                                       |
| Where the log goes at start and end                | `internal/app/logs.go`                                        | `startLog`, `runLog`, `parseLevel`, `logger`                                                                      |
| The log of `xlog`: file, memory, waiting for lines | `internal/logcapture/capture.go`                              | `Capture`, `Entry`, `Capture.Next`                                                                                |
| Removing a secret from the log                     | `internal/logcapture/redact.go`                               | `Redactor.Add`, `Redactor.Redact`, `Mark`                                                                         |
| Log files of a run, and how many runs are kept     | `internal/logcapture/run.go`                                  | `OpenRun`, `Prune`, `DefaultBase`, `KeepRuns`                                                                     |
| Keeping library output off the screen              | `internal/logcapture/redirect_unix.go`                        | `Redirect`                                                                                                        |
| Logs workspace                                     | `internal/tui/screens/logs/logs.go`                           | `New`, `Options`, `Source`, `Model.wait`                                                                          |
| Which workspaces exist, and their order            | `internal/app/app.go`                                         | `run` (the `Workspaces` list)                                                                                     |
| Root model                                         | `internal/tui/model.go`                                       | `New`, `Options`, `Model`                                                                                         |
| Routing of keys and messages                       | `internal/tui/model.go`                                       | `Model.Update`, `Model.broadcast`                                                                                 |
| A form: declaration, stages, messages              | `internal/tui/form/form.go`                                   | `Spec`, `Field`, `Kind`, `New`, `SubmittedMsg`, `CancelledMsg`                                                    |
| A file or folder field of a form                   | `internal/tui/form/path.go`                                   | `pathField`, `browseMsg`; `Model.browse`                                                                          |
| Review page: what is read and written              | `internal/tui/form/review.go`                                 | `Model.check`, `reviewMsg`, `Model.ready`                                                                         |
| A PIN in a form                                    | `internal/tui/form/form.go`                                   | `Secret`, `Spec.Redact`, `pasteKey` in `theme.go`                                                                 |
| Options that depend on other fields                | `internal/tui/form/values.go`                                 | `store`, `accessor`, `Field.Options`                                                                              |
| Text that is typed or pasted                       | `internal/tui/kit/sanitize.go`                                | `Typed`                                                                                                           |
| Work that takes time: one operation, cancel        | `internal/tui/kit/operation.go`, `internal/tui/model.go`      | `kit.Operation`, `kit.StartOperation`, `kit.CancelOperation`, `kit.ErrBusy`; `Model.start`, `run`, `Model.finish` |
| Header: operation, log level, time                 | `internal/tui/model.go`                                       | `Model.context`, `Model.status`, `Model.tick`, `kit.LogLevelMsg`                                                  |
| Settings: log level, borders                       | `internal/tui/screens/about/about.go`, `internal/app/logs.go` | `about.Options`, `Model.save`; `logLevels`, `setLevel`, `levelName`                                               |
| The list of the keys (`?`, `f1`)                   | `internal/tui/model.go`                                       | `Model.helpView`, `Model.typing`, `KeyMap.Help`                                                                   |
| Keys that are text while a field is typed in       | `internal/tui/kit/workspace.go`                               | `Typist`; `Browser.Typing`, `home.Model.Typing`                                                                   |
| What a workspace is                                | `internal/tui/kit/workspace.go`                               | `Workspace`                                                                                                       |
| Layout of the screen, minimum size                 | `internal/tui/kit/frame.go`                                   | `Frame`, `BodySize`, `TooSmall`, `MinWidth`                                                                       |
| Global keys, function keys of workspaces           | `internal/tui/kit/keys.go`                                    | `DefaultKeyMap`, `KeyMap`                                                                                         |
| Colors, ASCII borders                              | `internal/tui/kit/theme.go`                                   | `NewTheme`, `Theme`                                                                                               |
| One-line message in the footer                     | `internal/tui/kit/notice.go`                                  | `NoticeMsg`, `Notify`, `NotifyError`                                                                              |
| Making outside text safe to draw                   | `internal/tui/kit/sanitize.go`                                | `Sanitize`, `SanitizeLine`                                                                                        |
| Drawing a path that may not fit                    | `internal/tui/kit/frame.go`                                   | `FitPath`                                                                                                         |
| Which key hints the footer shows                   | `internal/tui/kit/frame.go`                                   | `Frame.footer`, `Frame.Keys`, `Frame.GlobalKeys`                                                                  |
| File and folder browser                            | `internal/tui/kit/browser.go`                                 | `NewBrowser`, `BrowserOptions`, `PickedMsg`                                                                       |
| What a file is (kind and summary)                  | `internal/filekind/filekind.go`                               | `Describe`, `DescribeContent`, `Kind`                                                                             |
| Which kinds a selection accepts                    | `internal/tui/screens/home/home.go`                           | `selections`, `lookKinds`, `describer`                                                                            |
| Picking a selection, saving the state              | `internal/tui/screens/home/home.go`                           | `Model.browse`, `Model.Look`, `Model.save`                                                                        |
| Where a browser starts (working folder)            | `internal/tui/screens/home/home.go`                           | `Model.startDir`, `Model.base`, `Model.left`                                                                      |
| Typing a location in the browser                   | `internal/tui/kit/browser.go`                                 | `startGo`, `goTo`, `completePath`, `resolvePath`                                                                  |
| State file: location, format, permissions          | `internal/state/state.go`                                     | `DefaultPath`, `Load`, `Store.Save`                                                                               |
| What can be remembered                             | `internal/state/state.go`                                     | `Kind*`, `Choice*`, `Settings`                                                                                    |
| Forgetting the state                               | `internal/state/state.go`                                     | `Store.Forget`; key `f` in `screens/about`                                                                        |
| Remembered file that is gone                       | `internal/tui/screens/home/home.go`                           | `Model.check`, `checkedMsg`                                                                                       |
| Keys as test messages                              | `internal/tuitest/tuitest.go`                                 | `Key`, `Text`                                                                                                     |
| Running the commands of a model in a test          | `internal/tuitest/tuitest.go`                                 | `Drive`, `Run`                                                                                                    |
| Golden files                                       | `internal/tuitest/tuitest.go`                                 | `Golden`, `Plain`, the `-update` flag                                                                             |
| Build version                                      | `internal/version/current.go`                                 | `Current`; set by `LDFLAGS` in the `Makefile`                                                                     |
| Import rules                                       | `scripts/check-imports.sh`                                    | `make check-imports`, a part of `make lint`                                                                       |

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
- A remembered file is not opened at start. Home shows it.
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
- The header has `no provider`, then `[running]` or `[cancelling]` and the
  title of the operation; on the right the level of the log
  (`Options.LogLevel`, then `kit.LogLevelMsg`) and the time in UTC. The
  clock is `Options.Clock`, read by a command when a minute ends; `View`
  reads no clock. Without a clock the header has no time, as in the golden
  files.

- `?` and `f1` show the list of the keys in place of the workspace
  (`Model.helpView`): every key of `Workspace.Keys()` in the state the
  workspace is in, and the keys that work everywhere. The footer shows only
  the keys that fit; the list shows all. Any key closes the list and is not
  given to the workspace.
- While the open workspace is a `kit.Typist` that is typing, `?` is text
  and goes to the workspace; `f1` still opens the list.
- `ctrl+c` quits when nothing runs. `f2` to `f10` open a workspace by its
  place on the bar; a function key without a workspace goes to the open
  workspace, as every other key does.
- A message that is not a key goes to **every** workspace: the result of a
  command belongs to the workspace that started it, which may not be the
  open one. A workspace ignores the messages it does not know. Message types
  of a workspace are unexported, so two workspaces cannot take each other's.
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
- The active workspace is marked with brackets, not with color alone.
- `Workspace` is defined here, not in `tui`, so that a screen package does
  not import the root model.

### `internal/tui/form`

Forms from a declaration (`Spec`: pages of `Field`s). The only importer of
huh. No screen uses it yet: the first are the Providers and Keys workspaces
(PLAN.md, M2).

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
  before `SubmittedMsg` leaves the form with the values.
- **Validation.** `Field.Validate` runs when a field is left; huh does not
  leave a page with an error on it. `Spec.Validate`, which is the
  `Validate` of the request the form fills, runs when the last page is
  left. The text of an error is sanitized: it may quote a value.
- **Review page** (`review.go`): every value, each file that is read with
  whether it is there, each file `Spec.Writes` names with whether it
  exists. The files are looked at by a command (`Model.check`, `reviewMsg`
  with a sequence number). `enter` confirms only when that has returned,
  nothing is missing and the values are valid; it sends `SubmittedMsg`
  once. `esc` builds the pages again with the values.
- `esc` on a page sends `CancelledMsg`. The workspace that shows the form
  takes both messages by the ID of the form.
- `Keys` are the keys of the field with the focus, as huh names them
  (`keyMap` in `theme.go` gives them the texts of the footer and takes the
  letters away from lists). `Typing` is true while an input has the focus.
- `styles` maps `kit.Theme` to huh: 16 colors, and with `--ascii` no
  character outside ASCII.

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

### `internal/tui/screens/about`

Version, Go version, platform, the settings, the path of the state file.

- `l` takes the next of `Options.Levels` as the level of the log: the model
  changes at once, and a command calls `Options.SetLevel`, writes the
  settings to the state file and tells the header (`kit.LogLevelMsg`). A
  level that could not be saved is still in use for the run.
- `b` changes the setting of the borders. It is used from the next start:
  every workspace has the theme it was made with.
- `f` asks whether to delete the remembered state; only `y` deletes, every
  other key keeps. The settings go with the file; the level of the run
  stays.
- The workspace knows no level of `xlog`: the names and the function come
  from `internal/app` (`logLevels`, `setLevel`).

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

### `internal/logcapture`

What the libraries report while the program runs. No Bubble Tea.

- `Capture` is the `io.Writer` of the JSON formatter of `xlog`. For each
  line it replaces the registered secrets (`Redactor`), writes the line to
  the file it was given, parses it into an `Entry` and keeps the last
  `DefaultLines` (2000) in memory. A piece of a line waits for its end; a
  line of more than 1 MiB is cut.
- `Write` never fails: a log file that cannot be written does not stop what
  is logged. `Err` has the reason, and the lines stay in memory.
- `Next(ctx, after)` waits for lines after a sequence number; `Since` does
  not wait. A screen calls `Next` in a command. Sequence numbers start at 1
  and have no gaps, so a reader sees when lines were dropped from memory.
- `Entry` has the time, level letter, package, function and message of a
  record of `xlog`, and the other fields sorted by key. A line that is not
  such a record is its own message.
- `Redactor.Add` registers a secret; `Redact` replaces it by `<redacted>`,
  as it is and as a JSON encoder writes it. A secret shorter than
  `MinSecret` (4) is refused: it could not be told from ordinary text.
  Whoever reads a PIN registers it before the provider gets it (M2).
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
  messages back, until nothing is left. A command that does not return in
  50 ms is taken for a timer and dropped. `tea.Quit` ends the drive. 500
  steps without rest fail the test.
- `Run` takes `tea.Batch` and `tea.Sequence` apart. The message of
  `tea.Sequence` has an unexported type and is found by reflection; an
  update of Bubble Tea that changes it shows in `TestDrive`.
- `Golden` compares `Plain(view)` with `testdata/<name>.golden`. The
  `-update` flag exists only in test binaries that import this package.

### `internal/version`, `internal/testenv`

Taken from `xpki`. `version.Current()` returns the version linked in by
`make build`, or what the Go build recorded. `testenv` gates a test on an
external fixture; nothing uses it yet apart from the version test.

## Tests

| What                             | Where                                    | How                                                                                                                                                                                      |
| -------------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| State file                       | `internal/state/state_test.go`           | Round trip in a temporary directory, strict decoding                                                                                                                                     |
| Frame, sanitizer                 | `internal/tui/kit/*_test.go`             | Exact sizes, table of hostile inputs, `FuzzSanitize`                                                                                                                                     |
| File browser                     | `internal/tui/kit/browser_test.go`       | A temporary folder; hostile names; 2000 entries                                                                                                                                          |
| File kinds                       | `internal/filekind/*_test.go`            | Objects made with `crypto/x509`; a pipe; a large file                                                                                                                                    |
| Picking and saving               | `internal/tui/screens/home/pick_test.go` | Keys through the browser to the state file on disk                                                                                                                                       |
| Root model                       | `internal/tui/model_test.go`             | Fake workspaces, golden files at 80x24 and 120x40                                                                                                                                        |
| Forms                            | `internal/tui/form/form_test.go`         | A model around a form that keeps what it reports; one key per drive, because huh moves between fields with commands; a form under the root model is in `internal/tui/model_test.go`      |
| Workspaces                       | `internal/tui/screens/*/*_test.go`       | Golden files, hostile and long paths                                                                                                                                                     |
| Whole program                    | `internal/app/app_test.go`               | `run` on a terminal that is a buffer; `operator` types a key when the screen shows what a person waits for                                                                               |
| Log capture                      | `internal/logcapture/*_test.go`          | The real JSON formatter of `xlog`; a child process that writes to file descriptor 2                                                                                                      |
| Streams of the program           | `internal/app/logs_unix_test.go`         | The test binary runs again as a child with `redirect`; the parent reads its streams and files. One child panics in the screen: the terminal is restored and the trace is in `stderr.log` |
| The built binary and `--version` | `internal/version/cli_test.go`           | Builds `cmd/xpkitui`; skipped with `-short`                                                                                                                                              |

## Build and CI

`Makefile` includes `.project/gomod-project.mk`, which has `test`, `lint`,
`covtest`, `fmt`. The `Makefile` adds `tools`, `build`, `version`,
`check-imports`. CI is `.github/workflows/unittest.yml`: `make lint`,
`make vars generate build`, `make covtest`, `git diff --exit-code`, and a
total coverage above `MIN_TESTCOV` (50). `cmd/xpkitui/main.go` is left out
of the coverage total (`COVERAGE_EXCLUSIONS`).
