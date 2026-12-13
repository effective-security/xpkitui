# Terminals

What the compatibility pass of `PLAN.md`, M7.1, checked: on which terminals
`xpkitui` draws and takes its keys, how each was checked, and what was not.
The design of the screen is in [DESIGN.md](design/DESIGN.md), section 5.

Checked on 2026-12-13 with `xpkitui` v0.1.23 (616332e and the changes of
M7.1),
Bubble Tea v2.3.0, Lip Gloss v2.1.1, huh v2.0.3, on Ubuntu 26.04.1 LTS
(Linux 7.0), with the terminfo entries of ncurses 6.6.

## How a terminal was checked

- **Run**: the program ran in the terminal, at 80 by 24, and the keys were
  typed as key names, which the terminal turned into the bytes it sends
  (`tmux send-keys`).
- **Bytes**: the bytes the terminal sends for each key, from its terminfo
  entry and its documentation, go through the input of the program and
  must arrive as the key (`TestTerminalKeys` in
  `internal/app/terminal_test.go`). The program was also run in tmux with
  `TERM` set to the terminal, so that it took its colors from that name;
  tmux drew it, not the terminal.
- **Not checked**: no such terminal here.

## The matrix

| Terminal | `TERM` | Version | How | 80 by 24 | F1 (help) | F2 to F10 (workspaces 1 to 9) | `alt` and a digit | `tab`, `shift+tab` | Backspace | Result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tmux | `tmux-256color` | 3.6 | Run | yes | yes | yes | yes | yes, yes | yes | Works |
| GNU screen, in tmux | `screen`, `screen.xterm-256color` | 4.09.01 | Run | yes | yes | yes | yes | yes, yes | yes | Works |
| An xterm-compatible terminal | `xterm-256color` | terminfo of ncurses 6.6 | Bytes | yes | yes | yes | yes | yes, yes | yes | Works; no real xterm was run |
| Linux console | `linux` | terminfo of ncurses 6.6 | Bytes | yes | yes, fixed | yes, F1 to F5 fixed | yes | yes, yes (fixed) | yes | Works after the fixes below; not run on a real console |
| Serial `vt220` | `vt220` | terminfo of ncurses 6.6 | Bytes | yes | yes (PF1) | F2 to F4 are PF2 to PF4, F6 to F10 work, there is no F5 | when the terminal sends `ESC` before the key | yes, no `shift+tab` | yes, fixed | Works with `--ascii` (below); not run on a real VT220 |
| macOS Terminal | `xterm-256color` | | Not checked | | | | | | | No Mac here |

The environment of D7 (DESIGN.md, section 15) is not named yet. Its
reference is the Linux console, the row above.

## What was fixed

- **F1 to F5 and `shift+tab` on the Linux console.** The console sends F1
  to F5 as `ESC [ [ A` to `ESC [ [ E`, which Bubble Tea read as the letters
  `A` to `E`: F1 typed an `A` in a field. It sends `shift+tab` as `ESC`
  and `tab`, which Bubble Tea read as `alt+tab`. The program now rewrites
  these bytes to the ones of the same keys that Bubble Tea reads
  (`keyRewrites` in `internal/app/terminal.go`), between the terminal and
  Bubble Tea, which still gets the terminal as a file: it puts it in raw
  mode and cancels a read of it (`TestTerminalKeys` checks that it can).
  On every terminal, `ESC` and `tab` (`alt+tab`, where the desktop leaves
  it to the terminal) is now `shift+tab`.
- **Backspace as `ctrl+h`.** A vt220 (its terminfo entry) and a terminal
  set to send `ctrl+h` for backspace did not erase in a filter, a prompt
  or the word `approve`: those fields take `backspace` only. `ctrl+h` is
  now backspace; no key of the program is `ctrl+h`.
- **Box drawing without UTF-8.** A terminal that does not take UTF-8, as
  a serial terminal, draws each box drawing character as several others,
  and the screen falls apart. The program draws with ASCII, as with
  `--ascii`, when the locale (`LC_ALL`, `LC_CTYPE`, `LANG`, the first that
  is set) does not say UTF-8, and when none is set. A serial login of
  Debian or Ubuntu gets the locale of the system (`/etc/default/locale`,
  through `pam_env`), which is UTF-8 there: a serial terminal needs
  `--ascii`, or `LANG=C` for the program. `TestProgramASCII` runs the whole program with `--ascii`
  through a plan, its rehearsal, a form, the help and every workspace,
  with the keys of the Linux console, and checks that the terminal gets no
  byte that is not ASCII.

What the rewrite does not do:

- A read leaves room for what the rewrites add, so it may stop before
  all that is waiting. When it stops in a sequence and the terminal says
  that more bytes wait (`FIONREAD`, which does not wait), the start of the
  sequence is held for the next read, which has the rest at once
  (`TestRewriteKeysSplit`, at every place a sequence can be cut;
  `TestKeyFileWaiting`). When nothing waits, nothing is held: an escape
  typed alone is not held, wherever it ends a read. A system that cannot
  say what waits holds nothing. A sequence the terminal itself writes in two parts, with time
  between them, is not rewritten; a terminal writes the sequence of a key
  at once, and the console of Linux does.
- It rewrites a pasted text too: a backspace in it is a delete, and an
  `ESC` and a `tab` in it are `ESC [ Z`. A field drops the control
  characters of a paste, so the first is gone and the second leaves
  `[Z`. Neither is in what an operator pastes: a path, a name, a PIN.

The editor of CSR Profiles gets the terminal itself as its input, not the
input of the screen, which `os/exec` would give it through a pipe
(`ttyExec`, `TestTTYExec`): vi said that its input is a terminal, and the
first key after it was read by the program.

## Colors, `NO_COLOR` and ASCII

- The program uses the 16 colors of the terminal. Through tmux, with
  `TERM=xterm-256color`, `linux` and `vt220` alike, it sent bold (1),
  faint (2), reverse (7), cyan (36) and the default color (39), and
  nothing else. A vt220 has no colors and no faint: it ignores them.
- With `NO_COLOR` set, it sent no color, and kept bold, faint and
  reverse. What the screen says does not depend on a color: the golden
  files of the tests are the text without colors, and a state is in them
  as a word or a mark (`[1 Home]`, `>`, `warning`).
- With `--ascii`, or a locale without UTF-8, the borders are `+`, `-` and
  `|`, a tree is drawn with `` `- `` and `|-`, and no byte above 127 is
  sent unless the text from outside has one (a subject in UTF-8, a file
  name): that text is drawn as it is.

## 80 by 24

The screen is drawn at 80 by 24 in every row that was run or checked by
its bytes. Below it, at 79 by 24
and at 80 by 23, it shows "The terminal is too small" and the size it
needs, and nothing else. The golden files of the screens are drawn at 80
by 24 and 120 by 40.

## What the program sends to every terminal

Bubble Tea sends the same sequences whatever `TERM` says. Those a terminal
does not know it is expected to ignore, as a VT220 ignores a private
sequence it does not know; none was checked on a real VT220:

| Sequence | What it is |
| --- | --- |
| `CSI ? 1049 h`, `l` | The alternate screen |
| `CSI ? 2004 h`, `l` | Bracketed paste |
| `CSI ? 25 l`, `h` | Hide and show the cursor |
| `CSI > 1 u`, `CSI < 1 u`, `CSI ? u` | The keyboard protocol of kitty: push, pop, query |
| `CSI > 4 ; 2 m`, `CSI > 4 m` | `modifyOtherKeys` of xterm |
| `CSI ? 2026 $ p`, `CSI ? 2027 $ p` | Queries of synchronized output and of grapheme clusters |
| `CSI ? 5 W` | Tab stops every eight columns, for the tabs it moves with |
| `CSI` `H`, `B`, `C`, `D`, `J`, `K`, `P`, `4 h`, `4 l`, `m` | Cursor movement, erase, delete and insert of characters, attributes |

## Not checked

- A real Linux console, a real serial VT220 and macOS Terminal. What is
  known of macOS Terminal: `alt` with a digit needs "Use Option as Meta
  key", and the function keys of a Mac keyboard need `fn`; `tab` and the
  digits work without either.
- A real xterm, Konsole, GNOME Terminal or another emulator: the bytes of
  `xterm-256color` were checked, and tmux drew the screen.
- The terminal of the ceremony machine, which D7 is to name: the operator
  guide (M7.4) is to have the check of the keys and the borders before a
  ceremony.
