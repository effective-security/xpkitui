# xpkitui

A terminal UI for [`xpki`](https://github.com/effective-security/xpki): key
ceremonies for root and issuing CA certificates on an HSM or a KMS, provider
and crypto configurations, certificate and CSR profiles, and the functions
of `hsm-tool` and `xpki-tool`.

`xpkitui` links the `xpki` packages and calls them in its own process. It
does not run `hsm-tool` or `xpki-tool`.

## Status

The design is accepted and the implementation has started. What works now:

- The program starts on the controlling terminal, draws its frame and
  three workspaces (Home, Logs and About), and quits with `ctrl+c`.
- Home shows the files in use: crypto configuration, CA configuration, CSR
  profile folder, ceremony plan, output folder. Each is picked in a file
  browser that says what every file is by its content (configuration,
  profile, plan, certificate, request, CRL, OCSP response, key) and marks
  the ones that fit.
- With `xpkitui <folder>` every picker starts in that folder. In a picker,
  `g` takes a typed or pasted location.
- What was picked is remembered in the state file and shown at the next
  start. About can delete it.
- Logs shows what the libraries logged in this run. The same lines are in
  `xpkitui/logs/<time>-<pid>/xpki.log` under the cache directory of the
  user (`~/.cache` on Linux), next to what was written to the standard
  streams while the screen was on. The files of the last ten runs are kept.

Nothing that touches a key, a provider or a certificate is implemented yet.
[PLAN.md](PLAN.md) has the order of work and what is finished.

## Design

- [Design](Documentation/design/DESIGN.md)
- [Key ceremony](Documentation/design/ceremony.md): a root is created with
  its certificate in one approved step; every other certificate takes two
  executions, one that creates a key and its request and one that signs a
  request; no key signs before the operator typed an approval
- [Choice of the framework](Documentation/design/framework.md)
- [Code map](Documentation/codemap.md)

## Build

Go, at the version of `go.mod`.

```sh
make tools    # golangci-lint, cov-report, govulncheck, at pinned versions
make build    # bin/xpkitui
make test
make lint
make covtest
```

## Run

```sh
bin/xpkitui            # needs a terminal of 80x24 or larger
bin/xpkitui <path>     # start in this folder: every file is picked from it
bin/xpkitui --ascii    # borders of +, - and |
bin/xpkitui --version
```

There is no flag for a configuration, profile or output file. Files and
folders are picked in the program and remembered in
`xpkitui/state.yaml` under the configuration directory of the user
(`~/.config` on Linux). The state has paths and choices only. A remembered
file is shown at the next start and is not opened until it is asked for.

| Where      | Key                  | Action                                                                                        |
| ---------- | -------------------- | --------------------------------------------------------------------------------------------- |
| Everywhere | `f2` to `f10`        | Open a workspace                                                                              |
| Everywhere | `?`, `f1`            | The list of the keys of the screen; `f1` while a field is typed in                            |
| Everywhere | `ctrl+c`             | Quit. While an operation runs it asks first; the second press cancels the operation and quits |
| Home       | `up`, `down`         | Move between the files in use                                                                 |
| Home       | `enter`              | Pick the file or folder                                                                       |
| Home       | `o`                  | Browse a folder                                                                               |
| Home       | `x`                  | Clear the selection                                                                           |
| Browser    | `enter`              | Open the folder, or pick the entry with `*`                                                   |
| Browser    | `left`, `backspace`  | Parent folder                                                                                 |
| Browser    | `g`                  | Go to: type or paste a location; `tab` completes                                              |
| Browser    | `/`                  | Filter by name                                                                                |
| Browser    | `.`                  | Show hidden files                                                                             |
| Browser    | `s`                  | Pick this folder, when a folder is asked for                                                  |
| Browser    | `esc`                | Close                                                                                         |
| Logs       | `up`, `down`, `home` | Move; the newest line is no longer followed                                                   |
| Logs       | `end`                | Follow the newest line                                                                        |
| Logs       | `l`                  | Level: all, info and above, warnings and errors, errors                                       |
| Logs       | `enter`              | The whole record of the line                                                                  |
| About      | `l`                  | The level of the log: error, warning, info, debug. It is remembered                           |
| About      | `b`                  | Borders: box drawing or ASCII, from the next start                                            |
| About      | `f`                  | Forget: delete the remembered state                                                           |

## License

[MIT](LICENSE)
