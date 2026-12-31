# xpkitui

A terminal UI for [`xpki`](https://github.com/effective-security/xpki): key
ceremonies for root and issuing CA certificates on an HSM or a KMS, provider
and crypto configurations, certificate and CSR profiles, and the functions
of `hsm-tool` and `xpki-tool`.

`xpkitui` links the `xpki` packages and calls them in its own process. It
does not run `hsm-tool` or `xpki-tool`.

![xpkitui Home with workspace shortcuts and the first-run guide](Documentation/xpkitui.png)

## Install

From a release: download the archive of your platform, `checksums.txt` and
`checksums.txt.minisig` from the
[releases](https://github.com/effective-security/xpkitui/releases), and
check them before you unpack the archive:

```sh
minisign -Vm checksums.txt -P RWR892i2JmlPjpUM3XqoplFsg83Ik7DUZXXKWzcV0dUvCGHBWHCnyuK6
sha256sum --ignore-missing -c checksums.txt
tar xzf xpkitui_<version>_<os>_<arch>.tar.gz
```

On macOS, `shasum -a 256` takes the place of `sha256sum`, with the same
arguments. The trusted comment minisign prints names the version. There are archives
for linux/amd64 and linux/arm64 (glibc 2.35 or newer) and darwin/arm64;
[Documentation/release.md](Documentation/release.md) has the details.

Once installed, `xpkitui upgrade` installs a newer release in place of
the executable, with the same checks: the signature of `checksums.txt`
with the key compiled into the program, the version its trusted comment
names, and the digest of the archive. The previous executable is kept as
`xpkitui.old`. On a machine without a network, bring the archive of the
platform, with the name it was downloaded with, and `checksums.txt` with
`checksums.txt.minisig` next to it, and run `xpkitui upgrade --from
<archive> --checksums <checksums.txt>`. It installs the release that is
named in the signed checksum file, when that release is newer than the
build: check that it is the latest release before you bring it.

With Go, at the version of `go.mod`, and a C compiler for the PKCS#11
provider:

```sh
go install github.com/effective-security/xpkitui/cmd/xpkitui@latest
```

A ceremony is run with a release: the evidence records the SHA-256 of the
program, and a session is resumed only by the program that opened it.

## First run

```sh
xpkitui            # needs a terminal of 80x24 or larger
xpkitui <folder>   # every file is picked from this folder first
```

Home remembers your selections. Use the arrows and `enter` to pick a file
or open a folder. Press `s` to pick the current folder. Press a workspace
number to go there directly, even if the tab is off screen. Use
`tab` and `shift+tab` to move between workspaces,
`?` for shortcuts (`f1` while typing), and `ctrl+c` to quit. Shortcuts
are underlined and use the terminal's yellow unless color is disabled
(for example, by `NO_COLOR`).

- **Try temporary keys** with `2` (Providers), then `m`. Press `3` (Keys)
  to list or generate keys. Disconnecting discards the in-memory keys.
- **Check files offline** with `4` (Inspect) for certificates and requests
  or `5` (Profiles) for a CSR profile or CA configuration.
- **Use a provider** with `2`, then `o` to browse configurations or `n`
  to create one. Once connected, `6` (Sign) opens the signing tools.
- **Rehearse a ceremony** with `7`, then `n` for a template, `o` to browse
  plans or `enter` to check the selected plan. Press `h` to rehearse in
  memory; the result goes to `rehearsal/<plan name>` in the output folder. A live session loads the providers specified in the plan.

To try the [development SoftHSM token](etc/dev/README.md) on its own,
start `bin/xpkitui`, press `2`, then `o` and choose
`etc/dev/ceremony/softhsm.json`. Verify the module and press `y`.
When Providers shows **Connected**, press `3` to list the keys.

The module installed by `make hsmconfig` uses its own token store
automatically. An explicit `SOFTHSM2_CONF` takes precedence. If the token
is missing, check that setting before recreating anything.

The [operator guide](Documentation/operator-guide.md) goes through a
ceremony, and its Appendix A is a whole ceremony on a SoftHSM token, alone.

## What it does

Nine workspaces: Home, Providers, Keys, Inspect, Profiles, Sign,
Ceremony, Logs and About.

- **Ceremony** writes, checks, rehearses and runs a key ceremony. A plan
  is a folder with `ceremony.yaml` and the files it names; `n` writes one
  from a template (a root and two levels of issuing CAs, an issuing CA
  under a root that exists, a root only, a request for a CA outside the
  plan, the signature of a request from another machine). `etc/prod` has
  plans for CAs on machines of their own, to copy and change. CSR profiles
  and the CA configuration may have variables of the environment,
  `${NAME}`, whose values the plan has. The plan is checked with its CA
  configuration and CSR profiles, and rehearsed with keys in memory, which
  shows every certificate it makes. A request session makes the keys on the HSM or KMS, and a root
  certificate in the same step; a signing session, in another run, signs
  the requests with the keys of their issuers, and the CRL of a CA that is
  offline. Each session has a
  preflight (the program, the clock, the plan, the people present, the
  modules, the providers), an approval before each signature, checks
  after each step, and leaves a sealed folder of evidence: a transcript
  in which each record holds the digest of the one before, the log, the
  files, a manifest and a report to sign. A session that stopped is
  resumed, a step that failed is tried again or the session aborted.
  `xpkitui ceremony verify` checks sealed sessions, without a screen.
- Home shows the files in use: crypto configuration, CA configuration, CSR
  profile folder, ceremony plan, output folder. File pickers list folders
  and matching files. Folder pickers show a read-only preview of files
  and counts that include hidden entries. Use `o` to browse all files.
- With `xpkitui <folder>` every picker starts in that folder. In a picker,
  `g` takes a typed or pasted location.
- What was picked is remembered in the state file and shown at the next
  start. About can delete it.
- Providers opens a crypto configuration, the configuration of one token
  (PKCS#11, AWS KMS, Google Cloud KMS), or the provider that keeps keys in
  memory. Before a PKCS#11 module is loaded, its file is shown with owner,
  mode and SHA-256 and has to be confirmed. A PIN the configuration does
  not have is typed; it is tried once and kept nowhere. `v` checks the
  configuration: the keys the library does not know, with their lines, the
  rules of each kind of provider, and what the open providers answer. `n`
  is a wizard that writes a new configuration, alone or in a crypto
  configuration, and shows the file and its check before it is written.
  For a PKCS#11 token it can list the tokens of the module to choose from,
  after the file of the module was shown and confirmed; it logs in to
  none.
- Keys does what `hsm-tool hsm key` does: it lists the keys of a token page
  by page with a filter, describes a key, generates one (RSA, ECDSA,
  ML-DSA) and destroys one after its label was typed.
- Sign does what `hsm-tool csr` does, with the keys of an open provider:
  New request creates a key and the certificate request the key signs,
  Sign a request signs it with
  the key of a CA, and Issue does both in a row or creates a root that
  signs itself. The files are picked in the browser. Before a key signs,
  the program shows what is signed and by which key, and the operator
  types `approve`; nothing else starts a signature. A key of a CA that is
  in a file in plain is called out before and after. A file that exists
  is replaced only when the form says so, and a file the operation reads
  is never replaced: a new key is not written over the key of its CA.
  What is shown for a certificate is the certificate itself: the library
  makes it without signing it, so what the library refuses (a rule of the
  profile about the key or the names, an extension the profile does not
  allow) is said before the approval, and before the key of a root is
  made. A CA configuration with values from other places (`file://`,
  `secret://`) is refused: the file that was shown is all that decides
  it.
- Inspect does what `xpki-tool` does. It shows a folder with what every
  file is, and a certificate or a chain, a certificate request, a CRL and
  an OCSP response as `xpki-tool` prints them, from a file or from pasted
  PEM, with a search; a private key is never shown. A chain is a tree of
  its certificates. Validate builds the chain to the roots of a file or of
  the system. Fetch CRL and Ask OCSP show the addresses a certificate
  names before they ask them, and say whether the answer is signed by the
  issuer. The program makes no request the operator did not start, and
  follows a redirect only on the host that was asked. What was shown can
  be saved to a folder.
- Profiles opens a CSR profile or a CA configuration and checks it as the
  library reads it: a key the library does not know is shown at its line
  (a key in capitals, such as `O:`, is one), with the rules of a CA, of a
  root and of an ML-DSA key. The file is changed in a form of its usual
  fields, which changes the line of a field and keeps the comments, as
  text on the screen, or in your editor (`VISUAL` or `EDITOR`, on a copy
  that is read back). Nothing is written before `s` shows the difference
  and `enter` confirms it; the file before is kept as `.bak`. `p` previews
  the certificate a profile makes, self-signed or signed by a CA made for
  the preview, with keys that exist in the memory of the program only.
- Logs shows what the libraries logged in this run. The same lines are in
  `xpkitui/logs/<time>-<pid>/xpki.log` under the cache directory of the
  user (`~/.cache` on Linux), next to what was written to the standard
  streams while the screen was on. The files of the last ten runs are kept.
- About shows the version, which kinds of providers the build has, and the
  settings: the level of the log, the borders, and the timeout and the
  proxy of a request to the network. `u` asks GitHub for the latest
  release, as `xpkitui version --check` does; nothing is asked unless you
  ask.

## Documentation

- [Operator guide](Documentation/operator-guide.md): the day of a
  ceremony, and a practice run on SoftHSM
- [Releases](Documentation/release.md): the files of a release, how to
  check a download, how a release is made
- [Terminals](Documentation/terminals.md): the terminals that were checked
- [Security review](Documentation/security-review.md)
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
make test-tags        # the builds that leave a provider out, and no cgo
```

Some tests need a fixture and are skipped without it: a SoftHSM token and
two local-kms containers. Both need Docker. They are apart from the
fixtures of `xpki`: their own folder, token, project and ports, so the
tests of both can run on one machine.

```sh
make hsmconfig        # SoftHSM with a new token under ~/.xpkitui
make start-local-kms  # the local-kms containers, on the ports 14565 and 24566
make stop-local-kms   # removes them
```

`make hsmconfig` erases the token that was there. With
`XPKI_INTEGRATION=required`, as in CI, a test fails without its fixture.
[`etc/dev`](etc/dev/README.md) has the provider configurations of these
fixtures, profiles of a development PKI and an example of a ceremony plan,
and says how to try them in the program.

A build can leave a provider out with a tag of `xpki`
(`make build BUILD_FLAGS="-tags xpki_without_gcp"`; also
`xpki_without_aws`, `xpki_without_pkcs11`), and a build with
`CGO_ENABLED=0` has no PKCS#11 provider. About says what a build has.

## Run

```sh
bin/xpkitui            # needs a terminal of 80x24 or larger
bin/xpkitui <path>     # start in this folder: every file is picked from it
bin/xpkitui --ascii    # borders of +, - and |
bin/xpkitui --version
bin/xpkitui version --check   # the latest release on GitHub, next to this build
bin/xpkitui upgrade           # install it, verified; the previous one is xpkitui.old
bin/xpkitui upgrade --from <archive> --checksums <checksums.txt>   # without a network
bin/xpkitui ceremony verify <session>... [--crypto <configuration>]
```

`ceremony verify` checks sealed ceremony sessions without the screen and
exits with 0 when every check holds; with `--crypto` it also reads every
key back from its provider, after the module was confirmed and the PIN
typed on the terminal.

There is no flag for a configuration, profile or output file. Files and
folders are picked in the program and remembered in
`xpkitui/state.yaml` under the configuration directory of the user
(`~/.config` on Linux). The state has paths and choices only. A remembered
file is shown at the next start and is not opened until it is asked for.

A terminal, or a program the terminal runs in, may take some keys for
itself: function keys and `alt` with a digit often. That is why a workspace
is opened by several keys. `?` lists the keys of the screen.

| Where      | Key                               | Action                                                                                                      |
| ---------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Everywhere | `tab`, `shift+tab`                | The next and the previous workspace                                                                         |
| Everywhere | `1` to `9`                        | The workspace with that digit on the bar                                                                    |
| Everywhere | `alt+1` to `alt+9`, `f2` to `f10` | The same. They also work in a form and while a line is typed, where `tab` and the digits belong to the form |
| Everywhere | `?`, `f1`                         | The list of the keys of the screen; `f1` while a field is typed in                                          |
| Everywhere | `ctrl+c`                          | Quit. While an operation runs or a session is open it asks first; the second press cancels and quits      |
| Home       | `up`, `down`                      | Move between the files in use                                                                               |
| Home       | `enter`                           | Pick the file or folder                                                                                     |
| Home       | `o`                               | Browse a folder                                                                                             |
| Home       | `x`                               | Clear the selection                                                                                         |
| Browser    | `enter`                           | Open the folder, or pick the entry with `*`                                                                 |
| Browser    | `left`, `backspace`               | Parent folder                                                                                               |
| Browser    | `g`                               | Go to: type or paste a location; `tab` completes                                                            |
| Browser    | `/`                               | Filter by name                                                                                              |
| Browser    | `m`                               | Check more entries when a file picker reports unchecked entries                                             |
| Browser    | `.`                               | Show hidden files                                                                                           |
| Browser    | `s`                               | Pick this folder, when a folder is asked for                                                                |
| Browser    | `esc`                             | Close                                                                                                       |
| Ceremony   | `o`, `enter`                      | Open a plan; `enter` opens the plan in use, and on an entry its CSR profile in Profiles                 |
| Ceremony   | `n`                               | Write a new plan from a template; `i` says what each field of a plan is                                     |
| Ceremony   | `h`, `v`                          | Rehearse the plan in memory; show the rehearsal. `enter` on a step opens its certificate in Inspect         |
| Ceremony   | `s`                               | Start a session, or go back to the open one; `t` request or signing, `a` add an input session               |
| Ceremony   | `enter`                           | In a session: review the next step; type `approve` to run it. After the last step: close and seal           |
| Ceremony   | `a`, `d`                          | In a session: abort it; after a failed step, destroy a key it left over, by its typed label                 |
| Ceremony   | `l`                               | The sessions of the plan: `enter` resumes one that is not sealed, `v` verifies a sealed one                 |
| Providers  | `enter`                           | Open the configuration that is shown                                                                        |
| Providers  | `o`                               | Pick a crypto configuration, or the configuration of one token                                              |
| Providers  | `m`                               | Open the provider that keeps keys in memory                                                                 |
| Providers  | `a`, `x`                          | Add the configuration of another token to open with the first; remove the added ones                        |
| Providers  | `y`                               | Load the PKCS#11 module that is shown; `esc` or `n` does not                                                |
| Providers  | `r`                               | List the tokens again                                                                                       |
| Providers  | `d`                               | Disconnect                                                                                                  |
| Providers  | `v`                               | Check the configuration: syntax, static rules, and the open providers                                       |
| Providers  | `n`                               | Write a new configuration with the wizard                                                                   |
| Keys       | `enter`                           | Describe the key; there `p` reads the public key and `t` the tags                                           |
| Keys       | `/`                               | List the keys whose label starts with what is typed                                                         |
| Keys       | `f`                               | The form with every filter: label, types, usage, states, tags, page size, token                             |
| Keys       | `n`, `b`                          | The next page, the page before                                                                              |
| Keys       | `g`                               | Generate a key: a form, a review page, the result                                                           |
| Keys       | `d`                               | Destroy the key, after its label was typed                                                                  |
| Keys       | `r`                               | Read the page again                                                                                         |
| Keys       | `s`                               | The keys of the next provider, when several are open                                                        |
| Logs       | `up`, `down`, `home`              | Move; the newest line is no longer followed                                                                 |
| Logs       | `end`                             | Follow the newest line                                                                                      |
| Logs       | `l`                               | Level: all, info and above, warnings and errors, errors                                                     |
| Logs       | `enter`                           | The whole record of the line                                                                                |
| About      | `u`                               | Check for updates: the latest release on GitHub, next to this build                                         |
| About      | `l`                               | The level of the log: error, warning, info, debug. It is remembered                                         |
| About      | `b`                               | Borders: box drawing or ASCII, from the next start                                                          |
| About      | `f`                               | Forget: delete the remembered state                                                                         |

## License

[MIT](LICENSE)
