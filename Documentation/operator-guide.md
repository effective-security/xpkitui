# Operator guide

How to run a key ceremony with `xpkitui`: what to prepare before the day,
what to do at the keyboard on the day, what to do when something fails, and
what to keep after. It is written for the operator, who types, and for the
witnesses, who watch and keep values. The design behind it is in
[ceremony.md](design/ceremony.md).

Appendix A is a practice run on SoftHSM that needs no HSM and no other
person. Do it once before a real ceremony: it goes through every screen of
the day.

Written for `xpkitui` v0.1 on 2026-12-14, and followed on SoftHSM
(softhsm2pqc 2.7) on Linux.

## 1. What a ceremony is in `xpkitui`

- A **plan** is a folder with `ceremony.yaml` and every file it names: the
  configuration of the providers (where the keys are), the CA
  configuration with the certificate profiles, and a CSR profile for each
  key. It is written and checked before the day.
- A **rehearsal** runs the plan with keys in memory and shows every
  certificate it would make. It touches no HSM.
- A **request session** makes the keys on the HSM or KMS. For a root it
  also makes the root certificate, which the key signs itself. For any
  other CA it makes a certificate request.
- A **signing session**, in another run of the program, signs the
  requests with the keys of their issuers, and writes the bundles. It
  never makes a key.
- Before a key signs, the operator types the word `approve`. Nothing else
  starts a signature.
- Each session is a folder of **evidence**: what was done, the files it
  made, the log, and a transcript in which each record holds the digest of
  the one before. At the end the session is **sealed**, and the program
  shows two values: the **transcript head** and the **manifest digest**.
  The witnesses write them down. Anyone can later check the folder against
  them (`xpkitui ceremony verify`).

The two sessions can be on different days, machines and sites, with
different people. The folder of the request session is carried to the
signing session; it has no private key.

What `xpkitui` does not do: authenticate the people, enforce a quorum, back
up keys, or protect the room. It records the names the operator types.

## 2. Roles

| Role | Does |
| --- | --- |
| Operator | Types every key. Reads each review page aloud before typing `approve` |
| Witnesses | Watch the screen. Compare what is read aloud with the plan they reviewed. Write down the transcript head and the manifest digest of each session, and sign the report |
| Custodians of the HSM | Bring and enter the PIN or the cards of the token, as the HSM requires |

The program asks for one operator at least, and any number of witnesses.

## 3. Keys of the screen

The footer lists the keys of the page; `?` lists all of them.

- `tab` and `shift+tab` go from one workspace to the next, and a digit
  opens the workspace it has on the bar (Ceremony is `7`). In a form they
  move between the fields instead.
- **In a form**, `tab` goes to the next field and `shift+tab` back. `enter`
  on a field of a file or a folder opens the browser to pick one; on any
  other field it goes to the next, and on the last field of the last page
  it shows the review of the form. `ctrl+u` erases what a field has. A
  field that cannot be left empty says so above the fields.
- **A choice** lists its options with `>` on the chosen one; `up` and
  `down` choose another. A question of yes or no shows only the option
  that is chosen, and starts at "No": `down` shows and chooses "Yes".
- **The browser** lists a folder. `enter` opens a folder or picks the entry
  marked `*`, `left` goes to the parent, and `g` takes a typed location:
  `ctrl+u` erases the one it starts with. File pickers list only matching
  files. If the status shows unchecked entries, `m` checks more. When
  picking the current folder, open it and check the path, file preview
  and counts before pressing `s`. Use `.` to see hidden names and `/` to
  narrow the lists. The preview files cannot be selected.
- **A page longer than the screen** moves with `up` and `down`, `pgup`
  and `pgdown`: the review of a step, with the certificate of a root in
  full, the result of a step and a preflight are often longer than 24
  lines.
- `esc` leaves a form, a question or a page. Inspect, which a page of
  Ceremony may open, is another workspace: `7` comes back to Ceremony.

## 4. Before the day

### 4.1 The program

Take a release, not a build of a working copy: the preflight records the
version and the SHA-256 of the executable, and a session can only be
resumed by the same executable.

1. Download the archive of the platform, `checksums.txt` and
   `checksums.txt.minisig` from the release page.
2. Check them ([release.md](release.md), "Checking a download"):

   ```sh
   minisign -Vm checksums.txt -P RWR892i2JmlPjpUM3XqoplFsg83Ik7DUZXXKWzcV0dUvCGHBWHCnyuK6
   sha256sum --ignore-missing -c checksums.txt
   ```

   minisign prints a trusted comment, `xpkitui <version>`: it must name the
   version you downloaded. On macOS, `shasum -a 256` takes the place of
   `sha256sum` here and in the rest of this guide, with the same
   arguments.
3. Unpack it, and note the SHA-256 of the binary (`sha256sum xpkitui`).
   The preflight shows it again on the day (check "tool").
4. `xpkitui --version` prints the version. About (`9`) shows it with the
   ID of the key of the releases, `8E4F6926B668F77C`. On a machine with a
   network, `xpkitui version --check` (or `u` in About) says whether a
   newer release is out, and `xpkitui upgrade` installs it with the
   checks of step 2, keeping the previous executable as `xpkitui.old`.
   On the offline machine, bring the archive, `checksums.txt` and
   `checksums.txt.minisig` of step 1, the signature next to the checksum
   file and the archive with the name it was downloaded with, and run
   `xpkitui upgrade --from <archive> --checksums <checksums.txt>`, which
   makes the same checks but one: nothing tells it the latest release.
   Check that the release it prints is the one of step 1. The upgrade
   refuses while a session that this executable opened is not sealed,
   and names it: resume it and close or abort it first. Where the folder
   of the executable cannot be written, as by an install of root, or the
   build is newer than the release, it prints the steps of an install by
   hand: steps 1 to 3, and the binary put in place of the executable.
   Close or abort every session first: a session is resumed only by the
   executable that opened it.

The Linux binaries need glibc 2.35 or newer.

### 4.2 The plan

1. In the Ceremony workspace (`7`), `n` writes a new plan from a template:
   a root and two levels of issuing CAs, an issuing CA under a root that
   exists, a root only, a request for a CA outside the plan, or the
   signature of a request from another machine. With the CAs on machines
   of their own, as in production, each machine has its own plans:
   [`etc/prod`](../etc/prod/README.md) has them, and the order. `i` says
   what each field of a plan is. A plan names a configuration of its
   providers, which is made first in Providers (`2`, `n`); see 4.3.
2. Open the plan (`o`). The page lists its entries and its findings. A
   plan with an error opens no session; a warning is acknowledged in the
   preflight. The entries are in the groups of the two sessions. `enter`
   on a root or a request opens its CSR profile in Profiles, on a signing
   its certificate profile, and `c` on a root its certificate profile.
   There `p` previews the certificate, and `7` comes back.
   A CSR profile and the CA configuration may have variables of the
   environment, as `o: ${ORG}`. Set them before the program is started; one
   that is not set is an error of the plan. The page lists them with their
   values, which are in the digest: the request and the signing session need
   the same values, on every machine. Write them down with the digest.
3. Rehearse it (`h`). The program shows the folder it writes the
   rehearsal to, `rehearsal/<plan name>` in the output folder of Home, and
   says when it replaces an earlier one; `enter` goes on, and `f` picks
   another output folder. The page lists the steps, and the certificate of
   the step under the cursor; a request step has no certificate. `enter`
   opens the certificate in Inspect, and `7` comes back. Read every
   subject, key, validity, usage and extension. The folder of the plan is
   not written to.
   A certificate starts before the time it is signed, by the backdate of
   its profile (30 minutes in the templates), so that a clock a little
   behind does not make it valid only later.
4. When the plan is agreed, it does not change. Note its **digest** (the
   line "Digest" of the plan page): the preflight shows it on the day, and
   a session records it. Any change of any file of the plan changes the
   digest, and the rehearsal no longer counts for it.
5. Give the witnesses the plan and the rehearsal before the day, so that
   they know what the review pages must say.

Copy the plan folder to the machine of the session as it is. The rehearsal
is not in it: rehearse the plan again on that machine, which needs no HSM,
or copy `rehearsal/<plan name>` into the output folder there. Without it the
preflight asks for an acknowledgment, and no result is compared with the
rehearsal. A session is written, by default, in the output folder, and after
the first one where the last session was; that folder must be writable.

### 4.3 The providers

- The configuration of a token is written in Providers (`2`) with `n`. For
  a PKCS#11 token it asks for the module (the library of the HSM), a
  manufacturer and a model (names you choose, which name the provider),
  and the label or serial of the token.
- For a ceremony, let the PIN be **asked for** when the configuration is
  opened. A PIN read from a file or written in the configuration is read
  by anyone who reads that file. The program never writes a PIN to the
  evidence, and replaces a PIN written in a configuration by `<redacted>`
  in the copy of the plan.
- Note the SHA-256 of the module of the HSM (`sha256sum <module>`). The
  program shows the path, owner, mode and SHA-256 of a module before it
  loads it, and asks to confirm it. A module that others than its owner
  can change fails the preflight.
- A KMS needs its credentials in the environment (for AWS, as the SDK of
  AWS reads them). The names of such variables are recorded, never their
  values.

### 4.4 The machine

- **Clock.** Certificates are dated by the clock of the machine. Set it
  before the day. The preflight shows the time and asks to confirm it
  against a clock of the room; the confirmation counts for five minutes
  from the time shown.
- **Swap.** A PIN is in memory while it is used. The program disables core
  files, but swap is the machine's: use a machine without swap, or with
  encrypted swap.
- **No terminal logging.** A terminal that records what is typed records
  the PIN before the program gets it. Do not run the session inside
  `script`, a logging option of tmux (`pipe-pane`) or of screen (`log`),
  or a terminal with logging on. The program needs no tmux: run it on the
  console or a plain terminal.
- **A clean environment.** Debug variables of libraries write what they
  see: `GODEBUG=http2debug=2` makes Go log the headers of a request to a
  KMS, with its token, and gRPC logs with `GRPC_GO_LOG_SEVERITY_LEVEL`
  and `GRPC_GO_LOG_VERBOSITY_LEVEL`. Such output goes to the log files of
  the session, not to the screen. Start the session from a login with
  none of them; `env` lists what is set. The program removes `TEA_TRACE`
  and `TEA_DEBUG` itself, and says so at start.
- **Network.** A plan has `network: false` unless it says otherwise:
  during a session the program asks no server for a CRL, an OCSP response
  or a certificate. A KMS is still reached for its keys.

### 4.5 The terminal

The screen needs 80 columns by 24 lines at least; a smaller one shows a
message of its size only. Check the terminal of the ceremony machine the
day before, with the practice plan of Appendix A or any plan:

- The borders are drawn as lines. When they are not, start with
  `--ascii`. The program draws with ASCII by itself when the locale is not
  UTF-8.
- `tab` and `shift+tab` move between the workspaces, and the digits `1` to
  `9` open one. On some terminals the function keys or `alt` with a digit
  do not arrive; the digits and `tab` always do. `?` lists the keys of the
  screen.
- `backspace` erases in a field: type a word in the question of an
  approval and erase it.

[terminals.md](terminals.md) has the terminals that were checked.

## 5. The request session

The operator reads each page aloud. The keys are listed at the foot of the
screen.

1. **Start the program** in the folder the plan is in:
   `xpkitui <folder>`. Open the plan: Ceremony (`7`), then `enter` for
   the plan in use, or `o` and pick `ceremony.yaml`. Check the digest
   against the one noted.
2. **Choose the session.** `s`. The page says "request" and lists the
   roots and requests of the plan, each with "yes" under Run; `space`
   leaves one out.
   `f` picks another folder for the session. `enter`.
3. **Load the providers.** For each PKCS#11 module the page shows its path,
   owner, mode and SHA-256. Compare the SHA-256 with the one noted, then
   choose "Yes, it is the module of the ceremony" (`down`, `enter`). Type
   the PIN of each token whose configuration has none: it is drawn as
   stars, and one login is tried with it (a wrong PIN counts against the
   token). `enter` shows what is loaded; `enter` again loads the providers
   and opens the session. The header now shows `REQUEST`, the plan and the
   step.
4. **Preflight.** Type the name of the operator, and the witnesses with
   `;` between two. On the next page the clock of the machine is shown:
   compare it with the clock of the room, counting the seconds since it
   was shown, and choose "Yes, the time is right". The page may also ask
   to acknowledge the warnings of the plan, a plan that was not rehearsed,
   or keys on the token that already have a label of the plan. `enter`
   shows the answers, `enter` runs the checks.
5. **The checks.** Each line says `pass` or `FAIL`: tool (version and
   SHA-256 of the program), clock, plan (its digest, and whether the
   rehearsal is of it), session (a new folder of mode 0700), participants,
   modules, providers, labels, network. A failed check blocks every step:
   `enter` answers again (section 7.1).
6. **Each step.** `enter` reviews the next step. The review says what is
   signed (the subject, whether it is a CA, the validity, the profile), the
   new key (where it is kept, the token, its label and type), the files it
   writes, and for a root the certificate in full. A `.key` file holds
   the URI of the key on the token (`pkcs11:…`), not the key. The operator reads it
   aloud; the witnesses compare it with the plan and the rehearsal. Then
   the operator types `approve` and `enter`. Any other word runs nothing,
   and `esc` goes back.
7. **The result.** Each check of the step, with `pass` or `FAIL`: the
   request and its key, the key on the token (not extractable and
   sensitive, as far as the provider reports these attributes),
   its URI, and for a root its certificate, that it signs itself, and that
   it is as rehearsed. Then what the step made and the last lines of the
   log. `enter` reviews the next step.
8. **Close.** After the last step, `enter` shows what the close checks:
   each new key is read back from its provider and compared with its
   request and certificate. `enter` closes and seals the session.
9. **The values to keep.** The page of the sealed session shows the folder,
   the **transcript head** and the **manifest digest**. Each witness writes
   both down. `v` verifies the session on the screen. The program prints
   the two values again when it ends, below the screen.
10. **Quit** with `ctrl+c`; it asks again only while a session is open. Print `REPORT.md` of the session folder: it has
    the two values, the steps, and a line for the signature of each person
    present.

The folder of the session is named `request-<time>-<plan>`. Copy it, as it
is, to the medium that goes to the signing session. Do not edit any file in
it: `verify` finds any change.

## 6. The signing session

The signing session needs the plan folder (the same digest) and the sealed
request session folder, next to each other or anywhere you can pick them.

1. Start the program, open the plan as in step 1 above.
2. `s`, then `t`: the page says "signing" and lists the signings, the
   bundles and the CRLs of the plan.
3. `a` adds an input: pick the folder of the sealed request session
   (the browser marks it "ceremony session"). Add each session the
   signings take a request or an issuer from. A plan that signs the
   request of another machine has every file in its folder, and the page
   says that none is needed. `enter`.
4. Load the providers and answer the preflight as in a request session.
   The checks also verify each input session (its digests and its
   transcript), each request against the manifest of its session, and that
   the key of each issuer is the key of its certificate. The digest of a
   request of another machine is asked for: type the SHA-256 that came with
   it, by another way than the request itself.
5. **Each signing.** The review shows the certificate to sign (subject,
   whether it is a CA and how many levels below it, validity, public key,
   the SHA-256 of the request, the profile) and the key that signs: its
   provider, ID and label, and the certificate of the CA. Read aloud, type
   `approve`, `enter`. The result checks that the certificate is for the
   key of the request and is signed by the key of its issuer.
6. **A bundle**: `enter` shows what it writes, and `enter` again writes
   it. No key signs it.
7. **A CRL** (section 6.1): the review shows its number, its date, the date
   by which the next one is there, the last CRL with its SHA-256, each
   certificate that is revoked with it, the ones that were revoked before,
   and the key that signs. Type `approve`, `enter`. The result checks the
   signature, the number, and that no entry of the last CRL is lost.
8. **Close** as in a request session: the close verifies the chain of each
   certificate to the root. The witnesses write down the two values.

The folder `signing-<time>-<plan>/out` has the certificates, the bundles
and `HANDOVER.md`, which lists, for each CA, its certificate file, the URI
of its key and the provider of the key: what the configuration of a CA
service needs.

### 6.1 The CRL of an offline CA

A root or a Level 1 CA that is offline signs its CRL in a signing session.
Do it before the next update of the last CRL is over, also when nothing is
revoked, and soon after a certificate under the CA has to be revoked: a
client that finds no current CRL may refuse every certificate of the CA.

On the machine of the CA, the plan is a folder with the certificate of the
CA, the `.key` file with the URI of its key, its last CRL, the certificate to
revoke, the configuration of the providers, and this `ceremony.yaml`:

```yaml
version: 1
name: root-crl-2
description: The CRL of the root, which revokes the first Level 1 CA
crypto: crypto.yaml
output:
  prefix: example_
crls:
  - id: root_crl_2
    issuer:
      cert: example_root.pem
      key: example_root.key
    last: example_root_crl_1.crl
    valid: 4380h
    revoke:
      - cert: example_l1_ca.pem
        reason: superseded
```

- The first CRL of a CA has no `last`. The page of the plan warns about it:
  a second "first" CRL has the number 1 again, and is not taken.
- Without `revoke`, the CRL renews the last one.
- `last` is the CRL that was published last. Keep each CRL with the evidence
  of its session, and compare the number and the SHA-256 of the review with
  the record of the last session. The program cannot know of a newer one.
- `serial` in the place of `cert` revokes a certificate of which there is no
  file. The program cannot check that the CA signed one with that number,
  and the review says so.
- Rehearse the plan and run its signing session as any other. It needs no
  request session, unless the CA is of the same plan.

The CRL is `out/<prefix><id>.crl` of the session. Import it into the service
that publishes it, for `trustyca` with `trustyca ca crl import <file>`, the
CRLs of a CA in the order of their numbers.

The certificates under the CA have to say where the CRL is. The plan that
signs them gives the address:

```yaml
signings:
  - id: l1_ca
    addresses:
      crl: http://pki.example.com/v1/crl/:ISSUER_ID
      issuer: http://pki.example.com/v1/cert/:ISSUER_ID
```

`:ISSUER_ID` stays as it is written: the program puts the key identifier of
the CA in its place. A certificate cannot be given an address later.

### Two digests of one result

The screen shows the SHA-256 of a request or a certificate in two ways:

- **Of the certificate or request itself** (its DER encoding): in the
  checks of a step ("certificate sha256", "request sha256"), in "Request
  SHA-256" of the review of a signing, and as "SHA-256" of a step in
  `REPORT.md`. `openssl x509 -in <file> -outform DER | sha256sum` gives it
  for a certificate, `openssl req ... -outform DER` for a request.
- **Of the file** (its PEM text): in the check "requests" of the
  preflight, in the review of a bundle, in `HANDOVER.md`, in the manifest,
  and as "File ... SHA-256" in `REPORT.md`. `sha256sum <file>` gives it.

"SHA-256 of the request" under "Approved at" in `REPORT.md` is the
approval ID of the review, which identifies what was approved.

## 7. When something goes wrong

### 7.1 The preflight fails

The step list stays blocked. Read the line that says `FAIL`, fix the cause
(the clock, a module, a name), and press `enter` to answer again: what was
typed is kept, except the time, which is shown again. Each run of the
preflight is recorded.

### 7.2 A step fails

The result says FAILED with the reason, and lists the keys the step left.

- `enter` reviews the step again; it needs a new `approve`.
- A **request** step whose key was made and whose request was not signed
  signs with that key on the retry; no second key is made.
- A **root** step makes a new key on a retry, and the first one is left
  over. When the label of the plan has no `*`, the retry is refused until
  the left-over key is destroyed: `d`, then type its label. Another text
  destroys nothing.
- A **signing** step leaves nothing behind.
- `a` aborts the session (7.4).

The program never deletes a key by itself. Keys left over are listed on
the page of the session and in the report.

### 7.3 The program stops

A closed terminal, a power loss or `ctrl+c` pressed twice leaves the
session open. Start the same executable again, open the plan, press `l`:
the sessions of the plan are listed with their state. `enter` on the
session shows what resuming it does, and `enter` again resumes it. The
providers are loaded again, the preflight runs again with the people
present, and the page says what the transcript had and which step ran
when the program stopped. The check of the labels leaves out the keys the
session made itself ("but the key this session made"). A step that ran
then is taken as failed: review it again (7.2). Nothing on the screen
says that a session is open: `l` is the way back to it.

A session is resumed only by the program that opened it (the same
SHA-256), and with the same plan. Only one session is open at a time.

### 7.4 Abort

`a` on the page of the session asks for a reason; an empty one aborts
nothing. The session is sealed as aborted, and the page shows the
transcript head and the manifest digest, which the witnesses keep as for a
closed session. An aborted session is evidence too. Keys it made stay on
the token, and are listed.

### 7.5 The seal fails

When the end of a session is recorded but the seal is not written (a full
disk, for example), the session runs no step, and `enter` seals it again.

## 8. After the ceremony

- **Verify** each session, on any machine, with the values the witnesses
  kept:

  ```sh
  xpkitui ceremony verify <request session> <signing session>
  ```

  It prints each session with "verified" and its transcript head and
  manifest digest, which must be the ones written down; without them the
  check shows only that the folder agrees with itself. With
  `--crypto <plan>/<configuration>` it also reads every key back from its
  provider: it asks to confirm each module and for each PIN on the
  terminal, and prints `Keys read back: <n>, each the key of its result`.
  A key that its provider does not have, or that is not the key of its
  result, is a line `FAIL keys`; a key without a URI is a line
  `Not checked`. The exit code is 0 when
  everything holds.
- **Keep** the session folders as they are, in more than one place. The
  files are mode 0600 in folders of mode 0700; a copy for others needs its
  modes changed on the copy, never on the original.
- **Hand over** `HANDOVER.md` and the files it names to whoever configures
  the CA service ([ceremony.md](design/ceremony.md), section 8).
- **Destroy** keys that were left over, if any, in Keys (`3`): `d` on the
  key, then type its label.

## Appendix A: a practice run on SoftHSM

This runs a whole ceremony with the template "Root and two issuing levels"
on a SoftHSM token of its own, alone. It takes about twenty minutes.

You need:

- `xpkitui` (section 4.1, or `make build` in a checkout: `bin/xpkitui`).
- SoftHSM 2 with ML-DSA, such as softhsm2pqc: its module
  `libsofthsm2.so` and `softhsm2-util`. On a machine of a developer of
  `xpkitui`, `make hsmconfig` installs one in `~/.xpkitui/softhsm2pqc`
  (`lib/softhsm/libsofthsm2.so`, `bin/softhsm2-util`). With a SoftHSM
  without ML-DSA, choose ECDSA for each key in step 3.
- A terminal of 80 by 24 or more.

**1. A token of its own.** Do not use a token that tests or another person
use. With `<lib>` the path of `libsofthsm2.so`, and `softhsm2-util` by its
whole path when it is not on `PATH`:

```sh
mkdir -p ~/practice/tokens ~/practice/work && chmod 700 ~/practice
cat > ~/practice/softhsm2.conf <<EOF
directories.tokendir = $HOME/practice/tokens
objectstore.backend = file
log.level = ERROR
EOF
export SOFTHSM2_CONF=~/practice/softhsm2.conf
softhsm2-util --module <lib> --init-token --free --label practice \
  --pin 123456 --so-pin 87654321
xpkitui ~/practice/work
```

`SOFTHSM2_CONF` makes SoftHSM use this token folder and no other.

**2. The configuration of the token.** Providers (`2`), `n`, choose
"PKCS#11 token".

- PKCS#11 module: `enter` opens the browser, which may start at a SoftHSM
  of the system, without ML-DSA. `g`, `ctrl+u`, type the path of the
  `libsofthsm2.so` of your SoftHSM and `enter`, then `enter` on the file.
  `tab` goes on to the next field.
- Manufacturer: `SoftHSM`, as it is. Model: any name, as `practice`; it
  cannot be empty. Serial of the token: empty. Label of the token:
  `practice`.
- The PIN: "is asked for when the configuration is opened".
- The file: YAML, in `~/practice/work`. Name: `ctrl+u` and type
  `practice-token`; step 7 names the file `practice-token.yaml`. Crypto
  configuration: none.
- `tab` to the last field and `enter` shows the review; `enter` checks
  ("no findings"), `enter` writes it.

**3. The plan.** Ceremony (`7`), `n`, "Root and two issuing levels".

- Folder: `~/practice/work`. Name: `practice-ca`. The rest of the page
  can stay empty.
- Organization: any, as `Practice Org`; country: `US`.
- Keys: "In the providers of a configuration"; configuration: the file of
  step 2, which the field has already (`tab` goes past it).
- The three CAs: each has its provider, key, key label and validity. The
  defaults do (ML-DSA 65 for the root, 44 below it; 20, 10 and 5 years),
  or ECDSA for a SoftHSM without ML-DSA. `tab` goes through them.
- `enter` on the last field reviews, `enter` checks and shows the files,
  `enter` writes the plan. The page of the plan says "no findings".

**4. Rehearse.** `h`, pick the output folder when the program asks for one,
then `enter`. Six steps: the root, two requests, two signings and a
bundle. `down` moves to a step; `enter` opens its certificate in Inspect,
and `7` comes back to Ceremony. The requests have no certificate. Read
the subject of each.

**5. The request session.** `esc` to the plan, then section 5 from step 2:
`s`, `enter`; the module (`down` to "Yes", `enter`), the PIN `123456`,
`enter`, `enter`; your name as operator and any names as witnesses; the
clock (`down` to "Yes"); `enter`, `enter` runs the checks; then `enter`,
`approve`, `enter` for the root, and `enter` on its result reviews the next
step. To try section 7.3, press `ctrl+c` twice after the root, start the
program again and resume the session. After the last request, `enter`,
`enter` closes. Write down the two values of the sealed page, then `v`.

**6. The signing session.** `esc` twice to the plan, then section 6: `s`,
`t`, `a`, `down` to the folder `request-...-practice-ca` (marked `*`),
`enter`; the module, the
PIN, the preflight; `approve` for each signing, `enter` twice for the
bundle; close, and write down the two values.

**7. Quit and verify.** `ctrl+c`: the four values are printed below the
screen. Then, in `~/practice/work`:

```sh
xpkitui ceremony verify request-*-practice-ca signing-*-practice-ca \
  --crypto practice-ca/tokens/practice-token.yaml
```

It shows the module: type `yes` to load it, then the PIN `123456`. Both
sessions say "verified", with the values you wrote down, and "Keys read
back": 3 for the request session, 2 for the signing session. `openssl verify` checks the chain too:

```sh
cd signing-*-practice-ca
openssl verify -CAfile in/practice-ca_root.pem \
  -untrusted out/practice-ca_l1_ca.pem out/practice-ca_l2_ca.pem
```

OpenSSL 3.5 or newer reads ML-DSA.

**8. Clean up.** The keys are on the practice token only. With
`SOFTHSM2_CONF` as in step 1:
`softhsm2-util --module <lib> --delete-token --token practice`, then
remove `~/practice`. The program remembers the plan and the configuration
it used (`~/.config/xpkitui/state.yaml`): About (`9`), `f` (in `?` when
the footer is short of room) and `y` forget the whole state.
The logs of each run are in `~/.cache/xpkitui/logs`; the ten last runs
are kept.

## Appendix B: checklist

Before the day:

- [ ] The release is downloaded, its signature and digests are checked, and
      the SHA-256 of the binary is noted
- [ ] The plan has no finding, is rehearsed, and its digest is noted
- [ ] The witnesses have read the plan and the rehearsal
- [ ] The SHA-256 of each PKCS#11 module is noted
- [ ] The ceremony machine: clock set, no swap or encrypted swap, no
      terminal logging, a clean environment
- [ ] The terminal draws the borders and takes `tab`, the digits and
      `backspace`
- [ ] The practice run of Appendix A was done on this machine

On the day, for each session:

- [ ] The plan digest is the one noted
- [ ] The SHA-256 of each module is the one noted
- [ ] The clock is confirmed against a clock of the room
- [ ] Every check of the preflight passes
- [ ] Each review is read aloud before `approve`
- [ ] Each result has every check passed
- [ ] The witnesses wrote down the transcript head and the manifest digest
- [ ] `REPORT.md` is printed and signed
- [ ] The session folder is copied, unchanged, to its media

After:

- [ ] `xpkitui ceremony verify` of each session shows the values written
      down
- [ ] `HANDOVER.md` is given to whoever configures the CA service
- [ ] Keys left over are destroyed, or kept on purpose
