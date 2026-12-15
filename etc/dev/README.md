# The development PKI

Examples of every file `xpkitui` takes, for a PKI of three CAs: a root and
two issuing CAs below it, with server and client certificates below the
second. The end-to-end tests run them (`internal/ceremony/dev_test.go`),
so they stay valid: `TestDevFiles` checks the profiles, the copies and the
ports, and `TestDevCeremony*` runs the ceremony plan.

| Folder      | What                                                                                                                                                                              |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `crypto/`   | The providers of the fixtures of `docker-compose.yml`: `aws-kms1.yaml` and `aws-kms2.yaml` (the two local-kms emulators), `softhsm.json` (the token), and `crypto.yaml` with all three |
| `certs/`    | `ca-config.yaml`, the certificate profiles (`ROOT`, `L1_CA`, `L2_CA`, `server`, `client`, `peer`), and the CSR profiles of each certificate in `csr_profile/`                         |
| `ceremony/` | A ceremony plan, `ceremony.yaml`, with a comment on each field, and the files it names: the root on the token, the issuing CAs in the first emulator                                 |

Each key of a CA is ML-DSA (65 for the root, 44 below it), which SoftHSM
and the emulator both have; the server and the client are ECDSA P-256.

## The fixtures

They need Docker, and SoftHSM needs x86-64 Linux with glibc 2.38 or newer.
They are apart from the fixtures of `xpki`, so the tests of both
repositories can run on one machine.

```sh
make hsmconfig        # a new token, xpkitui_unittest, under ~/.xpkitui
make start-local-kms  # the emulators: localhost:14565 and localhost:14566
make stop-local-kms   # removes the emulators, and their keys with them
```

`make hsmconfig` erases the token that was there, and writes its
configuration to `~/.xpkitui/softhsm_unittest.json` and to
`crypto/softhsm.json` and `ceremony/softhsm.json` here. These two copies
are not in the repository (`.gitignore`): they have the paths of this
machine. The configuration names the file of the PIN, never the PIN.

The emulators keep their keys in memory: `make start-local-kms` starts them
empty. They do not check the credentials, but the SDK of AWS asks for some.

## The tests

```sh
XPKI_INTEGRATION=required make test
```

With `XPKI_INTEGRATION=required` a test whose fixture is missing fails;
without it, it is skipped. `TestDevCeremonyOnSoftHSMAndKMS` runs the plan
of `ceremony/` on both fixtures, rehearsed, and verifies its sessions with
every key read back; `TestDevCeremonyInMemory` runs it with every key in
memory and needs no fixture. Their keys have a label of the run and are
destroyed at its end.

## In the program

```sh
make build
export AWS_ACCESS_KEY_ID=notusedbyemulator AWS_SECRET_ACCESS_KEY=notusedbyemulator
bin/xpkitui etc/dev
```

For the module installed in `~/.xpkitui/softhsm2pqc`, xpkitui uses the
`softhsm2.conf` in that directory when `SOFTHSM2_CONF` is unset. Other
modules keep their normal configuration. To check the token without the
emulators, pick `ceremony/softhsm.json` in Providers, verify the module,
press `y` and then `3` for Keys. If the token is missing, check whether
`SOFTHSM2_CONF` points to a different store.

To use all three providers, start the emulators and follow these steps.

- **Providers** (`2`): `o` and pick `crypto/crypto.yaml`, confirm the
  module with `y`. The token and both emulators open; the PIN is read from
  its file. `m` opens the provider in memory instead, whose keys are
  written in plain to their files: for a try, never for a real CA.
- **Keys** (`3`): the keys of the open providers; `s` goes to the next
  provider, `g` generates a key.
- **CSR Profiles** (`5`): open a file of `certs/` to see its findings and
  its fields, and `p` to preview the certificate it makes.
- **Sign** (`6`): Issue with `certs/csr_profile/root.yaml` and the profile
  `ROOT` makes a root; New request with `l1_ca.yaml`, then Sign a request
  with the root and `L1_CA`, makes the first CA; and so on down to a
  server. Sign opens no action until a provider is open.

## The ceremony plan

`ceremony/ceremony.yaml` says, field by field, what a plan is; the rules of
a plan are in
[Documentation/design/ceremony.md](../../Documentation/design/ceremony.md),
section 4. A plan is a folder: copy `ceremony/` to make another, and change
its names, its profiles and its providers. Every file it names is in the
folder, the configuration of the token too, since a session copies the
folder into its evidence.

The program carries the plan, its CA configuration and its CSR profiles
(`internal/ceremony/example`, which `TestExampleFiles` keeps the same as
`ceremony/`: change both). They are the template "The example, with a
comment on each field" of New plan, which writes them with a name, the
description, where the keys are and the provider of each key; and `i` in
the Ceremony workspace shows the comment of each field.

The Ceremony workspace (`7`) checks, rehearses and runs a plan. A
rehearsal is written next to the plan, and a session in the folder above
it by default, so copy the plan out of the checkout first, with the
configuration of the token that `make hsmconfig` put in it:

```sh
cp -r etc/dev/ceremony /tmp/dev-ca
bin/xpkitui /tmp
```

With the variables of "In the program" above, and the fixtures started:

- **Ceremony** (`7`): `o` and pick `dev-ca/ceremony.yaml`. The page shows
  the plan, its entries and its findings; `enter` on an entry opens its
  CSR profile in CSR Profiles.
- `h` rehearses the whole plan in memory; `enter` on a step opens its
  certificate in Inspect, `esc` goes back.
- `s` starts a request session: `enter`, confirm the module, then the
  preflight (the operator, the witnesses, the time). `enter` reviews each
  step, and the word `approve` runs it. When every step is done, `enter`
  shows what the close checks and `enter` again closes and seals the
  session; the page shows its folder, the head of its transcript and the
  digest of its manifest, which the witnesses keep.
- On the page of the sealed session, `v` verifies it and `esc` goes back to
  the plan. There `s` again, `t` for a signing session, and `a` to pick the
  sealed request session as its input; then as before. The bundle needs no
  word.
- `l` on the plan lists its sessions; `v` there verifies the one under the
  cursor.

A session is checked again later, with its keys read back from their
providers, with:

```sh
bin/xpkitui ceremony verify <request session> <signing session> --crypto <plan>/crypto.yaml
```

The tests above run the same plan without the screen. The walk-through of
`PLAN.md`, M6.9, ran a plan of the hierarchy template on the token this
way.
