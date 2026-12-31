# The development PKI

The bootstrap ceremony creates three ML-DSA CA keys. Root (65) signs L1
(44), and L1 signs L2 (44). After bootstrap, L2 can issue certificates for
servers, clients and peers without access to the Root or L1 keys.

| Key | Provider | Local endpoint |
| --- | --- | --- |
| Root and L1 | `AWSKMS/kms1` (default) | `http://localhost:14565` |
| L2 | `AWSKMS/kms2` | `http://localhost:24566` |

- `ceremony/` contains the plan, the two KMS configurations, the three CA
  requests in `csr/` and `ca-config.bootstrap.yaml` with profiles `ROOT`,
  `L1_CA` and `L2_CA`.
- `certs/` contains `ca-config.l2.yaml` and the corresponding ECDSA P-256
  requests in `csr_profile/` for `server`, `client` and `peer`.
- `crypto/` contains the two individual KMS configurations and a combined
  `crypto.yaml` that also opens the optional SoftHSM token as the default.
  The ceremony has its own `crypto.yaml` and requires only the two emulators.

## The fixtures

They need Docker, and SoftHSM needs x86-64 Linux with glibc 2.38 or newer.
They are apart from the fixtures of `xpki`, so the tests of both
repositories can run on one machine.

```sh
make hsmconfig        # a new token, xpkitui_unittest, under ~/.xpkitui
make start-local-kms  # the emulators: localhost:14565 and localhost:24566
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

A missing fixture skips the affected test unless `XPKI_INTEGRATION=required`.
Each run rehearses the plan, completes both sessions and verifies their
evidence. The fixture tests check the provider of each key, scan outputs
for secrets and remove the keys with the run's unique prefix.

| Test | Root | L1 | L2 |
| --- | --- | --- | --- |
| `TestDevCeremonyOnKMS` | kms1 | kms1 | kms2 |
| `TestDevCeremonyOnSoftHSM` | SoftHSM | SoftHSM | SoftHSM |
| `TestDevCeremonyOnSoftHSMAndKMS` | SoftHSM | kms1 | kms2 |
| `TestDevCeremonyInMemory` | in memory | in memory | in memory |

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
- **Profiles** (`5`): open a file of `certs/` to see its findings and
  its fields, and `p` to preview the certificate it makes.
- **Sign** (`6`) can issue end-entity certificates after bootstrap.
  Open `crypto/aws-kms2.yaml` in Providers, then use the L2 certificate
  and key reference from the ceremony, `certs/ca-config.l2.yaml` and the
  matching CSR and certificate profile, for example
  `certs/csr_profile/server.yaml` and `server`.

## The ceremony plan

`ceremony/ceremony.yaml` says, field by field, what a plan is; the rules of
a plan are in
[Documentation/design/ceremony.md](../../Documentation/design/ceremony.md),
section 4. A plan is a folder: copy `ceremony/` to make another, and change
its names, its profiles and its providers. Every file it names is in the
folder because a session copies the folder into its evidence.

The program carries the plan, its CA configuration and its CSR profiles
(`internal/ceremony/example`, which `TestExampleFiles` keeps the same as
`ceremony/`: change both). They are the template "The example, with a
comment on each field" of New plan, which writes them with a name, the
description, where the keys are and the provider of each key; and `i` in
the Ceremony workspace shows the comment of each field.

The Ceremony workspace (`7`) checks, rehearses and runs a plan. A
rehearsal and, by default, a session are written to the output folder, which
Home has and `h` asks for: the folder of the plan is not changed, so a plan
of the checkout can be rehearsed where it is. Copy it to change it.

```sh
cp -r etc/dev/ceremony /tmp/dev-ca
bin/xpkitui /tmp
```

For the default plan, start both emulators and set the AWS variables
above. Keep both running through verification. Stopping the emulators
discards their keys.

To use **SoftHSM only**, start with a fresh copy that includes the generated
`softhsm.json`. Set `crypto: softhsm.json` in the copy of `ceremony.yaml`
and change both request providers to `default`. Confirm the module before
opening the session. For verification use `--crypto <plan>/softhsm.json`.

For either layout, follow these steps.

- **Ceremony** (`7`): `o` and pick `dev-ca/ceremony.yaml`. The page shows
  the plan, its entries and its findings; `enter` on an entry opens its
  CSR profile in Profiles.
- `h` shows the folder of the rehearsal, and `enter` rehearses the whole
  plan in memory; `enter` on a step opens its
  certificate in Inspect, `esc` goes back.
- `s` starts a request session: `enter`, then the
  preflight (the operator, the witnesses, the time). `enter` reviews each
  step, and the word `approve` runs it. When every step is done, `enter`
  shows what the close checks and `enter` again closes and seals the
  session; the page shows its folder, the head of its transcript and the
  digest of its manifest, which the witnesses keep.
- On the page of the sealed session, `v` verifies it and `esc` goes back to
  the plan. There `s` again, `t` for a signing session, and `a` to pick the
  sealed request session as its input; then as before. The bundle needs no
  word. The last step signs the first CRL of the root (`root_crl`), with an
  approval.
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
