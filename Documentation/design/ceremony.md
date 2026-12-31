# Key ceremony: design

**Status:** Accepted, 2026-12-08, and built (PLAN.md, M5 and M6,
2026-12-10 to 2026-12-13): the plan, its lint and digest, and the
templates (section 4); the rehearsal (section 5); the two sessions with
their preflight, steps, failure, resume and close (section 6) in
`internal/ceremony` and the Ceremony workspace; the evidence and its
verification (section 7) in `internal/evidence` and `xpkitui ceremony
verify`. The sections "What the implementation adds" and "The screen" say
what the build added to the design. The CRL of an offline CA (D6) was
added on 2026-12-31 (PLAN.md, M9.9): "The CRL of an offline CA" in section
4. Not built: the signature of a manifest (D3). Part of
[DESIGN.md](DESIGN.md), which has the architecture this document builds
on; the [operator guide](../operator-guide.md) is the same ceremony from
the keyboard.

## 1. What a ceremony is here

A key ceremony creates CA keys in an HSM or KMS and the certificates that
bind them into a hierarchy, in front of witnesses, following a script that
was agreed before, and leaves a record that lets someone who was not there
check what happened.

Three rules shape it:

1. **Two executions for a certificate that another key signs.** The key of
   an issuing CA and its certificate are never made in one run. A **request
   session** creates a key and its certificate request. A **signing
   session**, started separately, loads a request, takes the issuing key the
   operator selects, and signs.
2. **A root is one step.** No other key signs a root, so there is nothing to
   separate: a request session creates the key of a root and its self-signed
   certificate in one approved step. The key signs nothing else in that
   session.
3. **Approval.** Before any key signs, the operator types the word
   `approve` ([DESIGN.md](DESIGN.md), section 5.6).

`xpkitui` provides for it:

- the **plan**: the script as a file that can be reviewed, linted and
  rehearsed before the day;
- the **rehearsal**: the plan run in memory, which shows every certificate
  it produces without touching an HSM;
- the **sessions**: one approved step at a time against the real providers,
  each step verified after it ran;
- the **evidence**: a directory per session with the frozen plan, the
  results, the `xpki` log and a transcript, sealed with digests.

What it does not do: authenticate the participants, enforce a quorum, or
back up keys. The HSM and the room do that. `xpkitui` records who the
operator says is present.

Today `trustyca` creates its hierarchy with `.project/gen_certs.sh`, which
calls `hsm-tool csr gen-cert` for the root, the Level 1 CA, the Level 2 CA,
the ECDSA Infra CA and the service certificates. Each call creates a key and
signs its certificate at once. A plan expresses the same hierarchy with the
root made in one step and every other certificate in two halves; section 10
has the mapping.

## 2. The two sessions

|                                | Request session                                                                                  | Signing session                                           |
| ------------------------------ | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| Input                          | A CSR profile and a provider; for a root also a certificate profile                              | A request, an issuing certificate and key, a profile      |
| Does                           | Creates a key; the key signs its own request. For a root, the key also signs its own certificate | Checks the request; the issuing key signs the certificate |
| Output                         | `.csr`, and `.key` with the key URI; for a root also `.pem`                                      | `.pem`, bundles, `.crl`                                   |
| Creates a key                  | Yes                                                                                              | Never                                                     |
| Uses a key that existed before | Never                                                                                            | Yes, one the operator selected and approved               |
| Approval                       | Before each key is created and signs                                                             | Before each certificate and each CRL is signed            |

Why two:

- **Separation of duties.** Whoever creates a key does not decide alone what
  it is certified as. The two sessions can have different operators, sites
  and days, and each leaves its own evidence.
- **Less room for misuse of a key.** A request session loads no key. The
  only key it signs with is the one a step has just created, and the only
  certificate it can produce is the self-signed one of a root. A signing
  session cannot create a key, so everything it signs existed before it
  started and was offered to it as a file that can be reviewed.
- **One path.** A CA whose issuer is on another machine, or belongs to
  another organization, needs the two halves anyway. With one form only,
  there is one procedure to learn, test and audit.

Why a root is one step:

- A root has no issuer. Two sessions for it would be the same key signing
  its own request on the same HSM, in front of the same people: the second
  session separates nothing and adds a file that travels between two runs.
- What protects a root is what happens before its key exists: the plan is
  linted and rehearsed, the review page shows the subject, the key and the
  profile, and nothing runs until the approval is typed. After the step the
  certificate is checked against the rehearsal.
- The key of a root is used for another certificate only in a signing
  session, as every issuing key is.

The engine enforces the split: a session has a type, the engine of a signing
session is built without the means to generate a key, and the engine of a
request session without the means to load one. Each session calls the
operations with providers behind a guard: the guard of a signing session
refuses to create a key, and the one of a request session gives the
operations no key but the ones it created (`internal/ceremony/guard.go`).

A session may run several steps of its kind: one request session can create
a root with its certificate and the keys and requests of two issuing CAs,
and one signing session can sign the two requests in the order of the
hierarchy. Each step has its own approval.

## 3. Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Prepared: write or open a plan, lint
    Prepared --> Prepared: edit
    Prepared --> Rehearsed: rehearse in memory
    Rehearsed --> Prepared: edit (the rehearsal no longer applies)
    Rehearsed --> Requested: request session closed
    Requested --> Signed: signing session closed
    Signed --> [*]
```

A plan that has roots only is complete when its request session is closed.

A session of either type:

```mermaid
stateDiagram-v2
    [*] --> Open: preflight passed
    Open --> Running: first step approved
    Running --> Running: step done, next step
    Running --> Interrupted: step failed, or the program stopped
    Interrupted --> Running: resume
    Interrupted --> Aborted: abort
    Running --> Closed: all steps done, final checks, seal
    Closed --> [*]
    Aborted --> [*]
```

| Phase           | Where it runs                | Touches a provider                                    | Output                                               |
| --------------- | ---------------------------- | ----------------------------------------------------- | ---------------------------------------------------- |
| Prepare         | Any machine                  | No                                                    | The plan directory                                   |
| Rehearse        | Any machine                  | In memory only                                        | Preview certificates and `expect.json`               |
| Request session | Where the new keys will live | Creates keys; the key of a root signs its certificate | A sealed session with requests and root certificates |
| Signing session | Where the issuing keys live  | Signs with existing keys                              | A sealed session with certificates                   |
| Verify          | Any machine, any time        | Optional                                              | A pass or fail with the reasons                      |

## 4. The plan

A plan is a directory with `ceremony.yaml` and the files it names. Paths are
relative to the plan file, and every file is inside the directory: a session
copies the plan into its evidence, and the plan digest is of these files. A
plan is opened in the browser
([DESIGN.md](DESIGN.md), section 5.5), and the one opened last is remembered.

```yaml
# ceremony.yaml
version: 1
name: trustyca-prod
description: Root, Level 1 and Level 2 CAs of TrustyCA

# cryptoprov/loader configuration (default, providers, pkcs11_manufacturers),
# a single token configuration, or "inmem"
crypto: crypto.yaml

# authority configuration that has the certificate profiles
ca_config: ca-config.bootstrap.yaml

output:
  prefix: trustyca_

options:
  network: false     # no CRL, OCSP or AIA request during a session

# Request sessions: a root is a key and its self-signed certificate.
roots:
  - id: root
    provider: default
    csr_profile: csr_profile/trustyca_root.yaml
    key_label: prod_trustyca_root*
    profile: ROOT

# Request sessions: a key and a certificate request each.
requests:
  - id: l1_ca
    provider: AWSKMS/trustyca
    csr_profile: csr_profile/trustyca_l1_ca.yaml
    key_label: prod_trustyca_l1_ca*

  - id: l2_ca
    provider: AWSKMS/trustyca
    csr_profile: csr_profile/trustyca_l2_ca.yaml
    key_label: prod_trustyca_l2_ca*

# Signing sessions: a request in, a certificate out.
signings:
  - id: l1_ca
    issuer: root
    profile: L1_CA
    addresses:
      crl: http://pki.example.com/v1/crl/:ISSUER_ID
      issuer: http://pki.example.com/v1/cert/:ISSUER_ID

  - id: l2_ca
    issuer: l1_ca
    profile: L2_CA

bundles:
  - id: cabundle
    certs: [l2_ca, l1_ca]

# Signing sessions: the next CRL of a CA.
crls:
  - id: root_crl
    issuer: root
    valid: 4380h
```

### Fields

| Field                    | Meaning                                                                                                                                          |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `version`                | Schema version; `1`                                                                                                                              |
| `name`                   | Used in the session directory names and the reports                                                                                              |
| `crypto`                 | The providers of the sessions                                                                                                                    |
| `ca_config`              | The profiles the signings refer to                                                                                                               |
| `output.prefix`          | The outputs of entry `id` are `<prefix><id>.csr`, `.key` and `.pem`, the names `gen_certs.sh` writes                                             |
| `roots[]`                | `id`, `provider`, `csr_profile`, `key_label` and `san` as for a request                                                                          |
| `roots[].profile`        | A profile name of `ca_config` with `ca_constraint.is_ca`. The certificate is signed by the new key                                               |
| `requests[].id`          | Unique among roots and requests; letters, digits, `_` and `-`                                                                                    |
| `requests[].provider`    | Where the key is created: `default`, `<manufacturer>` or `<manufacturer>/<model>` of a provider in `crypto`                                      |
| `requests[].csr_profile` | A `csr.CertificateRequest` file                                                                                                                  |
| `requests[].key_label`   | The label of the new key. A trailing `*` is replaced by `_<UTC time>_<random>`, as `hsm-tool` does; the transcript has the label that was used   |
| `requests[].san`         | Replaces the SAN list of the CSR profile                                                                                                         |
| `requests[].plain_key`   | Create the key in memory and write it as PEM. Refused outside a rehearsal when the signing of the same `id` uses a CA profile                    |
| `signings[].id`          | Unique among signings. It names the request with the same `id`, unless `csr` is set                                                              |
| `signings[].csr`         | A request file that does not come from this plan, for a key created elsewhere                                                                    |
| `signings[].issuer`      | The `id` of a root or of another signing. Or `{cert: <file>, key: <file>}` for a CA that is not in this plan; the key file holds a `pkcs11:` URI |
| `signings[].profile`     | A profile name of `ca_config`                                                                                                                    |
| `signings[].san`         | Replaces the SAN list of the request                                                                                                             |
| `signings[].chain`       | Append the issuing certificates, without the root, to the `.pem`                                                                                 |
| `signings[].addresses`   | `crl`, `issuer` and `ocsp`: where the certificate says that the CRL and the certificate of its issuer are, and who answers for it. `:ISSUER_ID` in one is the key identifier of the issuer |
| `bundles[].certs`        | Certificates of signings, concatenated in this order into `<prefix><id>.pem` by a signing session                                                |
| `crls[].id`              | Names the file, `<prefix><id>.crl`; no signing, root or bundle has it too                                                                        |
| `crls[].issuer`          | The CA, as for a signing                                                                                                                         |
| `crls[].last`            | The CRL before this one: the `id` of an earlier CRL of the plan, or a file for a CA that is not in the plan. The first CRL of a CA has none      |
| `crls[].valid`           | The time to the next update, `4380h`                                                                                                             |
| `crls[].revoke[]`        | `cert` (the `id` of a signing, or a file for a CA that is not in the plan) or `serial`; `reason`; `date`                                         |

The decoder is strict: an unknown field is an error.

### What a step does

| Step    | Session | Does                                                               | Library                                                                            |
| ------- | ------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------- |
| root    | Request | Creates the key, its request and its self-signed certificate       | `authority.NewRoot`                                                                |
| request | Request | Creates the key, then the request, which the key signs             | `csr.KeyRequest.Generate`, `csr.Provider.SignRequest`                              |
| signing | Signing | Verifies the request, loads the issuing key, signs the certificate | `cryptoprov.Crypto.LoadPrivateKey`, `authority.NewIssuer`, `authority.Issuer.Sign` |
| bundle  | Signing | Concatenates certificates                                          | `certutil`                                                                         |
| crl     | Signing | Reads the last CRL, loads the key of the CA, signs the next CRL    | `cryptoprov.Crypto.LoadPrivateKey`, `x509.CreateRevocationList`                    |

The engine calls these functions in the process of `xpkitui`; no CLI runs.

A root step is one call: `authority.NewRoot` creates the key, the request
and the certificate, and returns the reference of the key (read in `xpki`
on 2026-12-08). It does not say which key it created when it fails after
creating it. The engine knows it all the same: the guard of the request
session sees each key the provider returns, and the session records it
(`key.created`) before the call goes on. The label is decided before the
call too, so a key the provider could not identify is found by it.

### The CRL of an offline CA

Decided and built 2026-12-31 (PLAN.md, M9.9; D6). A CA that is online
publishes its CRL itself. Nobody does for a root or a Level 1 CA whose key
is offline, and the certificates under it name a CRL that is not there.
`trustyca` takes such a CRL as a file (`CA.ImportCrl`) and serves it at the
address of the certificates.

**What is signed.** The next CRL of the CA, whole: the entries of the last
CRL as they are, with their dates and reasons, and after them the
certificates to revoke. It has the authority key identifier and the number,
no other extension of its own, and is no delta CRL. The first CRL has the
number 1 and each other one the number after the last. Its date is later
than the date of the last one, by a second at least, for which the step
waits. Its next update is `valid` later, and no later than the end of the
certificate of the CA. It is written as one PEM block, `X509 CRL`.

A CRL without `revoke` only renews the last one. It is what an offline CA
signs most: before each next update.

**Three ways were looked at:**

| Way | Why it is, or is not, taken |
| --- | --- |
| An entry of a plan that the signing session runs | Taken. It is what the session is: a key that exists signs what was agreed before. The approval, the transcript, the resume, the seal and the rehearsal are the ones that are there |
| A third type of session | Everything of a signing session again, under another name; and a day on which a root signs a certificate and its CRL would need two sessions |
| An action of the Sign workspace, without a plan | A signature of the key of an offline root with no rehearsal, no witnesses and no evidence. The operation is `ops.SignCRL`, so that such an action can be added for a CA that needs none of it |

**The last CRL is named, not looked for.** The number and the entries come
from the file `last` names. A CA that is in the plan has its CRLs in the
plan as well, and `last` is the `id` of the one before: a session made it,
and a later signing session takes it from the sealed one. For a CA that is
not in the plan, which is the case in production, where each machine has
plans of its own, `last` is a file in the folder of the plan. The program
cannot know that a CRL is the last one: that a file with a higher number is
nowhere else is for the people of the ceremony to check, and the review
shows the number, the date and the SHA-256 of the last CRL for that. Two
CRLs of a plan after the same last one would have one number: an error.

**What is revoked** is a certificate the CA signed. With `cert` this is
checked, by its issuer and its signature. A `serial` is for a certificate
nobody has a file of, and cannot be checked: the review warns. The reasons
are the ones of RFC 5280 that a certificate can be left with:
`unspecified` (the one without `reason`), `keyCompromise`, `cACompromise`,
`affiliationChanged`, `superseded`, `cessationOfOperation` and
`privilegeWithdrawn`. `certificateHold` and `removeFromCRL` are not: an
entry of an offline CA stays. `date` is when it was revoked, and not after
the CRL; without it, it is the date of the CRL.

**The addresses.** `addresses` of a signing puts the address of the CRL,
of the certificate of the issuer and of an OCSP responder into the
certificate. Before, only a raw extension of the certificate profile did
it, which has to have the key identifier of the issuer in DER, before its
key is made. `:ISSUER_ID` in an address, or `${ISSUER_ID}`, is replaced by
the subject key identifier of the issuer, in hex, when the certificate is
signed (`authority.CreateIssuer`). The addresses of `trustyca` are
`http://<host>/v1/crl/:ISSUER_ID` and `http://<host>/v1/cert/:ISSUER_ID`.
A certificate that an offline CA signs has no `ocsp`: nobody answers for
it. They are fields of the signing and not of the CA configuration, which
is of a CA: where its files are is decided by the deployment, and a review
shows them in the certificate.

A certificate keeps its addresses for its life. A CA that was signed
without them has none until its certificate is signed again.

### Templates

Templates built into the program fill a new plan: "root and two issuing
levels" (the `trustyca` hierarchy), "issuing CA under an existing root",
"root only", "request for an external CA", which has requests and no
signings, "sign the request of another machine", which has a signing and
makes no key, and "the example, with a comment on each field", the plan of
`etc/dev/ceremony` as it is. The wizard asks for the names and providers
and writes the plan, the CSR profiles and the CA configuration.

| Template     | Entries                                                                                                                                 | Certificate profiles     |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| `hierarchy`  | Root `root`; requests and signings `l1_ca` (issuer `root`) and `l2_ca` (issuer `l1_ca`); the bundle `cabundle` with `l2_ca` and `l1_ca` | `ROOT`, `L1_CA`, `L2_CA` |
| `issuing-ca` | Request and signing `issuing_ca`, with `issuer: {cert, key}`; the bundle `cabundle`                                                     | `ISSUING_CA`             |
| `root`       | Root `root`; `ca-config.root.yaml`, the configuration of the root                                                                       | `ROOT`; `L1_CA` later    |
| `request`    | Request `ca`; no signing, no bundle; `ca-config.l1.yaml`, the configuration of the CA                                                   | `L2_CA` later            |
| `sign`       | Signing `ca` with `csr` and `issuer: {cert, key}`, `chain: true`; no key is made                                                        | Of the CA that signs     |
| `example`    | The plan of `etc/dev/ceremony`: root `root`; requests and signings `l1` and `l2`; the bundle `cabundle`                                 | `ROOT`, `L1_CA`, `L2_CA` |

In production a CA has a machine, an HSM and a CA configuration of its own
(since 2026-12-15, PLAN.md, M9.3). A configuration belongs to the CA that
signs with it, and has the profiles of what that CA signs, nothing else. So
`root` writes the configuration of the root with the profile of a Level 1
CA too, and `request` names a configuration none of its entries uses: it is
checked with the plan and is in the evidence, with the key it is for. The
template `sign` takes it back: it asks for the request (copied to
`request/`), the certificate, the key reference and the CA configuration of
the CA that signs (copied to `issuer/`), and the name of the certificate
profile. It asks for no validity and no subject: they are in the profile and
in the request. Its session takes no sealed session, because nothing of it
comes from another session of the plan; the preflight asks for the SHA-256
of the request. `etc/prod` has the plans of a root and of a Level 1 CA to
copy and change, and its README the four ceremonies of a hierarchy.

The development example uses `ca-config.bootstrap.yaml` for the three CA
profiles. Root and L1 share kms1. L2 uses kms2 so routine issuance with
`etc/dev/certs/ca-config.l2.yaml` can proceed while kms1 is offline.
The example can also run entirely on SoftHSM (see
[the development PKI](../../etc/dev/README.md)).

Read from `internal/ceremony` on 2026-12-10 (`template.go`, `draft.go`):

- **Answers.** The folder the plan is created in and the name of the plan;
  a description; the prefix of the output files; the organization and the
  country of every subject; where the keys are; and for each CA its common
  name, the algorithm and the size of its key, its provider, its key label
  and the validity of its certificate. What is left empty is worked out:
  the prefix `<name>_`, the common name `<organization> <title of the
  CA>`, the key label `<name>_<id>*`. An answer has no control character:
  it is written as one value on one line, quoted where YAML would read it
  as something else. The country is empty or two capital letters, which
  is all the country of a certificate holds. Another character that is
  not seen, a direction mark for one, is taken as it is typed: the screen
  that shows the draft escapes it, as it escapes every text from outside
  ([DESIGN.md](DESIGN.md), section 9).
- **A new folder.** The plan gets the folder `<folder>/<name>`, which is
  not there yet, with mode 0700 and files with mode 0600. Nothing that
  exists is replaced or used: the files are created through the new
  folder itself, so a link or a folder that appears in it is an error and
  no file lands in another place. The files are `ceremony.yaml`, the CA configuration and
  `csr_profile/<id>.yaml`; they have comments and no date, so the same
  answers give the same plan digest.
- **Keys and validity.** A root gets ML-DSA 65 and the CAs below it ML-DSA
  44, the keys of the development hierarchy of `trustyca`; the wizard
  offers them and takes another. A root is valid for 20 years (175200h),
  a Level 1 CA for 10 and a Level 2 CA or an issuing CA for 5, as in
  `etc/dev` and `etc/prod`, and not 43800h at every level as the development
  profiles of `trustyca` have it: the library ends a validity with the one of the issuer, and the
  certificates of a ceremony are signed on different days, so with one
  validity for all, each certificate would be shorter than its rehearsal
  made it. The path lengths are the ones of `trustyca`: none for a root,
  1 for `L1_CA`, 0 for `L2_CA` and `ISSUING_CA`. A profile has no
  `issuer_label`, which a plan does not use.
- **Where the keys are.** The wizard writes no configuration of a
  provider: that is done in Providers ([DESIGN.md](DESIGN.md), section
  6.2). It takes `inmem`, or a crypto configuration or a token
  configuration that exists, and copies it into the plan, because a plan
  has its files in its folder: a token configuration to `tokens/`, a
  crypto configuration to `crypto.yaml` or `crypto.json` with every token
  configuration it names copied too and named where the copy is. The copy
  is the file as it is, a PIN that is written in it included; the lint
  warns of it, the screen does not draw it, and a session copies the
  plan without it. A PKCS#11 module and a PIN file stay where they are.
- **A CA that is not in the plan.** The template `issuing-ca` takes the
  certificate of the CA that signs and a file with the `pkcs11:` URI of
  its key, as `sign` does, and copies both to `issuer/`. The URI is not drawn, and one
  with a PIN (`pin-value`) is not copied: a plan has none.
- **What is not copied.** A file is copied only when it is what the
  answer takes it for: a configuration, a certificate, a key reference.
  Anything else is refused with the kind of file it is, and a file with a
  private key in plain is refused whatever it was given as. Two files
  that would get one name in the plan are refused.
- **Checked before it is written.** The plan is linted as it will be,
  from the contents in memory, and shown with its findings. It is written
  only when a rehearsal would take it: an error about the machine (a
  module that is not here) does not stop a plan that is written on one
  machine and run on another. What is written is what was checked: a
  draft whose files or folder were changed after the check is refused.

- **The example.** The template `example` writes the example of
  `etc/dev/ceremony`, which the program carries (a copy in
  `internal/ceremony/example` that a test keeps the same), with its
  comments: one above every field, and one after an entry for a field the
  example does not use, as `field: what it does`. Its first paragraph,
  about the fixtures of the module, is replaced by one about the example.
  The wizard asks for the folder, the name, the description, where the
  keys are and the provider of each key, and sets them in the YAML
  without losing a comment; the rest (the prefix `dev_`, the subjects,
  the key labels, the keys and validities, the profiles) is the
  example's, changed in its files once it is written. Any other answer
  is refused.
- **What each field is.** The same comments are the help of a plan on
  the screen (`plan.Help`): the comment above a key says what it is, and
  a test checks that every field of the schema of a plan has one.

The wizard is in the Ceremony workspace since 2026-12-12 (PLAN.md, M6.1):
a page of the form for the plan, the subject, where the keys are, each CA
and a CA from outside the plan; the draft is shown with every file and its
check, and written when the operator says so. An answer loses what cannot
be drawn as it is typed, as in every form. A template is tested with a
plan that passes the lint, whose certificates are made in memory by the
preview of the profiles ([DESIGN.md](DESIGN.md), section 7.2), and, since
M5.5, that is rehearsed. `i` on the start page, a plan, the list of
templates and a draft shows what each field of a plan is, with its value
in the example (M6.10); `esc` goes back to where it was shown from.

### Plan lint

On top of the lint of each file ([DESIGN.md](DESIGN.md), section 7.1):

- every `provider`, `issuer`, `profile` and file reference resolves;
- every variable of a CSR profile and of the CA configuration is set
  (below);
- a signing names a request of the plan or a `csr` file, not both;
- no root has the `id` of a request or of a signing;
- the profile of a root has `ca_constraint.is_ca` and `cert sign`;
- a signing whose result issues others uses a profile with
  `ca_constraint.is_ca` and `cert sign`, and path lengths allow the chain;
- a subordinate does not outlive its issuer;
- no two entries write the same file; no key label is used twice without
  `*`;
- `plain_key` is not set on the request of a CA, and a root has no such
  field;
- an address of a signing is of `http` or `https`, and the certificate
  profile has no extension in its place;
- a CRL is of a CA that signs CRLs, follows an earlier CRL of it that no
  other follows, and revokes certificates of it only;
- the key of a request is supported by its provider as far as that is known
  without asking it (Cloud KMS has no ML-DSA for HSM keys as of 2026-11-12;
  `xpki` returns `ErrNotSupported`).

Errors block a rehearsal and a session. Warnings must be acknowledged before
a session, and the acknowledgment is in the transcript.

**Variables** (since 2026-12-15, PLAN.md, M9.5). A value of a CSR profile and
of the CA configuration may have variables of the environment, `${NAME}`, so
that one set of files serves several subjects, key sizes and validities. The
lint puts in their values once, when it reads the file (`csr.ExpandProfile`
and `authority.ExpandConfig`, U10 of [DESIGN.md](DESIGN.md), section 14), and
from then on the plan is the result: the digest, the rehearsal, the review
and the copy in the evidence have the values. So a plan with another value is
another plan, whose rehearsal is stale, and `ceremony verify` needs no
environment. The request and the signing session need the same values, as
they need the same files. A variable that is not set is an error at its line,
and so is a value that has more than one line or a variable of its own. A
value that the library would take from the environment later, `env://NAME`, is
an error in a plan: the digest would not have it. `ceremony.yaml` and the
configurations of the providers have no variables. The page of the plan shows
each variable with its value.

Two kinds of error block a session and not a rehearsal, because a rehearsal
does not meet them. The first is about the machine and not about the plan:
a PKCS#11 module that is not there or that others can write, and a PIN file
that is not there or that others can read. A plan is written and rehearsed
on any machine, a rehearsal loads no provider of the plan, and the session
runs where the token is. The second is `plain_key` on the request of a CA:
a rehearsal writes no key.

#### What the implementation adds

Read from `internal/ceremony` on 2026-12-10. The rules have names
(`plan-version`, `plan-name`, `plan-empty`, `plan-id`, `plan-output`,
`plan-file`, `plan-provider`, `plan-request`, `plan-issuer`,
`plan-key-label`, `plain-key`, `key-support`, `plan-bundle`, `plan-address`,
`plan-crl`); the rules of a
profile with its use are the ones of DESIGN.md, section 7.1, and their
findings are on the line of the plan that names the profile.

- **The file.** The plan file is called `ceremony.yaml`; a plan in a file
  with another name is an error. It is YAML. The lint takes the file or its
  directory. A plan needs `version: 1`, a `name` and, in `output.prefix`,
  nothing but letters, digits, `_`, `-` and `.`, because they are parts of
  file names; a plan without a root, a request, a signing and a CRL is an
  error.
- **Files.** A path that is absolute or that leaves the directory is an
  error, also for a token configuration that a crypto configuration names.
  So is a file that a symbolic link takes from another place: the files of
  a plan are read from its directory and from nowhere else, because a
  session copies them into evidence that others get, and a plan may come
  from somebody else. A link that stays in the directory is followed, and
  the copy has the content under the name the plan gives it.
  A PKCS#11 module and a PIN file are named by a token configuration and
  are no part of a plan. `ca_config` is required when the plan has a root
  or a signing; a plan with requests or CRLs only needs none.
- **Providers.** `default` is the first provider of `crypto`.
  `<manufacturer>` names a provider when exactly one has it; with two, the
  model has to be written. A request needs a provider unless it has
  `plain_key`; with both, the provider is not used, a warning.
- **IDs.** A root and a request both write `<prefix><id>.csr`, and a root, a
  signing and a bundle `<prefix><id>.pem`: none of them has the `id` of
  another that writes the same file. Two that differ only by the case of
  their letters are refused too, for a file system that does not tell them
  apart.
- **Issuers.** An issuer is looked for among the roots, then among the
  signings. A request the plan does not sign is none, and a chain of
  issuers that leads back to a signing is an error. For a CA that is not in
  the plan, `cert` is the certificate of a CA with `cert sign` that has not
  expired, and `key` a file with a `pkcs11:` URI of a private key whose
  manufacturer and model are a provider of `crypto`. A file with a private
  key in its place is an error: the key of a CA stays in its provider, and
  a session copies the files of the plan. A `csr` file is a request in PEM
  whose signature verifies with its own key.
- **A PIN in the URI of a key** (added 2026-12-11). A `pkcs11:` URI can
  have a PIN as `pin-value` (RFC 7512; `xpki` v2.1.339 reads it in the
  query and in the path). The file is a file of the plan, and a session
  copies it: such a plan has an error and, like a plan whose PIN cannot be
  taken out of a token configuration, no digest. The PIN is given to the
  redactor and is in no finding. `pin-source`, which names a file, is
  left as it is.
- **Along the chain.** The path length and the validity of a signing as an
  issuer are what its profile says within what its own issuers allow: the
  library ends a validity with the one of the issuer, and a chain has no
  more CAs below a certificate than every certificate above it allows. The
  validity is worked out for the time of the check.
- **`issuer_label`.** The rule of DESIGN.md, section 7.1, that the
  `issuer_label` of a profile names an issuer, is not applied to a plan:
  the issuer of a signature is made from its certificate and its key,
  without a label (`ops.SignCSR`), and the IDs of a plan are not labels.
- **Key labels.** `key_label` is required and has no control character. A
  CSR profile whose `key` has a `label` gets that label, as it is written
  and without the `*` (`ops`, read on 2026-12-10): a warning, and that
  label is the one that must not be used twice.
- **Keys of a CA in plain.** `plain_key` on a request whose signing makes a
  CA is an error. A provider that keeps its keys in memory (`inmem`) for
  the key of a root or of a CA is a warning that has to be acknowledged:
  the key is written to a file in plain, which is what a development
  hierarchy is.
- **What a provider makes** (`xpki` v2.1.338, read on 2026-12-10). AWS KMS:
  RSA 2048, 3072 and 4096, ECDSA 256, 384 and 521, ML-DSA 44, 65 and 87.
  Cloud KMS: the same RSA sizes, ECDSA 256 and 384, and ML-DSA with a
  warning in the place of an error, because the service is expected to
  change (not for a key in an HSM on 2026-11-12). Both make keys that sign
  and no key that encrypts. Nothing is said about a PKCS#11 token, which
  answers when the key is made, nor about `inmem`.
- **Bundles.** A bundle has at least one certificate, and each is the
  certificate of a signing; the certificate of a root is a file of its own.
  One that is named twice is a warning.
- **A private key in a file that is named for something else** (added
  2026-12-31). A request, a certificate or a CRL of the plan whose file has
  a private key as well is an error: a session copies the file into its
  evidence.
- **Addresses** (added 2026-12-31). A certificate profile with the raw
  extension 2.5.29.31 or 1.3.6.1.5.5.7.1.1 is an error next to the address
  it stands for: the library takes the extension and drops the address
  without a word. An address has a host, no user and only
  characters an address can have, and no variable but `${ISSUER_ID}`.
- **CRLs** (added 2026-12-31). In `last` and `cert`, a text that an ID can
  be is an ID, and any other, with a `.` or a `/`, is a file: the file of a
  CRL has an extension. A file is taken only for a CA that is not in the
  plan. The certificate of such a CA has `crl sign` and a subject key
  identifier, the last CRL is signed by it, complete and with a number, and
  each certificate to revoke is signed by it. Its CRL without `last` is a
  warning: it starts at 1 again. The CRLs of a CA are one line: one of them
  has a file or nothing in `last`, and each other one the CRL before it. A
  certificate that is in the last CRL, or in one before it in the plan, is
  not revoked again. A signing with a `csr` file is no issuer of a CRL: the
  key was created elsewhere, and no session of the plan has it. The `id` of a CRL is of no signing, root
  or bundle, since a step is found by its `id`. A `date` in the future is
  an error.
- **Names.** Every `san` of a request and of a signing is one the library
  parses (`csr.ParseSAN`).

### Plan digest

The plan digest is what binds a rehearsal and the evidence of a session to
a plan. It is the SHA-256 of a listing with one line for each file of the
plan, `<sha256>  <path>`, sorted by path, the format of `sha256sum`: the
plan file and every file it names, a crypto configuration with its token
configurations.

- The files are taken as a session copies them: a `pin` that is written in
  a token configuration is `<redacted>`. So the digest of a plan and the
  digest of its copy in the evidence are the same, and a digest says
  nothing about a PIN. When the PIN cannot be taken out of the file for
  sure (it is under an anchor, or written in a second place), the plan has
  an error and no digest. The same holds for a PIN in the URI of the key
  of a CA that is not in the plan.
- A file of the directory that the plan does not name is not a part of the
  plan: it is not in the digest and a session does not copy it. That holds
  for a PIN file that somebody put next to the plan.
- The lint reads every file once and the digest is of what it read: a file
  that changes between the lint and the digest cannot give a plan that was
  checked and a digest of another.
- A plan with a file that is not read, or outside the directory, has no
  digest.

## 5. Rehearsal

A rehearsal runs the whole plan in one go, roots, requests, signings and CRLs,
with one `inmemcrypto` provider in place of every provider of `crypto`.
Nothing else differs: the same profiles, the same library calls, the same
checks. It is the only place where the key of an issuing CA and its
certificate are made in one run, and no key of it leaves the process.

A rehearsal is written to the output folder of the program, the one Home
has, and never to the folder of the plan, which may be a checkout, a
read-only medium or the copy that the witnesses have:

```text
<output>/rehearsal/<plan name>/
  <prefix><id>.pem     the certificates, for review (no keys are written)
  <prefix><id>.crl     the CRLs
  expect.json          what the sessions must reproduce
  plan.digest          the digest of the plan that was rehearsed
```

`expect.json` has, per entry: subject and issuer distinguished names, key
algorithm and size, CA flag and path length, key usages and extended key
usages, the identifiers and criticality of the extensions, the SAN list and
the lifetime; for a CRL the CA, the number, the reasons of its entries, the
extensions and the time to its next update. It has no key, serial number or
date.

A request session compares each real request with it (subject, key, names)
and each root certificate, and a signing session each real certificate. A difference is a failed check:
the real result must equal the rehearsed one in everything but key, serial
and dates. A rehearsal applies to exactly the plan it ran: when a file of the
plan changes, the digest no longer matches and a session says that the plan
was not rehearsed.

The plan and its rehearsal do not travel together: the machine of a session
has the rehearsal when it is made there, or when the folder is copied into
its output folder.

### What the implementation adds

Built in M5.5 (`internal/ceremony`, `rehearse.go`, `expect.go`):

- **The same engine.** A rehearsal is a request session and a signing
  session of the engine, run one after the other in a folder that is
  removed at the end: the same reviews, operations and checks, and the
  close of each session. Only the folder of the rehearsal stays.
- **Its own providers.** One provider in memory takes the name of every
  provider of the plan, as the crypto configuration names them, so that a
  key reference resolves as it does in the ceremony. It keeps its keys and
  gives the `pkcs11:` URI of a key (serial `rehearsal`), never the key:
  nothing of a key is written. No provider of the plan is loaded, which is
  why a rehearsal can run on any machine. A request with `plain_key` gets
  its key there too, on the provider `default` names, since the provider
  of a key in plain is not used: a rehearsal writes no key.
- **No typed approval.** The rehearsal approves its own steps. No key of
  the plan signs, and a rehearsal cannot be given providers.
- **A CA from outside the plan** is stood in for: a certificate with its
  subject, issuer, serial number, validity and every extension (its name
  constraints among them), signed by a new key of the kind of its key
  (and by a second new key when the CA is not self-signed, so that the
  chain has the same shape). One stand-in serves every signing of the
  certificate, whatever file has its key reference. What is rehearsed is
  the certificate the plan makes, which is signed by it. Its last CRL and
  the certificates a CRL revokes are signed again by the CA that stands in,
  with the same content: the step checks their signatures, and the lint
  checked the ones of the files. A file that is the certificate of an issuer
  and of a certificate to revoke at once stops the rehearsal.
- **`expect.json`** has the name and the digest of the plan and, for each
  root, request and signing, `request` (subject, key algorithm and size,
  names, extensions with their criticality) and `certificate` (subject,
  issuer, key, CA, path length, key usages, extended key usages, names,
  extensions, lifetime as a Go duration). A certificate that ends with
  its issuer has the lifetime "until its issuer ends": the library cuts a
  validity at the end of the issuer, and the time to it depends on the
  day of the signature, so a duration would differ from one day to the
  next. A certificate that the rehearsal did not cut and a session does
  is not as rehearsed: it is shorter. The same holds for a CRL that ends
  with the certificate of its CA. A bundle has no entry; its
  certificate is written for review.
- **Replaced whole, and only a rehearsal** (M9.1, `place.go`). A new
  rehearsal writes a new folder (`rehearsal/.<plan name>-new`), moves the
  one that is there aside (`.<plan name>-old`), puts the new one in its
  place and removes the old one. When the new one cannot be put in place,
  the old one is put back; a replacement that was interrupted is put right
  by the next rehearsal, which puts back a folder that was moved aside and
  has no successor. No reader runs between the two moves, since the program
  runs one operation at a time. A folder is replaced only when the caller
  says so (`RehearseOptions.Replace`) and when it has nothing but what a
  rehearsal writes: regular files, `expect.json` and `plan.digest` among
  them, certificates and CRLs. Any other folder, a file and a link in its place
  are refused (`ErrNotRehearsal`) and never removed. The same holds for the
  two folders of an interrupted replacement before they are put back or
  removed: certificates or CRLs without `expect.json` and `plan.digest` are not of a
  rehearsal, which writes these two first and removes them last. A file of
  the plan in any of the three folders stops the rehearsal.
- **The plan stays as it is.** Everything is written through the output
  folder, so a link that leads out of it is not followed, and a rehearsal
  that would replace a file of the plan is refused before it runs.
- **The comparison** is the check `rehearsal` of each root, request and
  signing step: the request, the certificate or both against the entry,
  field by field, and a difference names the field with the rehearsed and
  the made value. A session is opened only with a rehearsal of its plan:
  `expect.json` of another digest, another plan, another version, with a
  field the program does not know, with anything after its object but
  white space, or without an entry of the plan is
  "not rehearsed". A session without a rehearsal makes no such check; the
  acknowledgment of that is a part of the preflight (M5.6).

### The screen

Built in M6.2 (`internal/tui/screens/ceremony`, `rehearsal.go`):

- **A plan says what its rehearsal is to it**: none, of this plan, of an
  earlier version (a file of the plan changed since), or why the one that
  is there does not apply. It is read from the output folder with the check
  of the plan, which runs again each time the workspace is shown.
- **`h` asks before it writes** (M9.1). It shows the output folder and the
  folder of the rehearsal in it, and says that it is created, or that it has
  a rehearsal, of which plan and from when, which is replaced. `enter`
  rehearses, `f` picks another output folder, which is the one of Home from
  then on, and `esc` goes back. Without an output folder one is picked
  first. A folder that is not one of a rehearsal offers no `enter`.
- **The rehearsal** runs in an operation the operator can cancel.
  The plan is checked again first, so that what is rehearsed is the plan
  as it is then; a plan with an error a rehearsal meets is not rehearsed,
  and one whose name changed is asked for again.
  The rehearsal that was there is read before it is replaced, and the new
  one is compared with it entry by entry: the request and the certificate,
  field by field, in the words of `expect.json`, and the entries one of
  them has and the other not (`CompareRehearsals`). A run that fails says
  why, and the rehearsal that was there is kept.
- **The page of a rehearsal** (also `v`, for the one that is there, without
  a comparison) lists the steps of the plan with their certificate in
  the folder of the rehearsal, and shows the preview of the step under the cursor: the
  subject, the issuer, the key, CA and path length, the key usages, the
  names, the lifetime and the extensions by their names, or the request of
  a request; and what differs from the rehearsal before. `enter` opens the
  certificate of the step in Inspect, which shows the whole of it.
- The page stays when the operator comes back to the workspace, with the
  plan checked again: it says when the plan changed since.

## 6. A session

The operator opens a plan, chooses "Request session" or "Signing session",
and ticks the entries to run: roots and requests in a request session,
signings and bundles in a signing session. Entries of the other kind are not
offered.

### Preflight

Each check is shown with its result and recorded.

| Check        | Session | Passes when                                                                                                                                                |
| ------------ | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tool         | Both    | Version, Go version, build settings and the SHA-256 of the executable are recorded                                                                         |
| Clock        | Both    | The operator confirms the UTC time shown. Certificate validity starts from this clock, and an isolated machine has no time service                         |
| Plan         | Both    | Lint has no error; warnings are acknowledged; the rehearsal matches, or its absence is acknowledged                                                        |
| Session      | Both    | The session directory is new, on a writable file system, mode 0700                                                                                         |
| Participants | Both    | The operator and the witnesses are entered: role and name                                                                                                  |
| Modules      | Both    | Each PKCS#11 module path is confirmed with its owner, mode and SHA-256                                                                                     |
| Providers    | Both    | Every provider a chosen entry needs loads and logs in, with one attempt per PIN entry; its tokens are listed                                               |
| Labels       | Request | Keys that already have a planned label, or its prefix when it ends in `*`, are listed and acknowledged                                                     |
| Inputs       | Signing | The operator picks the sealed sessions that hold the requests and the issuing certificates. Each verifies (section 7), and its manifest digest is recorded |
| Requests     | Signing | Each request parses, its signature verifies, and its SHA-256 equals the one in the manifest of its request session                                         |
| Issuers      | Signing | Each issuing certificate parses, its key reference resolves to a key of a loaded provider, and the public keys match                                       |
| Network      | Both    | With `network: false`, the fetch operations are off for the session                                                                                        |

A request that does not come from a session of this plan (`csr`) has no
manifest to compare with; the operator confirms its SHA-256 against the value
received with it, and that is recorded.

What the implementation adds to the preflight:

- **Shown, then answered.** `Survey` returns what the operator is shown and
  records nothing: the time, the warnings of the plan, whether it is
  rehearsed, the modules, the keys with a planned label and the requests
  from outside the plan with their digests. `Preflight` takes the answers
  (`Answers`), runs every check, and records the participants, each
  answer (`decision`), each module (`module.confirm`), each provider with
  its tokens (`provider.open`) and each check. A preflight that fails runs
  again with other answers, and each run is recorded; one that passed does
  not run again. Until it passed, a step is refused (`ErrPreflight`);
  abort is not.
- **Tool** fails without the version of the program, of Go, or the
  digest of the executable. The settings of the build are in the manifest.
- **Clock** passes when the time the operator confirmed is within five
  minutes (`ClockSkew`) of the clock of the session. The library dates a
  certificate by the clock of the machine, so the session clock of the
  program is that clock.
- **Plan**: a plan with an error opens no session, so the check of an
  error is a second line. Each acknowledgment is a `decision`.
- **Session** checks the mode 0700 and that a file can be written in the
  directory and removed. The directory is new because the session creates
  it.
- **Participants**: the roles are `operator` and `witness`; there is an
  operator at least; a name is not empty, at most 200 bytes, and has no
  control character.
- **Modules**: the module is confirmed when its provider is loaded,
  before the session opens; the check records it, and fails for a
  PKCS#11 provider without a confirmed module or with a module that others
  than its owner can change.
- **Providers**: the providers a chosen entry needs are the one of each
  root and request (none for `plain_key`) and the one the key reference of
  each issuer names. The login is made when the provider is loaded.
- **Labels** asks each provider for at most 100 pages of keys. A provider
  with more pages fails the check: a listing that is cut could hide a key
  with the label. A provider that is not loaded is the failure of the
  check Providers. A resumed session leaves out the keys it made itself
  before the program stopped: they are its own, not keys that were there
  before (found by the walk-through of the operator guide, M7.4).
- **Inputs**: a signing session takes its files when it opens, and
  records the digest of each input manifest then. The check reads each
  input session again: its manifest has the digest that was recorded, its
  transcript has the number of records and the head of the manifest, and
  each file of the manifest has its digest. The check verifies the input
  sessions together (section 7, "Verify"), so the links between them are
  checked too; it does not read their keys back, which the check Issuers
  does for the keys the session signs with.
- **Requests** checks the copy in `in/` that the steps sign, against the
  digest of the manifest it was taken from.
- **Issuers** leaves out an issuer that the session signs itself. A key in
  plain is read in place, after it is checked against the manifest of its
  session, as a step reads it.
- **Network**: a session of a plan without network has a runner whose
  `FetchCRL`, `FetchOCSP`, and `ValidateCert` with AIA or revocation are
  refused (`ops.ErrOffline`). A KMS is still reached for its keys. The
  runner of the other workspaces is turned off as well
  (`ops.NetworkSwitch`) from the open of such a session, before its
  preflight is shown, to its seal: a
  fetch or a Validate with AIA or revocation in Inspect is refused with
  the same error meanwhile. A session that stays open, unsealed, keeps it
  off until the program ends, and so does one whose end was recorded and
  whose seal failed, until it is sealed again.
- **A rehearsal** has no operator: its sessions run without a preflight.

### The screen

Built in M6.3 (`internal/tui/screens/ceremony`, `session.go`,
`preflight.go`):

- **`s` on a plan starts a session**, unless the plan has an error that
  stops one. The page has the type of the session, request or signing,
  only when the plan has entries of it, and lists the entries of that type
  only, each ticked; `space` leaves one out. A signing session lists the
  sealed sessions it takes from, picked one by one in a browser that
  takes a folder with a manifest or a transcript. The session is made in
  the folder of the last session, or the one the folder of the plan is
  in; `f` picks another. Nothing opens without an entry, or a signing
  session without an input.
- **The providers of the plan** are read before anything is loaded: each
  PKCS#11 module is shown with its path, owner, mode and SHA-256 and
  confirmed with yes, and the PIN of a token whose configuration has none
  is typed, known to the redactor first. They are loaded in the place of
  the providers the program has open: there is one provider session in
  the program (DESIGN.md, section 3.3), so the header and the Providers
  workspace show the providers of the session after it. The changes of
  the providers are numbered by the provider manager, so the header keeps
  the newer of two workspaces.
- **The plan and the providers are of the same files.** The plan is
  checked again after its providers are read and again before they are
  loaded, and both checks must have the plan digest of the check before:
  the digest covers the crypto configuration and every token
  configuration, and a module is loaded only with the digest that was
  confirmed. A plan that changed meanwhile loads nothing, and the
  providers are read and confirmed again. The session records the check
  the providers were loaded with.
- **The session opens** with that check of the plan and with its rehearsal
  when the rehearsal is of the plan as it is; the tool and the machine are
  read for its evidence. Then the form of the preflight asks for the
  operator and the witnesses, the confirmation of the time shown in UTC
  (the clock of the machine when the question was prepared, at the open
  and again for each new answer after a failed preflight, which the
  operator compares with a clock of the room and the time since; M6.9
  found that a time shown as "the clock says" was read as a clock that
  runs), the acknowledgments the session needs (warnings, no rehearsal, keys
  with a planned label), and the digest of each request from outside the
  plan.
- **The result** lists every check with pass or FAIL and what it found,
  and the steps. A failed check blocks the session: no step runs until a
  preflight passes. The operator answers again with what was typed kept,
  except the time, which is shown again and confirmed again; each run is
  recorded. `s` on the plan goes back to the open session.
- **The log of the program** goes to the session folder from its open:
  every line of `xlog` to `xpki.log` of the session as well as to the log
  of the run, and file descriptors 1 and 2 to `stdout.log` and
  `stderr.log` of the session. One session at a time has them; an abort
  and a close point them back at the files of the run before the seal,
  and a session that stays open keeps them until the program ends.
- **The steps** (M6.4): when the preflight passed, `>` marks the next
  step and `enter` reviews it (section "A step"). The header has the
  marker of the session (`REQUEST` or `SIGNING`), the plan and the step,
  and `REHEARSAL` while a rehearsal runs.
- **Decisions** (M6.7, `decisions.go`): what the operator decides
  between the steps is a `decision` record of the transcript, with the
  step it is about. Its prompt and answer are texts of the program, and
  the label of the key a destroy asks for: what the operator typed is
  never recorded, so that a PIN typed in the wrong field does not reach
  the evidence. The confirmation of a result is the first act of the
  review it starts, and the page of the close shows when it is recorded:
  a review or a close whose record failed does not start, and the next
  one records it again. Every other decision is recorded in an operation
  too, which takes no key until it is written, so that no record of the
  session comes before it; an error of it is shown. A session whose end
  is recorded records no decision.

  | Prompt             | Answer                                     | When                                                          |
  |--------------------|--------------------------------------------|---------------------------------------------------------------|
  | `result`           | `confirmed`, `failed, reviewed again`, or `did not run, reviewed again` | `enter` on a result: the next review or the close starts |
  | `approval`         | `declined`, or `refused: not the word`     | `esc` on the question of the word, or a word that is not it   |
  | `bundle`           | `declined`                                 | `esc` on the review of a bundle                               |
  | `abort`            | `cancelled`                                | `esc` on the question of the reason                           |
  | `destroy <label>`  | `cancelled`, or `refused: not the label`   | `esc` on the question of the label, or a text that is not it  |
  | `close`            | `not now`                                  | `esc` on the page of the close                                |

  An approval is its own record (`approval`), an abort is the end of the
  session, a destroy is `key.destroyed`, and the close is
  `session.close`: what was done is recorded where it is done, and a
  decision records what was answered without it. The answers of the
  preflight are decisions of `Preflight`.

### A step

A root step, in a request session:

```text
 xpkitui v0.1.42   REQUEST trustyca-prod   step 1 of 3           15:02:58Z
+------------------------------------------------------------------------------+
| root: create the root key and its certificate                                |
|                                                                              |
| Subject    C=US, O=TrustyCA, CN=TrustyCA Root CA             (as rehearsed)  |
| New key    ML-DSA-65 in SoftHSM/xpki_ceremony, token serial 5d2c…            |
|            label prod_trustyca_root_20261207150301_ab12                      |
| Signed by  itself: the new key signs its request and its certificate         |
| Profile    ROOT: cert sign, crl sign; CA, no path limit; 43800h              |
| Writes     out/trustyca_root.pem, .csr, and .key with the key URI            |
|                                                                              |
| Type approve to create the key and sign with it:  _                          |
+------------------------------------------------------------------------------+
 esc cancel  ctrl+l log  ? help
```

A signing step:

```text
 xpkitui v0.1.42   SIGNING trustyca-prod   step 1 of 2           17:04:12Z
+------------------------------------------------------------------------------+
| l1_ca: sign the certificate of the Level 1 CA                                |
|                                                                              |
| Request    in/trustyca_l1_ca.csr                      sha256 3f1b…77c0       |
|            from request-20261207T150233Z-trustyca-prod, verified             |
| Subject    C=US, O=TrustyCA, CN=TrustyCA Level 1 CA          (as rehearsed)  |
| Key        ML-DSA-65, proof of possession verified                           |
| Signed by  CN=TrustyCA Root CA, in SoftHSM/xpki_ceremony, serial 5d2c…       |
|            prod_trustyca_root_20261207150301_ab12, public key matches        |
| Profile    L1_CA: cert sign, crl sign; CA, path length 1; 43800h             |
| Writes     out/trustyca_l1_ca.pem                                            |
|                                                                              |
| Type approve to sign with this key:  _                                       |
+------------------------------------------------------------------------------+
 esc cancel  ctrl+l log  ? help
```

1. **Review and approval.** The screens above. Nothing runs until the word
   is typed; there is no button that signs. A root has one approval, for the
   key and for the two signatures it makes.
2. **Run.** The approval and `step.start` are recorded, then the operation
   runs with the log pane open. In a request step the new key is recorded
   (`key.created`) as soon as the library returns it, before it signs. In a
   root step the key and the certificate come back from one call and are
   recorded then. Each file is recorded as it is written.
3. **Checks after the step**, each recorded.

   For a request:
   - the request parses, its signature verifies, and it equals `expect.json`
     in subject, key and names;
   - its public key equals the public key of the provider key;
   - `KeyInfo` of the key has the requested label, type and size, and a
     token that reports the attributes does not let the key be exported
     (`CKA_EXTRACTABLE`) or its value be read (`CKA_SENSITIVE`); the check
     records the four attributes of U5 the token reports;
   - the key stayed in the provider: `ExportKey` returned a `pkcs11:` URI and
     no key bytes.

   For a root, the checks of a request, and:
   - the certificate parses and equals `expect.json`;
   - its subject and its issuer are the same name, and its signature
     verifies with its own public key;
   - its public key equals the public key of the provider key.

   For a signing:
   - the certificate parses and equals `expect.json`;
   - its public key equals the public key of the request;
   - its signature verifies with the issuing certificate.

   For a CRL:
   - it parses, is complete, and its signature verifies with the certificate
     of its CA;
   - its number is the one after the last CRL, and its date is later;
   - it has the entries of the last CRL as they were, and one for each
     certificate to revoke;
   - it equals `expect.json`.
4. **Result.** The request or certificate as `x/print` shows it, its SHA-256,
   the key URI and the check list. The operator confirms it, which is a
   recorded decision, and the next step is reviewed.

There is no "run all". A bundle step is reviewed and needs no approval: no
key signs.

Built in M6.4 (`internal/tui/screens/ceremony/steps.go`, the review
drawn by `internal/tui/review`, which the Sign workspace draws too):

- The review is the page of the Sign workspace for the same operation:
  what is signed, the key and where it is kept, the files with their
  paths, and the certificate of a root in full as the library signs it
  now; a step that failed before says so. The question names what the
  word does. A word that is not `approve` runs nothing, and `esc` goes
  back to the session.
- The run is an operation: `esc` cancels it, and the step is then
  recorded as failed. The page shows the last lines of the log of the
  session while it runs.
- The result says done, FAILED or did not run, with the reason; the keys
  a failed step left; each check with pass or FAIL; what the step made
  (subject, serial, validity, CA, SHA-256, the key and its ID); the files,
  relative to the session folder; the certificate or request as Inspect
  prints it; and the log, which `ctrl+l` hides. `enter` reviews the next
  step, or the same step again after a failure: a new run needs a new
  approval. The confirmation of the result is a decision (section
  "The screen", "Decisions").

### Failure and resume

- A failed step stops the session. The error chain is shown and recorded
  (`step.fail`). The choices are retry and abort.
- **A signing step leaves nothing behind.** It creates no key. A retry needs
  a new review and a new approval: an approval is for one run, and a step
  that started is reviewed again.
- **A request step may leave a key.** When the key was created and the
  request could not be signed, the retry signs with the key that exists,
  after a new approval; no second key is created. When the operator aborts
  instead, the key is listed as left over with its ID and label.
- **A root step may leave a key too.** The library creates the key and
  signs in one call, so a retry cannot sign with the key that exists: it
  creates another key, after a new approval, and the first one is listed as
  left over. With a label that does not end in `*` the two keys would have
  the same label; the retry is refused until the left-over key is destroyed.
- **No key is deleted automatically.** The operator may destroy a left-over
  key of the session, with the typed confirmation of its label as in the
  Keys workspace, and that is recorded (`key.destroyed`). The session
  destroys no other key. A key the provider could not identify has no ID;
  it is destroyed outside the session, and a root step with a fixed label
  is then aborted.
- **Resume.** The session state is the transcript. A program that stopped
  (a closed terminal, a power loss) reopens the session directory, verifies
  the chain so far, shows the last recorded event, records
  `session.resume`, and continues at the first step that is not done. A step
  that was started and has no end is treated as failed.
- **Abort** records `session.abort` with the reason the operator enters and
  seals the session as aborted. An aborted session is evidence too.

Built in M6.5 (`internal/tui/screens/ceremony/failure.go`):

- **A failed step** offers retry (`enter`, a new review and a new
  approval), abort (`a`) and, when the session left a key over, its
  destroy (`d`; `up` and `down` choose the key when there are more). The
  page of the session lists the keys left over. A key is destroyed when
  its label is typed; another label destroys nothing.
  A root that waits for its left-over key to be destroyed says so.
- **Abort** asks for the reason; an empty one aborts nothing. The log of
  the program is pointed back at the files of the run, the session is
  sealed as aborted, and the page shows the head of the transcript and
  the digest of the manifest that the witnesses keep. When the abort is
  recorded and only the seal fails, the session runs no step, and
  `enter` seals it again with the reason it recorded.
- **The sessions of a plan** (`l` on the plan) are listed from a folder,
  the one of the sessions by default: each with its type, the steps that
  are done and whether it can go on, is sealed, ended without its seal,
  or was opened with another plan digest; the session under the cursor
  with its first and last records. `enter` resumes one that is not
  sealed: a signing session takes the input sessions it recorded that are
  next to it, and others are added; the providers of the plan are loaded
  as for a new session; the page of the session then says what the
  transcript had and which step ran when the program stopped, and the
  preflight runs again. No session is resumed while another one is open.

What the implementation adds to the resume (`internal/evidence/resume.go`,
`internal/ceremony/resume.go`):

- **What is checked first.** The folder is the operator's with no mode for
  others and has no manifest. Every record of the transcript is read
  strictly and its chain checked, the plan in `plan/` has the plan digest,
  and the log begins with what its last anchor has. The session has the
  type, the plan name and the plan digest of the plan that is opened, and
  the steps of its `session.open` are steps of that plan. A signing session
  is given the sealed sessions it recorded, with the same manifests. A key
  the session made that no result has is read from its provider, and its
  public key is the one recorded. When one of these fails nothing is
  written: the session is left as it is, to be resumed with the right
  plan, inputs and providers.
- **One program.** A session is resumed by the program that opened it (the
  SHA-256 of the executable): the manifest names one. A session of an
  older program is aborted with that program, or left as it is.
- **A record that was not written whole**, a last line without its line
  feed, was not reported as done: it is cut off, and `session.resume` has
  its length. The report says so.
- **The step that ran** gets its `step.fail` after `session.resume`
  ("the program stopped while the step ran"), with the keys it left over,
  and the choices of a failed step follow. A key that its provider does not
  have any more, which is the case of the provider in memory, does not
  sign: the step makes another, and the first is left over.
- **The preflight runs again**: the program is new, its providers are
  loaded again, and the people present confirm the clock and are entered
  again. The manifest lists each participant once.
- **A session that ended** (its last record written, its manifest not) is
  sealed as it ended, and gets no other record.
- **A signing session** copies a file of its inputs that it had not copied
  when the program stopped; a copy that fails aborts it, as at the opening.
- **Time.** A session is opened at the time of its first record; the
  report lists each resume with the program and the machine.

### Close

When every chosen step is done:

1. A signing session verifies the chain of every certificate up to the root
   of the plan, or the external root, with the `certutil` bundler. A request
   session reads every new key back from its provider and verifies each root
   certificate with it. A CRL was checked in its step, with the certificate
   of its CA.
2. The manifest and the report are written and the session is sealed: the
   directory becomes read-only for the program.
3. The closing screen shows the two values the witnesses take with them:
   the **transcript head** and the **manifest digest**. They are also in the
   report, and they are printed to the terminal after the UI exits, so they
   stay in the scrollback.

The request session directory is what the signing session needs. It is
carried to the signing site as it is; it has no private key.

Built in M6.6 (`internal/tui/screens/ceremony/close.go`):

- When every step is done, `enter` shows what the close checks before it
  runs: the steps, the read-back or the chains, and the keys left over,
  which stay in their providers and are listed in the report. `enter`
  there closes. A failed check is recorded and the session stays open: it
  can be aborted. `esc` while the checks run cancels them, and they are
  recorded as failed.
- The log of the program is pointed back at the files of the run before
  the seal. When the last record is written and the seal fails, the
  session runs no step, and `enter` seals it again as it ended; an abort
  whose seal fails is sealed again the same way, with the reason it
  recorded.
- The page of a sealed session, closed or aborted, shows the head of the
  transcript and the digest of the manifest. The program prints them to
  the terminal when it ends, after the screen, in the form of
  `ceremony verify`:
  `The request session of <plan> was closed and sealed: <folder>`,
  `  Transcript head: <hex>`, `  Manifest digest: <hex>`. The seal keeps
  these lines before its page is shown, so that a quit right after it
  loses none of them (M6.8, which found that a message to the root model
  could come after the quit).
- `v` on that page, or on a sealed session of the list of the sessions,
  verifies it on the screen as `ceremony verify` does without `--crypto`,
  with the sessions a signing session took from that are next to it.

#### What the engine adds

Built in M5.4 (`internal/ceremony`, `engine.go`, `request.go`,
`signing.go`):

- The steps of a session run in the order of the plan. A step is reviewed
  and then run with the approval of that review; a review that is not the
  last one of the step to run is refused.
- Nothing is recorded before the approval is checked: the `approval`
  record is the first record of a run, and the approval is given to one
  run only.
- A file a step wrote is recorded as soon as the operation returns, also
  when it fails, and a step that runs again replaces its files.
- A signing session takes the sealed sessions of the same plan name. It
  copies to `in/` what its steps need from their `out/`: the request and
  the key reference of each signing and of each issuer, from a request
  session only; the certificates of the issuers up to the root, and of a
  bundle or a CRL, that it does not sign itself, from a request session or an
  earlier signing session; and the last CRL, from an earlier signing session
  only. Each file is checked against the manifest of
  its session. A key in plain of an issuer, of a plan in memory, is not
  copied: it is read where its session wrote it, once its digest is the
  one of that manifest, so that a signing session has no private key.
  A file that two sessions have, or that none has, stops the session before
  it is created. A copy that fails aborts the session that was created.
- `chain` appends the certificates of the issuers, without the root: the
  issuer, and its own chain when its signing has none. A CA from outside
  the plan is in the chain unless it is a root. At the close it is trusted
  as it is, as a root of the plan is.
- The key reference of the request of a CA is in its `step.finish`, and so
  in `HANDOVER.md`.
- A bundle is written from the certificates as they were reviewed: a
  certificate that changed since its review fails the step.
- Resume after the program stopped: see "What the implementation adds to
  the resume" under "Failure and resume".

## 7. Evidence

### Session directory

```text
request-20261207T150233Z-trustyca-prod/       mode 0700
  plan/                 the files of the plan as they were at the start
    ceremony.yaml
    crypto.yaml
    tokens/…            token configurations; a literal pin is replaced
    csr_profile/…
    rehearsal/expect.json
  out/                  the results
    trustyca_root.pem   trustyca_root.csr   trustyca_root.key
    trustyca_l1_ca.csr  trustyca_l1_ca.key
  transcript.jsonl      what happened, hash-chained
  xpki.log              the xlog output of the session, JSON lines, DEBUG
  stdout.log stderr.log what libraries wrote to file descriptors 1 and 2
  manifest.json         digests of everything above, written at close
  REPORT.md             the summary to print and sign
```

A signing session has the same layout, with the name
`signing-<time>-<name>`, the requests it signed and the issuing certificates
it took from other sessions copied to `in/`, and certificates and bundles in
`out/`.

A `.key` file of a key that stays in a provider holds its `pkcs11:` URI,
which is what the `key` of an issuer in a CA configuration takes. A session
directory has no private key unless a request has `plain_key`.

### Transcript

One JSON object per line:

```json
{"seq":7,"time":"2026-12-07T15:03:01.120Z","type":"key.created","step":"root","data":{"provider":"SoftHSM/xpki_ceremony","key_id":"9f3a…","label":"prod_trustyca_root_20261207150301_ab12","type":"ML-DSA","size":65,"uri":"pkcs11:manufacturer=SoftHSM;…;type=private","spki_sha256":"61c0…"},"prev":"4be2…"}
```

- `seq` counts from 0 without gaps. `time` is UTC with milliseconds.
- `prev` is the SHA-256, in hex, of the bytes of the previous line without
  its line feed. For the first record it is the plan digest.
- The **transcript head** is the SHA-256 of the last line.

So the file is plain JSON lines, each record commits to everything before
it, and the chain can be checked with twenty lines of any language. A record
is written and synced to disk before the action it reports is shown as done.

| Type                             | Recorded when                         | Data                                                                                                                            |
| -------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `session.open`, `session.resume` | Start and restart                     | Session type, steps, tool version and build, executable digest, host, OS user, plan digest                                      |
| `participant`                    | Preflight                             | Role, name                                                                                                                      |
| `check`                          | Each check of preflight and of a step | Name, result, details                                                                                                           |
| `module.confirm`                 | A PKCS#11 module is confirmed         | Path, owner, mode, SHA-256                                                                                                      |
| `provider.open`                  | A provider is loaded                  | Manufacturer, model, type, region, tokens (slot, label, serial)                                                                 |
| `input`                          | A sealed session is taken as input    | Directory name, session type, manifest digest, transcript head                                                                  |
| `decision`                       | The operator answers a prompt         | Prompt identifier and the answer. Never the content of a secret field                                                           |
| `approval`                       | The approval word was typed           | Step, operation, the key that will sign (for a key that is created: its provider and label), the digest of the approved request |
| `step.start`                     | After the approval                    | Step, kind, the request (operation and parameters), digests of the input files                                                  |
| `key.created`                    | The library returned a new key        | Provider, key ID, label, type, size, URI, SHA-256 of the public key                                                             |
| `file.written`                   | An output file is complete            | Path, size, SHA-256; that it has a private key                                                                                  |
| `step.finish`                    | The checks of the step passed         | Subject, key URI; for a certificate also serial, validity and fingerprint                                                       |
| `step.fail`                      | A step or one of its checks failed    | The error chain; left-over keys                                                                                                 |
| `key.destroyed`                  | The operator destroyed a key          | Provider, key ID, label                                                                                                         |
| `log.anchor`                     | At each step boundary and at close    | File name, length, SHA-256 of the file up to that length                                                                        |
| `session.close`, `session.abort` | End                                   | Result per step; the reason of an abort                                                                                         |

The **plan digest** is the SHA-256 of a listing of `plan/`: one line
`<sha256>  <path>` per file, sorted by path, without
`rehearsal/expect.json`, which is made after the digest it is bound to.

### The xpki log

`xpki.log` is the output of `xlog` for the whole session at `DEBUG`: provider
loading, token selection, key generation, signing, as the library packages
report them. The `log.anchor` records bind it to the transcript, so a line
cannot be changed or removed after the anchor that covers it without the
verification noticing.

### Manifest and report

`manifest.json` is written once, at close or abort:

```json
{
  "version": 1,
  "name": "trustyca-prod",
  "type": "signing",
  "result": "closed",
  "opened": "2026-12-08T17:03:55Z",
  "closed": "2026-12-08T17:31:02Z",
  "tool": {"version": "v0.1.42", "go": "go1.27.4", "sha256": "…", "providers": ["pkcs11", "aws", "gcp"]},
  "host": {"hostname": "…", "os": "linux/amd64", "user": "…"},
  "participants": [{"role": "operator", "name": "…"}, {"role": "witness", "name": "…"}],
  "plan_digest": "…",
  "inputs": [{"session": "request-20261207T150233Z-trustyca-prod", "type": "request", "manifest_sha256": "…"}],
  "transcript": {"records": 142, "head": "…"},
  "results": [
    {"step": "l1_ca", "subject": "…", "serial": "…", "not_after": "…", "sha256": "…", "key_uri": "pkcs11:…"}
  ],
  "files": [{"path": "out/trustyca_l1_ca.pem", "size": 5321, "sha256": "…"}]
}
```

`files` lists every file of the session directory except the manifest and
the report. `inputs` links a signing session to the sessions it took its
requests and issuing certificates from. `REPORT.md` is the same content for
people: the participants, the steps with subjects, digests and key URIs, the
approvals, the left-over and destroyed keys, the transcript head, the
manifest digest, and signature lines.

#### What the implementation adds

Read from `internal/evidence` on 2026-12-11.

- **Steps.** `session.open` has the version of the format and the IDs of
  the entries the session runs, in their order. A session is closed when
  each of them has a `step.finish`; a resume goes on with the first that
  has none.
- **Anchors.** A `log.anchor` is written before `step.start`,
  `step.finish`, `step.fail` and the last record. Without its log a step
  does not start and does not succeed, and the session is not closed; a
  failure and an abort are recorded all the same, with a failed check.
- **The folder.** It is made and opened through the folder of the
  sessions, and what is opened has to be empty and the operator's, with no
  mode for others: whoever can write the folder of the sessions could put
  another folder at its name in between.
- **Closing.** Before a session is closed, the results, the plan and the
  transcript are compared with what was recorded, and a difference stops
  the close until it is put right. So does a file that no record names,
  such as a private key that was refused and stays where an operation
  wrote it. An abort does not look: what is there is sealed as it is, and
  the report names first the files that no record names and which of them
  have a private key.
- **The seal.** The report is written before the manifest, so a session
  with a `manifest.json` is sealed. "Read-only for the program" means that
  the program writes nothing more; the modes of the files stay 0600.
- **Redaction.** The texts of the records are redacted as the log is, with
  one exception: a text that is a SHA-256 stays whole. A short PIN is in a
  digest by chance, and a digest with a mark in it proves nothing.
- **The standard streams.** They are searched for the PINs of the run at
  the seal and written to new files. What a library writes to a descriptor
  after that is not in the evidence.
- **CRLs** (added 2026-12-31). The step of a CRL has the kind `crl`, and its
  `step.finish` the CA as `subject`, the digest of the CRL and, in `crl`,
  its number, its number of entries and its two dates. The report has them,
  and the handover lists the CRLs with their files. Nothing is written
  differently for a session without one, so the version of the evidence is
  the same; a program from before does not verify a session with one.
- **Private keys.** A file with a private key is refused, but for one that
  a request asks for in plain. Its `file.written` says so, and the report
  names these files before anything else.
- **The handover.** `out/HANDOVER.md` is written by the session only: a
  caller cannot write or record a file with that name.
- **Left-over keys.** A key that a session created, or that a failed step
  names, and that neither a result has nor the operator destroyed.
- **The report.** A value from outside the program is between backquotes,
  with what cannot be seen as an escape: a subject with a line feed in it
  does not become a line of the report. An aborted session has the reason
  in its manifest (`reason`).

### What is never in the evidence

- A PIN, in any form. A literal `pin` of a token configuration is copied as
  `<redacted>`; a `file:` reference is copied as a path, and the file it
  names is not.
- Environment variables, except `SOFTHSM2_CONF` and the names (not values)
  of the AWS and Google credential variables that are set.
- A private key, unless a request has `plain_key`; then the report says so
  on its first page.

### Verify

`xpkitui ceremony verify <session directory>...` and the same action in the
Ceremony workspace check, without a provider:

1. the plan digest against `plan/`;
2. the transcript: sequence, the `prev` chain, the head against the
   manifest;
3. every `log.anchor` against `xpki.log`;
4. every file against the manifest, and that no other file is present;
5. the results: each request, certificate and CRL against its recorded
   digest, the signature of each request, each certificate chain up to the
   root, and each CRL against its CA and the CRL before it;
6. that the transcript is consistent with the results: every result has a
   `step.finish`, every signature an `approval` before its `step.start`,
   every key of a request session a `key.created`, and a signing session no
   `key.created` at all; the only certificates of a request session are
   roots, each signed by the key its step created;
7. the links: when the directories of the `inputs` are given too, their
   manifest digests equal the recorded ones.

With `--crypto <configuration>` it also reads every key back from its
provider and compares the public keys, and prints how many keys were read
back and matched (`Keys read back: 3, each the key of its result`; added
in M7.4, when the walk-through of the operator guide saw nothing that said
it).

The command exits with 0 when everything holds and prints each failed check
otherwise. Whoever verifies compares the transcript head and manifest digest
with the values the witnesses kept; without them the check only shows that
the directory is consistent with itself.

#### What the implementation adds

Built in M5.8 (`internal/evidence/verify.go`, `internal/ceremony/verify.go`,
`internal/app/verify.go`):

- **Byte for byte.** The manifest, with its list of files, and
  `REPORT.md` are compared with what the program writes of the records and
  of the files, so a changed byte in either is found, a file listed twice
  or in another order too, and the report is covered although the
  manifest does not list it. A change of how either is written is a new version of the
  evidence (`version` of the manifest and of `session.open`).
- **The transcript** is read as a resume reads it, and a last line without
  its line feed is a finding, as is a type of a session that is neither
  `request` nor `signing`. Every `log.anchor` is compared, not only the
  last one, and it binds `xpki.log`: an anchor of another file is a
  finding. A file a record names is as it was recorded last; a closed
  session has no file that no record names, an aborted one may.
- **Chains** are followed by signature, to a certificate that signs itself
  or to a certificate in `plan/` (a CA from outside the plan, trusted as
  it is), and not checked at a time: a session is verified long after its
  certificates expire.
- **Approvals.** Every `step.start` but of a bundle follows an `approval`
  of its step that no earlier start took, of the operation of the start,
  and of the digest of the request the start has: the request is read
  back into the request of its operation and its digest made as the
  approval made it (`ops.Digest`). The kinds of the steps are the ones of
  the type of the session. A closed session has every step done, and its
  last record has the states of the steps the records make.
- **Results are what their steps make.** A file in `out/` with a
  certificate or a request was written by a step that is done, and is
  what the kind of the step makes: a root its certificate, which is the
  one of its `step.finish`, and a request of the same key; a request step
  its request; a signing its certificate and after it the chain of its
  issuers, each a certificate of the session or of the plan that signs
  the one before; a bundle certificates of the session or of the plan; a CRL
  the one its `step.finish` describes.
  Such a file has PEM blocks without headers and blank lines, and before
  a certificate nothing but the comment xpki writes for it
  (`certutil.EncodeToPEM`); text after the last block, or a block that
  cannot be read, is a finding.
- **CRLs** (added 2026-12-31). A CRL in `out/` is signed by a certificate of
  the session or of `plan/`, whose chain is followed as the one of a
  certificate, is complete, and has the CA its `step.finish` names. Every
  CRL of the CA that the session took, in `in/` or `plan/`, has a lower
  number. The last one is the one with the highest of them: the CRL has the
  next number, or 1 without any, a later date, and every entry of the last
  one as it was. A certificate and a CRL in `plan/` may be
  in DER, as a CRL is published. A key is not read back for a CRL: it is
  the one of the certificate that signs it.
- **A request session**: each result has a `key.created` of its step with
  the same public key (or, without a digest of it, the same key); each
  request and root is of a key its step created; no file in `in/`.
- **Links.** An input is found among the folders that are given by its
  name. When each input is given, every file in `in/` of a signing session
  is the file of that name in `out/` of one of them.
- **What is not checked** is said: an input that is not given, keys that
  are not read back, a key without a URI (a key in plain, or one of the
  provider in memory).
- **`--crypto`** loads the providers of a configuration as the Providers
  workspace does: the operator confirms each PKCS#11 module by typing
  `yes` after its path, owner, mode and SHA-256, and types the PIN of a
  token whose configuration has none, on the controlling terminal and
  without echo. The PIN is known to the redactor first, and what the
  libraries log goes to the files of a run. The key of each result is
  found by its URI and compared with the public key of its request or
  certificate.
- **The command line.** The screen is the default command of the
  program, so `xpkitui <path>` is unchanged; a folder named `ceremony` is
  opened as `./ceremony`. The output names each session, its two values,
  each failed check as `FAIL <check>: <problem>` and each note as
  `Not checked:`, every text from the session sanitized.
- **The preflight** of a signing session verifies its inputs with the same
  function (section 6, "Inputs").

## 8. Handing over to trustyca

The outputs of a signing session are what `trustyca` loads as bootstrap
issuers (`ca.bootstrap_config`, DESIGN of `trustyca`, section 5.1): for each
CA a certificate file and a key file that holds a `pkcs11:` URI, the CA
bundle and the root bundle. The certificate of a root comes from the request
session that created it and is in `in/` of the signing session that used
it. At close a signing session writes
`out/HANDOVER.md` with the list of files, the key URI of each CA, and the
provider each key lives in, which is what an administrator needs to fill
`cert`, `key`, `ca_bundle` and `root_bundle` of each entry of
`authority.issuers`. It does not write the CA configuration of the service:
labels, AIA URLs and allowed profiles are decisions of the deployment.

A CRL is handed over as its file. An admin of an org under the CA imports it
(`trustyca ca crl import <file>`, or the console), and `trustyca` serves it
at `/v1/crl/<key identifier of the CA>`, the address that `addresses.crl` of
a signing gives. `trustyca` takes a CRL (its `internal/ca/upstream.go`, read
on 2026-12-31) that is one PEM block `X509 CRL`, complete, signed by a CA
above an issuer of the org, not past its next update, with a higher number
than the one it has and no older date. A CRL of a ceremony is all that, when
the CRLs of a CA are imported in their order. One CRL is not, and its review
says so: an entry with an extension that is not its reason, an invalidity
date for one, is kept as the last CRL has it, and `trustyca` does not import
that. `TestRehearseCRLs` repeats
these rules, and the CRLs of a rehearsal were given to `ImportCrl` itself on
2026-12-31 (PLAN.md, M9.9).

## 9. Security notes

- A session directory is created with mode 0700 and its files with 0600. It
  is evidence: copy it, do not edit it.
- A session is offline by default. A KMS provider needs its API; no other
  request is made.
- The module confirmation, the one-attempt login, the approval and the
  redaction rules of [DESIGN.md](DESIGN.md) apply; in a session each of them
  is also a record.
- The key of a root signs its own request and certificate in the step that
  creates it, and nothing else in that session. Every other certificate, and
  every CRL, is signed in a signing session, where the key is selected and approved.
- A request is a file between two sessions. The signing session trusts it
  only as far as it can check: the signature of the request, its digest
  against the sealed request session, and its content against the rehearsal.
- The evidence shows what the program did and saw. It does not prove that
  the machine, the HSM firmware or the room were sound; those are covered by
  the procedure around the ceremony.

## 10. From gen_certs.sh to a plan

| `gen_certs.sh`                                              | Plan                                                                                           |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `--hsm-config`, `--crypto`                                  | `crypto`                                                                                       |
| `--ca-config`                                               | `ca_config`                                                                                    |
| `--csr-dir`, `--csr-prefix`                                 | `requests[].csr_profile`                                                                       |
| `--output-dir`, `--out-prefix`                              | The `out/` directory of each session, `output.prefix`                                          |
| `--key-label`                                               | `requests[].key_label`                                                                         |
| `--root`                                                    | A root `root` with profile `ROOT`                                                              |
| `--root-ca`, `--root-ca-key`                                | `issuer: {cert, key}` on a signing, when the root is not in this plan                          |
| `--ca1`, `--ca2`                                            | Requests and signings with profiles `L1_CA` and `L2_CA`                                        |
| `--infra` (the Infra CA)                                    | A request with an ECDSA P-384 CSR profile, and a signing with `issuer: l1_ca`, profile `L2_CA` |
| `--bundle`                                                  | A bundle                                                                                       |
| `--server`, `--client`, `--peer`, `--ra`, `--aia`, `--jobs` | Requests with `plain_key: true`, and signings with `chain: true` and `san`                     |
| `--san`                                                     | `requests[].san`, `signings[].san`                                                             |
| `--force`                                                   | Not needed: a session directory is always new                                                  |

One call of the script is two steps here, in two sessions, except for the
root, which is one step as it is in the script. The development
PKI of `trustyca` (`make gen_test_certs`) does not need that: with
`crypto: inmem` it is what a rehearsal produces. Whether that target moves
from the script to a plan is a decision for `trustyca`; a non-interactive
command for it is not in the first release.
