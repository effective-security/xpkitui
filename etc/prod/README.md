# The ceremonies of production

A hierarchy whose CAs are on machines of their own: the root and the Level 1
CA offline, and the Level 2 CAs online. Copy this folder and change it.
[`etc/dev/ceremony`](../dev/README.md) is the other way to do it, with every
CA in one plan, for development.

| Folder | Machine | What it has |
| ------ | ------- | ----------- |
| `root/` | of the root, offline | The plan that makes the root, and `ca-config.root.yaml`: `ROOT`, for its own certificate, and `L1_CA` |
| `l1/` | of the Level 1 CA, offline | The plan that makes its key and its request, and `ca-config.l1.yaml`: `L2_CA` |

A CA configuration belongs to the CA that signs with it, and has the
profiles of what that CA signs, nothing else. A CSR profile says who the
certificate is for and what its key is; the certificate profile says what
the issuer lets it be.

## What to change

- `csr/*.yaml`: the subject, and the key.
- `token.yaml` and `crypto.yaml`: the HSM. The values here are of no HSM, and
  the program says that the module is not there until they are changed.
  A value may be a variable of the environment, `o: ${ORG}`, in these files
  and in `ca-config.*.yaml`. What it is when the plan is checked is in the
  plan and in its digest.
- `ceremony.yaml`: `name`, `description`, `prefix` and `key_label`.
- `ca-config.*.yaml`: the validities. Each CA is valid for a shorter time
  than the one that signs it: 20, 10 and 5 years here.

## The four ceremonies

Each is a plan in a folder of its own, rehearsed first, with evidence of its
own. The files between two machines go on a medium that is checked: the
request and its SHA-256, which the preflight of the signature asks to
compare.

| # | Machine | Plan | Takes | Gives |
| - | ------- | ---- | ----- | ----- |
| 1 | Root | `root/` | | `example_root.pem`, and `example_root.key`, the URI of the key |
| 2 | Level 1 CA | `l1/` | | `example_l1_ca.csr`, and `example_l1_ca.key` |
| 3 | Root | New plan, "Sign the request of another machine", with the profile `L1_CA` | The request of 2; the certificate and the key of 1; `root/ca-config.root.yaml` | The certificate of the Level 1 CA, for its machine |
| 4 | Level 1 CA | New plan, the same template, with the profile `L2_CA` | The request of a Level 2 CA; the certificate of 3 and the key of 2; `l1/ca-config.l1.yaml` | The certificate of the Level 2 CA, with the one of the Level 1 CA after it |

The fourth is run for each Level 2 CA. Its key is made where it is used, and
only its request comes to the machine of the Level 1 CA.

Before the third and the fourth, write the addresses of the CRL and of the
certificate of the issuer into the new plan (`addresses` of the signing): a
certificate cannot get them later.

## The CRLs

The root and the Level 1 CA are offline, so nobody publishes their CRL but
the people of the ceremony. Each signs a first CRL after its first
certificate, and the next one before each next update, or when a certificate
is revoked. The [operator guide](../../Documentation/operator-guide.md),
section 6.1, has the plan.

`TestProduction` (`internal/ceremony`) runs the four with these files.
