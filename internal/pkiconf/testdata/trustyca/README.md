# The profiles of trustyca as of 2026-12-08

The CSR profiles and the bootstrap CA configuration of `trustyca`, as they
were at its commit `ff56e65` (2026-12-08), unchanged:

| File here                     | File of `trustyca`                            |
| ----------------------------- | --------------------------------------------- |
| `csr_profile/trustyca_*.yaml` | `etc/dev/certs/csr_profile/` of the same name |
| `ca-config.bootstrap.yaml`    | `etc/dev/certs/ca-config.bootstrap.yaml`      |

Every one of the eleven CSR profiles writes the keys of a name in capitals
(`C`, `L`, `O`). `csr.DecodeProfile` of `xpki` v2.1.338 refuses such a
file: the keys are `c`, `l`, `o`. Before it was strict, the library
ignored them, and the certificates had a subject without country and
organization. `trustyca` changed its files on 2026-12-10.

`TestTrustyCAProfiles` is the acceptance check of the lint of profiles
(PLAN.md, M4.3): each file gives one error for each of its three keys in
capitals, at the line of the key, with the key that was meant. Do not
correct these files.

The copies in `internal/ops/testdata/trustyca` are another set: there the
keys are in lowercase, because `ops` makes certificates with them.
