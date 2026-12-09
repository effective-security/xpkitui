# The development hierarchy of trustyca

The files `TestTrustyCAHierarchy` makes the development hierarchy of
`trustyca` from, on the in-memory provider: a root, two CAs below it and a
server certificate.

They are copies of the files the `Makefile` of `trustyca` gives to
`.project/gen_certs.sh` (`make gen_test_root`, `make gen_test_certs`),
taken at its commit `7d4fc82` (2026-12-09):

| File here                        | File of `trustyca`                                                                                   |
| -------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `ca-config.bootstrap.yaml`       | `etc/dev/certs/ca-config.bootstrap.yaml`, unchanged                                                  |
| `csr_profile/trustyca_*.yaml`    | `etc/dev/certs/csr_profile/` of the same name, with the keys of `names` (`C`, `L`, `O`) in lowercase |
| `csr_profile/original_root.yaml` | `etc/dev/certs/csr_profile/trustyca_root.yaml`, unchanged                                            |

The keys were changed because `csr.DecodeProfile` of `xpki` v2.1.338
refuses the files as they are: the keys of a name are `c`, `l`, `o`, and
an unknown key is an error with its line. `TestProfileOfTrustyCAIsRefused`
keeps that visible with the unchanged copy.
