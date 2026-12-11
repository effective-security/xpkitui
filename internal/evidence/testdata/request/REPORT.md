# Key ceremony `trustyca-prod`

Request session, closed.

| Value to keep | SHA-256 |
| --- | --- |
| Transcript head | `e55d7cf90f5ed98a60e9fcdd72519fadccd7f6ce3b4b2ab6568bd901f5705f18` |
| Manifest digest | `ba6dedb4c5b762b7d480c84ffca89751a13db6b29d0f96bfddf45d646d4ae05e` |

- Opened: `2026-12-07T15:02:33Z`
- Closed: `2026-12-07T15:02:50Z`
- Plan digest: `f1ccd09f390b1659481b5630cd150706d06ce82fcec0d54e2ba287ad0f1526bc`
- Transcript: 17 records
- Program: `v0.1.42, go1.27.5`
- SHA-256 of the program: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- Machine: `ceremony, linux/amd64`
- User: `operator`

## Participants

- `operator`: `Ana`
- `witness`: `Rui`

## Steps

### `root`: done

- Subject: `CN=TrustyCA Root CA`
- Serial number: `1234567890`
- Valid: `2026-12-07T15:00:00Z` to `2046-12-02T15:00:00Z`
- SHA-256: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- Key: `pkcs11:manufacturer=SoftHSM;id=9f3a;type=private`
- Key label: `prod_root_ab12`
- Provider: `SoftHSM/xpki_ceremony`
- Approved at `2026-12-07T15:02:40Z`: `create a root certificate`
  - SHA-256 of the request: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- File `out/trustyca_root.pem`
  - SHA-256: `bc5b91f7474e3fd8ed6753d0e1db413274b3eb3d1c8366289a9cc40e654cfd91`
- File `out/trustyca_root.key`
  - SHA-256: `4aed276a2564dedee3b72314a81a5845ea6e989d26bd7c170ae8df89157ed7b3`

## Checks

- Passed: 1

## Signatures

The transcript head and the manifest digest above are the ones that
were shown when the session ended.

`operator` `Ana`

Date: ______________  Signature: ______________________________

`witness` `Rui`

Date: ______________  Signature: ______________________________
