# Key ceremony `trustyca-prod`

Signing session, closed.

| Value to keep | SHA-256 |
| --- | --- |
| Transcript head | `9db0f3ad890273f568178b0a4f384dc5ae17fb5f5b4a933adab77d8aa9055363` |
| Manifest digest | `b30dbcc1ba019c7bfce6fe348839326da2ffe22cdf394dc73a24c28d926ee1ab` |

- Opened: `2026-12-07T15:02:33Z`
- Closed: `2026-12-07T15:02:48Z`
- Plan digest: `f1ccd09f390b1659481b5630cd150706d06ce82fcec0d54e2ba287ad0f1526bc`
- Transcript: 15 records
- Program: `v0.1.42, go1.27.5`
- SHA-256 of the program: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- Machine: `ceremony, linux/amd64`
- User: `operator`

## Participants

None was entered.

## Sessions this one continues

- `request-20261207T150233Z-trustyca-prod`
  - Manifest digest: `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`

## Steps

### `l1_ca`: done

- Subject: `CN=TrustyCA Level 1 CA`
- Key: `pkcs11:manufacturer=AWSKMS;id=77;type=private`
- Provider: `AWSKMS/trustyca`
- File `out/trustyca_l1_ca.pem`
  - SHA-256: `9ff590b1978e0d96ca4502311f28c693c3953c70b06aeebd8d77c3c2049a4f7b`

### `server`: done

- Subject: `CN=server`

## Checks

- Passed: 0

## Signatures

The transcript head and the manifest digest above are the ones that
were shown when the session ended.

`operator`

Date: ______________  Signature: ______________________________
