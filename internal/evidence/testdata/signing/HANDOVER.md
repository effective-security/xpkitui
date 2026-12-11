# Handover of `trustyca-prod`

What the issuers of a service are configured with (authority.issuers of
trustyca: cert, key, ca_bundle, root_bundle). The labels of the issuers,
their addresses and their profiles are not decided by the ceremony.

## CAs

### `l1_ca`

- Subject: `CN=TrustyCA Level 1 CA`
- File: `out/trustyca_l1_ca.pem`
- Key: `pkcs11:manufacturer=AWSKMS;id=77;type=private`
- Provider of the key: `AWSKMS/trustyca`

## Results

- `out/trustyca_l1_ca.pem`
  - SHA-256: `9ff590b1978e0d96ca4502311f28c693c3953c70b06aeebd8d77c3c2049a4f7b`

## From other sessions

- `in/trustyca_root.pem`
  - SHA-256: `53175bcc0524f37b47062fafdda28e3f8eb91d519ca0a184ca71bbebe72f969a`
