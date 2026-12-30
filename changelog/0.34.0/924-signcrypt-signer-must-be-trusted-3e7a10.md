---
type: security
issue: 924
breaking: true
---
#### SKILL-001 and HEARTBEAT-003 accept only a signer key the person trusts (#924)

- A signcrypt block named its own `signer` key, so anyone who edited a skill or
  heartbeat could sign it with a key pair they had just generated and pass
  SKILL-001 and HEARTBEAT-003. A block now passes only when its signature
  verifies under a key the person running the scan trusts: the identity in the
  project's user store (the one `fix-all --with-aim` signs with) and any keys
  listed in `OPENA2A_TRUSTED_SIGNERS`, separated by commas or spaces. Nothing in
  the scanned tree adds a trusted key. A block signed by any other key reads
  unsigned, and the message says so.
- `signed_at` and `expires_at` are part of the signed bytes. Changing either
  breaks the signature, and a block with an extra field or without one of the
  two timestamps reads malformed. Blocks signed before this change signed the
  hash alone and read unsigned until they are signed again with
  `hackmyagent fix-all --with-aim`.
