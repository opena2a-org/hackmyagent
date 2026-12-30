---
type: fixed
issue: 1138
breaking: true
---
#### secure reads the x and y of a public Ed25519 or P-256 JWK as public coordinates (#1138)

- Part of #1138. `secure` reads the `x` and `y` of a JWK that holds only the
  public half of an Ed25519 or P-256 key as the public coordinates of that
  key. Its result names each value it read this way, by file, line and member,
  and gives their count: on stderr in every format, and under
  `publicKeyCoordinates` in `--json`. `check` and the other commands that run
  the same checks write the same lines on stderr.
- A private or symmetric key is reported as before, alone or beside a public
  one. So is a value in `x` that is not the public half of a key, a
  credential-shaped value in `kid`, and every other value in the file.
- Verified by `public-jwk-coordinates.test.ts`, which scans each case alone
  with the defaults and runs `secure --ci` on a directory of them.
  `private-jwk-hardcoded-secret.test.ts` and
  `credential-findings-22-issues-pinned.test.ts` pass unchanged.
