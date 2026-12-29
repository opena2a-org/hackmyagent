---
type: fixed
issue: 1138
breaking: true
---
#### secure reads the x and y of a public Ed25519 or P-256 JWK as public coordinates (#1138)

- Part of #1138. A file holding a JWK with only the public half of a key, such
  as `{"kty":"OKP","crv":"Ed25519","x":"...","use":"sig"}` under `tokenKey`,
  got a HIGH AST-CRED-003 "Hardcoded Secret Detected" on the line of its `x`,
  and `secure --ci` exited 1. The `x` and `y` of such a key are now read as
  its public coordinates, for AST-CRED-003 and AST-CRED-001, in a JSON file, a
  JWKS, a Markdown code block and a `.env` value.
- This holds for a JSON object whose members are `kty`, `crv`, `x`, `y` for
  P-256, and optionally `kid`, `use` and `alg`, each once, and which imports as
  an Ed25519 or P-256 public key.
- A private or symmetric key is reported as before, alone or beside a public
  one, and so is a credential-shaped value in `kid` or elsewhere in the file.
