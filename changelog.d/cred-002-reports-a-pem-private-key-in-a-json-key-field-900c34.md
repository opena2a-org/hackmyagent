---
type: fixed
---
#### CRED-002 reports a PEM private key held in a JSON key field

- `secure` reported a JSON field such as `secretKey` or `privateKey` under
  CRED-002 only when it held raw key bytes in base64 or hex. A PEM private key
  in the same field is now reported too, as critical, with the field's name and
  line. Every PEM block in the value is examined, so a key that stands before
  or after a placeholder block is reported.
