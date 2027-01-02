---
type: fixed
issue: 1132
---
#### A value `secure` reports as a credential is printed by no other finding of the scan (#1132)

- `secure` reported a high-entropy value as AST-CRED-003 (Hardcoded Secret
  Detected) with the value masked, and printed the same value in full in
  another finding of the same scan that repeated it, for example in the
  message of AST-CRED-001 (Credential Harvesting Pattern) when the request
  clause held the value, or of AST-EXFIL-001 (Data Exfiltration Surface) when
  an AWS secret access key recurred in a URL. That finding carried
  `redactionStatus: "clean"`.
- Each value an AST-CRED-003 finding or an AST-CRED-001 (Credentials in
  Non-Environment Context) finding is raised on is now replaced by
  `[REDACTED_SECRET]` wherever a finding returned by the semantic pass repeats
  it, in any field, in the same file or another, the static findings merged
  there included. A finding that held one carries
  `redactionStatus: "applied"` with `entropy-blob` in `redactedShapes`. A value
  the report already replaced by its shape, such as a vendor key, keeps the
  marker it had.
- `secure --range` and `secure --staged` report a finding with no line whose
  reported value differs between the base and the head as introduced by the
  change: it is printed, counted in the score and sets the exit code, although
  its message reads the same on both sides once the value is replaced. A
  finding over the same value on both sides is counted as already present at
  the base, as before.
- The findings, their lines and their severities are unchanged. The PEM
  private key finding is raised on the key's `BEGIN` line and records no
  value; how a key block is removed from finding text is unchanged.
- Library users: `analyzeCredentials` called without the artifact content
  now masks the credential value in the message and evidence of
  AST-CRED-003, where it printed the clause as written.
