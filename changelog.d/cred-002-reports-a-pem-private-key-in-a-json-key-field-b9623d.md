---
type: fixed
breaking: true
---
#### Breaking: `secure` reports a PEM private key stored in a JSON private-key field as CRED-002

- CRED-002 (Private Key Files) read a JSON value under `privateKey`,
  `secretKey` or one of their snake, kebab or other-case spellings as a key
  only when it was 32 or 64 raw bytes in base64 or hex. An `identity.json`
  whose `secretKey` held a PEM block, as a PEM export or a service-account
  file writes it, had no CRED-002 finding.
- Such a value is now a key when it holds a PEM block whose opening label
  contains `PRIVATE KEY` and whose body has 40 or more base64 characters,
  with line breaks written either as real line breaks or as `\n`. Every block
  in the value is read, so a key that follows or precedes another block is
  found. The finding is critical, names the file and the field, as in
  `.opena2a/aim/identity.json (secretKey field)`, and cites the line of the
  field. A tree whose only key is of this kind now ends `secure` with exit
  code 1 where it ended with 0.
- When the private-key walk stops at its depth or entry bound, or at a
  `node_modules` folder git would commit, the high finding `Private-key scan
  incomplete` on `.` is now reported beside the critical finding for any key
  the walk did find. Before, a found key took its place. With an ignore entry
  for the key's file, the key finding is listed as out of scope and the
  incomplete-scan finding stays in the findings and the score.
