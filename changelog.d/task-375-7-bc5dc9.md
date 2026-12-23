---
type: added
---
#### `secure` reports a PGP private key block in `.asc` and YAML files

- A file ending in `.asc`, `.yaml` or `.yml` that holds an armored PGP private
  key block is now a critical CRED-002 finding at the line of the block's
  header, at any depth of the project, and `secure --ci` exits 1 on it. Before,
  `secure` had no finding for the block. Each file is a finding of its own,
  beside any other secret reported in the same file.
- A file over 1 GiB with no header in its first 1 GiB is a high CRED-002
  finding that says the file was not read to its end, and a file that could not
  be opened is named by SCAN-UNREAD-001.
