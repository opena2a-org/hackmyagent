---
type: fixed
---
#### `fix-all --with-aim` writes the `installed_hash` that SUPPLY-004 reads

- SUPPLY-004 (Version Drift Detection) asks a skill for an `installed_hash`
  frontmatter field, and cites `fix-all --with-aim` as the fix, but no command
  wrote the field: on a skill fresh from `create-skill`, `fix-all <dir>
  --with-aim` left SUPPLY-004 reported. `fix-all --with-aim` now writes
  `installed_hash: sha256:<hex>` into each `SKILL.md` and `*.skill.md` that
  has none, then signs the file again under the run's identity, so SKILL-001
  stays clear. After `create-skill` and then `fix-all <dir> --with-aim`,
  `secure` reports neither SUPPLY-004 nor SKILL-001.
- The value is the sha256 of the file without its trailing signcrypt block
  and without its own `installed_hash` line. SUPPLY-004 now reads it the same
  way: a value that is not that hash, is not `sha256:` and 64 lowercase hex
  digits, or appears twice, is reported, with a message that says which. A
  skill that carried any non-empty value used to pass.
- `fix-all --with-aim` writes only a missing field. A value that no longer
  matches, and a skill signed under another key, are listed as SUPPLY-004
  findings and the file is left as it is.
