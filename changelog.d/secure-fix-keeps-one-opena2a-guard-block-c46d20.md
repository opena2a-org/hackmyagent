---
type: fixed
---
#### secure --fix keeps one opena2a-guard block in a pinned SKILL.md

- SKILL-019 (Stale Skill Signature) now reads the multi-line
  `<!-- opena2a-guard` block with `pinned_hash:` that `opena2a skill create`
  writes, and hashes the file the way `opena2a guard verify` does: the block
  removed and trailing whitespace trimmed. A SKILL.md whose pin matches is
  left byte for byte by `secure --fix`. An edited one is reported with the
  pinned and the current hash, and `secure --fix` replaces the block in
  place, so the file holds exactly one block and the new pin verifies.
  SKILL-001 is unchanged: a pin is an unkeyed digest, not a signature.
