---
type: fixed
breaking: true
---
#### `fix-all --with-aim` writes the `installed_hash` that SUPPLY-004 reads, and SUPPLY-004 verifies it (opena2a-org/opena2a#290)

- SUPPLY-004 (Version Drift Detection) asks a skill for an `installed_hash`
  frontmatter field and cites `fix-all --with-aim`, but no command wrote the
  field. `fix-all --with-aim` now writes `installed_hash: sha256:<hex>` into
  each `SKILL.md` and `*.skill.md` that has none, at any depth `secure` reads,
  and signs the file in the same write. After `create-skill` and then
  `fix-all <dir> --with-aim`, `secure` reports neither SUPPLY-004 nor SKILL-001.
  `fix-all --with-aim --dry-run` lists each of these writes.
- The value is the sha256 of the file without its trailing signcrypt block,
  without an opena2a-guard pin and without its own `installed_hash` line.
  SUPPLY-004 now checks it: a value that is not that hash, is not `sha256:`
  and 64 lowercase hex digits, or is given twice is reported, with a message
  that says which. A skill whose value was computed another way gains the
  finding, HIGH when it also shows malicious signals, and `secure` can then
  exit 1, until the `installed_hash` line is deleted and written again by
  `fix-all --with-aim`.
- The value does not cover an opena2a-guard pin, in the multi-line form
  `opena2a skill create` and `opena2a guard sign` write or in the one-line
  form, so a skill pinned again by `secure --fix` (SKILL-019) keeps a value
  that holds. Only a pin made of exactly what its writer puts there is left
  out; a comment that carries anything else is covered like the rest of the
  file.
- SUPPLY-004 reads the field from the file's text by string search alone, in
  `secure` and in the listing of `fix-all --with-aim`: its message says which
  of the five states the field is in (held, missing, given twice, malformed,
  not matching), and its fix names the command for a missing field, or says
  to review the skill and delete the line for the other three. The reading
  takes time in proportion to the file's length whatever the file holds, so
  the findings of the other files and checks are reported as before.
- `fix-all --with-aim` judges each skill with a missing field by itself before
  it writes. One it leaves as it is is printed as `NOT-WRITTEN` with the file
  and what to change by hand, in a `--dry-run` too, and is listed under
  `notWritten` in `--json`; its SUPPLY-004 stays in the remaining findings and
  the run goes on to the next file. That covers a skill signed under another
  key you trust, one whose frontmatter cannot be read (CRLF line endings, for
  example), and one the command could not read for the write. A skill whose
  value does not match is listed as SUPPLY-004 with what to do, and is not
  offered for writing.
- The field is written only where the skill's declared purpose stays what
  `secure` read before the write, so the findings that compare a skill's
  capabilities with its purpose (AST-SCOPE-001, AST-SCOPE-003) are the same
  after it. A skill where it would not stay (one with no `description`, or
  with no frontmatter) is left as it is, and the command says to add a
  `description` and run it again. So is a skill whose `description` is not
  text (a mapping or a list, for example): the command says to write it as
  text.
- The field is also written only where the frontmatter, loaded as YAML with
  the field, holds every field it held before and the new one. A skill whose
  frontmatter is laid out another way (top-level keys indented, braces around
  the mapping, a `...` line, an `installed_hash` key in quotes) is left as
  it is, so the capabilities it declares and the
  findings on them (AST-CAP-002, AST-SCOPE-001) are the same after the run.
  The command says how to lay the frontmatter out before running it again.
- A skill pinned in `.opena2a/skillguard/pins.json` keeps its pin across this
  write when the pin held before it. The run prints `Skill pins moved:` with
  the count and the file of each pin it moved, and lists them under
  `pinsMoved` in `--json`. A pin that did not hold is still reported as
  SKILL-TAMPER.
