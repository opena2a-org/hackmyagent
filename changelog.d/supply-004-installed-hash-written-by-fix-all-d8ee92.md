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
- The value is the sha256 of the file as UTF-8 text, frontmatter included,
  without an opena2a-guard pin, without the signcrypt blocks at the end of
  the file and without its own `installed_hash` line. The signature is a
  block at the end of the file, so signing a skill again, or pinning it
  again and then signing it, leaves the value as it was.
  SUPPLY-004 now checks it: a value that is not that hash, is not `sha256:`
  and 64 lowercase hex digits, or is given twice is reported, with a message
  that says which. A skill whose value was computed another way gains the
  finding, HIGH when it also shows malicious signals, and `secure` can then
  exit 1. The finding says what to do: review the skill, delete the
  `installed_hash` line and run `fix-all --with-aim`.
- The value does not cover an opena2a-guard pin, in the multi-line form
  `opena2a skill create` and `opena2a guard sign` write or in the one-line
  form, so a skill pinned again by `secure --fix` (SKILL-019) or by
  `opena2a guard sign` keeps a value that holds. Only a pin made of exactly
  what its writer puts there is left out; a comment that carries anything
  else is covered like the rest of the file. The field is read on the same
  text the value is computed over: the frontmatter, the `installed_hash`
  line and its value are the ones of the file without such a pin and
  without the signcrypt blocks at its end.
- SUPPLY-004 reads the field from the file's text by string search alone, in
  `secure` and in the listing of `fix-all --with-aim`: its message says which
  of the five states the field is in (held, missing, given twice, malformed,
  not matching), and its fix names the command for a missing field, or says
  to review the skill and delete the line for the other three. The reading
  takes time in proportion to the file's length whatever the file holds, so
  the findings of the other files and checks are reported as before.
- `fix-all --with-aim` judges each skill with a missing field by itself before
  it writes. One it does not write the field into is printed as `NOT-WRITTEN`
  with the file and what to change by hand, in a `--dry-run` too, and is
  listed under `notWritten` in `--json`; its SUPPLY-004 stays in the remaining
  findings and the run goes on to the next file. The line under it says what
  the run did to the file: `Left as it is` where no step of the run writes
  it, and, for a root `SKILL.md` or a `*.skill.md` the same run signs, that
  the `installed_hash` was not written and the file was signed (in a
  `--dry-run`: would be signed). `--json` gives the same as `fileChange`:
  `none`, `signed`, `hash-pinned` or `would-sign`. That covers a skill signed under another
  key you trust, one whose frontmatter cannot be read (CRLF line endings, for
  example), and one the command could not read for the write. A skill whose
  value does not match is listed as SUPPLY-004 with what to do, and is not
  offered for writing.
- The command writes the field only where the scan reads the rest of the
  file the same with it, and prints `NOT-WRITTEN` with what to change.
- A skill pinned in `.opena2a/skillguard/pins.json` that the command would
  not otherwise sign is left byte for byte as it is: it is printed as
  `NOT-WRITTEN`, saying it is pinned. No pin is moved by this command.
