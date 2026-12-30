---
type: added
---
#### secure --triage-notes attaches an advisory note to each finding

- `secure --triage-notes <sha256>` is a new flag, off by default. It attaches
  one note to each finding: the probability that the finding is real, the
  threshold in force for the model or `pending` when none is set, and the
  sha256 of the model file.
- The value names the model. `nanomind-triage.onnx` is read from a model
  folder on this machine (`NANOMIND_MODEL_DIR`, `models/` beside the package,
  `~/.nanomind/models`) and loaded only when its sha256 is the one given.
  Nothing is downloaded, and a model file inside the scanned directory is not
  used. When no file matches, no note is attached and a stderr line says why.
- `--json` carries the note as `triageNote` on each entry of `findings` and
  `allFindings`, and the text output prints the notes before the report. The
  other formats and `-b` do not carry it, and a stderr line says so.
- The note is advisory. The score, every severity, the verdict and the exit
  code are the same with and without the flag, and the note is in no record
  the run publishes or contributes.
