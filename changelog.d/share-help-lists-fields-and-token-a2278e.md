---
type: changed
---
#### The `--contribute` help and the sharing tip list each field of a shared scan and say when the contributor token is sent

- `secure --help`, `scan-soul --help` and `detect --help` described `--contribute` as sharing "the counts, score and verdict of this scan". Each row now lists what that command sends: the tool version, the scan time, the counts, the score, the verdict and the duration, and for `secure` also the exit code, the score before clamping and, for each suppressed or out-of-scope check, its id, name, category, severity, count and the kind of flag or ignore entry that set it aside. Each row says that no folder or project name is sent.
- Each row and the tip now name the contributor token: it is made on this machine and sent when the contribution setting is on. With `--contribute` alone, a fixed word is sent in its place.
- What is sent has not changed, only the text that describes it.
