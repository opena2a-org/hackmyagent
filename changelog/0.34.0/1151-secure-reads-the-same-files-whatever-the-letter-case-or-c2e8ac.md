---
type: fixed
issue: 1151
---
#### secure reads the same files whatever the letter case or Unicode form of the target (#1151)

- `secure <directory>` on a path typed in another letter case or Unicode
  normalization than the one on disk, on a filesystem that treats them as the
  same directory, read no file and reported the score and exit code of an
  empty tree. It now walks the directory under its on-disk spelling and reads
  the same files, with the same score and exit code, as that spelling. A path
  already spelled as on disk is shown and walked as typed.
