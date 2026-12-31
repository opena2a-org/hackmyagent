---
type: fixed
issue: 546
---
#### A per-check file cap that drops files is now reported (#546)

- Twelve checks read only the first 20, 30, 50 or 100 files of their kind
  (MEM-005, MEM-006, the RAG checks, SKILL-MEM-001, INSTALL-001,
  SHELL-EXFIL-001, CLIPASS-001, INTEGRITY-001, TOCTOU-001, DOCKERINJ-001,
  SANDBOX-005 and SOUL-OVERRIDE-001). When a tree held more, the rest were
  not read and nothing said so. Each cap that drops a file now records a
  truncation in `coverage.truncations`, with the cap and the number of files
  not read. `secure` counts the categories those checks cover as
  `partial (file cap)` on its coverage line instead of examined, and a clean
  result over such a tree no longer reads as a clean result for the whole
  target.
