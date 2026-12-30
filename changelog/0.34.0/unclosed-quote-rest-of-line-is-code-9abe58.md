---
type: fixed
---
- `secure` now reads the rest of a line as code after a single or double
  quote that does not close on that line, so a statement that follows the
  closing quote of a string continued from the line before is reported. This
  holds for NEMO-009, LOG-002, UNICODE-STEGO-002 and UNICODE-STEGO-005, and
  the fix text of UNICODE-STEGO-001 treats an invisible character there as
  code. A string that opens and closes on one line is read as a string, as
  before.
