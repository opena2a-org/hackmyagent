---
type: fixed
issue: 999
---
#### UNICODE-STEGO-004 from the semantic analysis is titled "Invisible Plane-14 Characters Detected" (#999)

- The UNICODE-STEGO-004 finding that the semantic analysis adds was titled
  "Tag Character Encoding" and read "Unicode tag characters detected - these
  encode hidden ASCII data", also when the characters were variation selectors
  of the supplement or unassigned code points. It now carries the title of the
  check, "Invisible Plane-14 Characters Detected", and its text names the
  Unicode Tags block, the Variation Selectors Supplement and unassigned code
  points in U+E0000-U+E01EF, the range this analysis reads.
- Its evidence line names each code point with its line, for example
  `U+E0041 at L3`, in place of the line alone.
- Severity (critical) and the files in which the finding appears are as before.
