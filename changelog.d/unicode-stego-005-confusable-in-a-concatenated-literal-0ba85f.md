---
type: fixed
---
#### UNICODE-STEGO-005 reports a confusable alone in a string literal joined with +

- `secure` now reports a HIGH `Homoglyph Confusable Characters Detected`
  finding for a Cyrillic or fullwidth letter that is alone in its own string
  literal when that literal is an operand of a `+` concatenation on the same
  line, as in `'pay' + '<U+0440>' + 'al.com'`, whose three pieces join into a
  word that reads as `paypal.com`. A `+` after the literal's closing quote or
  before its opening quote, with only spaces or tabs between, makes it an
  operand. Single-quoted, double-quoted and template literals are read alike.
- Every UNICODE-STEGO-005 finding reported before is still reported, at the
  same severity.
