---
type: fixed
issue: 918
---
#### UNICODE-STEGO-005 reports a confusable alone in its own string literal in a concatenation (#918)

- A confusable letter standing alone in a string literal that is an operand
  of `+`, such as `"pay" + "<letter>" + "al.com"`, is reported HIGH again.
  A confusable alone in a string that is not concatenated, such as the value
  of a lookup table entry, is still not reported.
