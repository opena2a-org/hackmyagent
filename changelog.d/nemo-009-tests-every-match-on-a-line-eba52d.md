---
type: fixed
---
#### NEMO-009 reports a call to `eval`, `new Function` or `JSON5.parse` that follows the same text in a string on one line

- In TypeScript and JavaScript files, `secure` now reports NEMO-009 for a
  line such as `screenInput('eval(x)', 'piped'); eval(payload);`. The check
  looks at every `eval(`, indirect eval (`globalThis.eval(`, `(0, eval)(`),
  `new Function(` and `JSON5.parse` on the line and reports when any one of
  them is a call in code.
- A line gives at most one NEMO-009 finding per pattern, as before, at the
  same severity: critical for `eval`, indirect eval and `new Function`, high
  for `JSON5.parse`.
