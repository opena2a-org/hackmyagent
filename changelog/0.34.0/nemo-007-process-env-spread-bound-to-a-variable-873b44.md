---
type: fixed
---
#### NEMO-007 reports a process.env spread bound to a variable and passed as env

- NEMO-007 (Full process.env passthrough to subprocess) reported a spread of
  `process.env` only when it was written inside the `env: { }` option itself.
  A spread bound to a variable first, such as `const env = { ...process.env }`
  or `const childEnv = { ...process.env, ...extra }`, and then passed as
  `{ env }` or `env: childEnv` in the same file now gets the same high finding,
  on the line that passes it. `hackmyagent explain NEMO-007` describes both
  forms.
