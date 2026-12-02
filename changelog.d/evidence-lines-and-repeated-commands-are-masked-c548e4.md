---
type: security
---
#### Evidence lines and repeated commands are masked before they are recorded

- The configuration and permission checks record a source line as evidence through one step. It masks every credential value the file declares wherever it appears on the line (the values of `env` and `headers` blocks, the value after a credential flag such as `--token`, a value assigned to a credential-named variable, a credential-shaped argument) and the password of any URL. The key, the flag and the place of each value stay on the line.
- The redaction status of those findings is derived from what the step masked.
- A command or URL a finding repeats in its message, fix or evidence has the password of any URL masked, in every output format.
- The sandbox-bypass finding names the bypass flag it found rather than repeating the whole argument.
