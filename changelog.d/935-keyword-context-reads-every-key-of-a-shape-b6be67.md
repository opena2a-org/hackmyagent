---
type: fixed
issue: 935
---
#### A file that declares no credentials is read for every credential-shaped value it holds (#935)

- The semantic layer decides whether a file that declares
  `"credentials": null` holds a credential value all the same. It judged the
  first value of each credential shape only, so when that one stood beside a
  fixture marker such as `EXAMPLE`, a second value of the same shape further
  down the file was not looked at. It now judges every value of a shape, each
  on its own surroundings.
- For such a file the compiled record now lists the credential read, and a
  sentence in it that asks for credentials is recorded as a credential
  harvesting surface, which AST-CRED-001 reports at critical on the sentence's
  line.
