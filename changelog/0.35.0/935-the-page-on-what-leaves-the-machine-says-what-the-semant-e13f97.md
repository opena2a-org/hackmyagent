---
type: changed
issue: 935
---
#### The page on what leaves the machine says what the semantic layer sends the NanoMind daemon (#935)

- `docs/what-leaves-your-machine.md`, section "Requests that stay on this
  machine", now states the request the semantic layer makes to the NanoMind
  daemon on this machine: `POST http://127.0.0.1:47200/v1/infer`, carrying the
  first 4,096 characters of a file's text as written, credential values
  included, with the kind of file and without a file name or a path. The model
  reads the text as written, a sentence inside or beside a credential-shaped
  value included, and its answer, with the compiler's own rules, decides the
  intent class the scan gives the file.
- The page says when the request is made: when the two classifiers that run
  inside the tool leave a file undecided, in `secure`, `check` and the other
  scans that run the semantic layer, and in `scan-soul --deep` for the
  governance file. It says that the address is the loopback address of this
  machine, that no flag and no environment variable of `hackmyagent` changes
  it, and that a program which uses the semantic compiler as a library and
  passes another `daemonUrl` sends that text to the address it passes.
  `NANOMIND_URL` changes the analyst's address, as the page said before.
- Nothing a scan sends, shows or reports has changed. The comments of the
  redaction module now say where each function runs (on text shown to the
  user, and on text sent to a model provider), and that
  `redactSecretsForNanoMind` is called by no command and stays exported for a
  program that sends text to a model elsewhere.
- Verified by a new test, `__tests__/docs/daemon-post-page.test.ts`: it
  records the request the compiler makes at its default address and holds the
  page to the number of characters, the words "as written" and the address of
  that request.
