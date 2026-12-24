---
type: fixed
issue: 918
---
#### `secure --deep` prints the cause of a `SEM-LLM-NOT-ANALYZED` record in the text report, in fixed words (#918)

- The text report's card for a `SEM-LLM-NOT-ANALYZED` record showed the
  title, the file and the fix, and gave no cause: the cause was only in the
  `--json` message. The card now also prints the cause under the file, for
  example "This file was not analyzed: the provider's rate limit was reached
  (HTTP 429)". The card of "Deep analysis did not run" prints its cause and
  how many files were not analyzed. `--json` carries the sentence the card
  prints as `guidance` beside `message`.
- The cause was the text of the error underneath, at any length: the
  provider's error message, a parse error quoting the reply, or a header
  error quoting the value of `ANTHROPIC_API_KEY`. A failed call to the
  provider is now one of a fixed set of phrases, which name only the HTTP
  status, an error type the provider documents and a connection error code.
  Any other error text is put on one line and cut at 200 characters. The
  progress line on stderr prints the same cause. The record, its severity and
  the exit code are unchanged.
