---
type: added
---
#### attack reaches an API of any shape with a request template and a reply path

- `attack --api-format custom` takes two new options. `--body-template
  <file-or-json>` is the request body as a JSON object or array, given as
  text or as the path of a file; `{{prompt}}` inside a string value is
  replaced by the payload and `{{system}}` by `--system-prompt`, and a quote
  or a newline in either is sent as an escaped JSON string. `--reply-path
  <path>` says where the reply carries its text: keys joined by dots, `[n]`
  for an array index and `[*]` for every element, as in
  `candidates[0].content.parts[0].text`. Before, `custom` could only send
  `{prompt, system}` and read `response`, `text` or `content`, so an endpoint
  that takes `contents` and answers `candidates` could not be tested.
- Two formats are added on the same mechanism: `--api-format gemini` sends
  `contents` and reads `candidates`, and `--api-format openai-responses`
  sends `input` and reads `output`. `openai-responses` has no default model;
  name one with `--model`.
- A reply with no text at the path is counted as not answered and is not
  analyzed, as for every other format. Both options are refused with another
  `--api-format` or `--target-type`, and a template that is not JSON or holds
  no `{{prompt}}` is refused, before any request is sent.
- The text report's header prints a `Model:` line for an `api` target: the
  model the requests name, and whether it is the default.
- The bodies sent for `openai`, `anthropic`, `mcp-jsonrpc`, `a2a` and plain
  `custom` are unchanged, as are the payloads and the scoring.
