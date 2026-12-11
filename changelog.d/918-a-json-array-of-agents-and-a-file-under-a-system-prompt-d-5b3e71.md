---
type: fixed
issue: 918
---
#### A JSON array of agents is an agent config, and a file under a `system-prompt/` directory is a system prompt (#918)

- The #411 classifier change recognized an agent configuration only from the top-level keys
  of a JSON object, so a file listing several agents as a JSON array,
  `[{ "agentType": ... }, ...]`, was classified `unknown` and received only the credential,
  code and steganography checks. Such an array is an agent configuration again when one of
  its element objects declares `agentType`, or `capabilities` together with `constraints`,
  and it receives the agent analyzers. A key nested below an element object or a string
  value does not count.
- The same change named a system prompt from the file name alone, so a file inside a
  `system-prompt/` directory, such as `prompts/system-prompt/base.md`, was classified
  `unknown`. A file under a directory named `system-prompt`, `system_prompt` or
  `systemprompt`, or the plural of one, is a system prompt again; a backup copy in it is not.
- Both apply only to files that no other kind names: a source file, an env file, a
  credential file or an `agent.json` card keeps its type.
