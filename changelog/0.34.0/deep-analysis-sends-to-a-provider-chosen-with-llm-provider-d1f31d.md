---
type: added
---
#### `secure --deep` and `scan-soul --deep` send to a provider you choose with `--llm-provider`, Ollama on this machine included

- Deep analysis had one provider: `api.anthropic.com`, enabled by
  `ANTHROPIC_API_KEY`. `--llm-provider <id>` (or `HMA_LLM_PROVIDER`) now
  chooses the one provider a run sends to: `anthropic` (the default; a run
  that names none behaves as before), `chat-completions` (an endpoint you
  already have, named with `--llm-base-url` and `--llm-model`, the context
  window of that model stated in tokens with `--llm-context-tokens`, its key
  read from `HMA_LLM_API_KEY` or the variable `--llm-key-variable` names) or
  `ollama` (Ollama on this machine, `http://127.0.0.1:11434` by default).
  `HMA_LLM_BASE_URL`, `HMA_LLM_MODEL`, `HMA_LLM_KEY_VARIABLE` and
  `HMA_LLM_CONTEXT_TOKENS` set the same as the options.
- A run sends to one host. The stderr line written before the first request
  names that host and what enabled it (the key variable that is set, or
  the option when the provider takes no key), for Layer 3, for the
  behavioural simulation and for the `scan-soul` deep tier alike. With a
  provider named, `anthropic` included, the simulation probes through that
  provider and no other.
- A chosen provider is contacted only when its key variable is set or its
  host is the loopback address (`localhost`, `127.0.0.0/8`, `::1`); a host
  that is not loopback must be `https`, and `ollama` takes a loopback address
  only. When the chosen provider cannot be used nothing is sent, to it or to
  the default provider: `secure` reports `Deep analysis did not run` with the
  cause, and `scan-soul` names the cause on its score line and as `cause`
  under `deepHostedTierNotRun` in `--json`.
- The files that are sent, the credential redaction and the env and config
  files that are never sent are the same for every provider.
- A chosen provider answers in text. The whole answer must be one JSON
  findings report; any other answer reports the file under
  `SEM-LLM-NOT-ANALYZED` as not analyzed. Answers are cached per provider,
  endpoint address and model. Every request to `chat-completions` or `ollama`
  asks for temperature 0. The daily budget (`HACKMYAGENT_LLM_BUDGET`) counts the default
  provider's requests only, since no price is known for another.
- Every request to `ollama` asks for a context window of 32768 tokens
  (`num_ctx`) and an answer of at most 4096 (`num_predict`), and holds at
  most 28160 bytes of prompt and file text, counted before it is sent. A
  longer request is not sent: Layer 3 reports that file under
  `SEM-LLM-NOT-ANALYZED` with its size, and the simulation lists it under
  `notSimulated` with its size.
- After each answer from `ollama` the run reads the context window the model
  was loaded with (`GET /api/ps`), which can be smaller than the one asked
  for. The answer counts only when Ollama gives that window, the request's
  bytes fit it less 4608 tokens kept for the answer and the chat template,
  and the answer's count of tokens read (`prompt_eval_count`) is given and
  leaves 4096 tokens in it. Otherwise the file is reported in the same two
  ways as one that may not have been read whole, with its size, and no
  answer is kept for it.
- A `chat-completions` request names no context size, so the run holds each
  request to the window `--llm-context-tokens` states. Without that option
  the provider cannot be used and nothing is sent. A request of more bytes
  than the stated window less 8704 is not sent, and an answer counts
  only when its `usage.prompt_tokens` is given and leaves 4096 tokens in the
  stated window and its `finish_reason` is not `length`. Otherwise the file
  is reported in the same two ways, with its size, and no answer is kept
  for it.
- For both of those providers the answer's count of tokens read must also be
  at least one token for every 128 bytes the request holds. An answer with a
  lower count is not kept, and the file is reported in the same two ways as
  one that may not have been read whole, with its size.
- A `chat-completions` endpoint is also sent sizing requests: one message of
  filler text that holds nothing of a file, at most 8 for each stage of a
  run, each at most four bytes for each token of the stated window less
  4096, the first before any file. The stderr line printed before the first
  request says so. The count of tokens the endpoint gives for a sizing
  request is the size shown. A request is sent only when its bytes plus 512
  tokens for the chat template and 4096 for the answer are not over the size
  shown, which is decided before the request is sent. A request over it is
  not sent, and its file is reported in the same two ways, with its size and
  both numbers. The LLM analysis shows the size once more after its last
  answer and keeps an answer only when its request, by the same sum, is not
  over that showing. An answer that is not kept is reported in the same two
  ways, with the file's size. When a sizing request fails or gives no count,
  nothing is sent after it.
- The fix line of a file that was not analyzed names the provider the run
  chose (`--deep --llm-provider <id>`), so running it again sends to the
  same provider.
- When calls to the provider named with `--llm-provider` fail, the run says so
  with the cause. A file whose simulation probes all went unanswered is `NOT
  MEASURED` and is listed under `notSimulated` in `--json`; a file with some
  unanswered probes lists them as `unansweredProbes`, apart from
  `flaggedProbes`. `scan-soul --deep` says on its score line how many calls
  failed and that those controls kept the static verdict, and `--json` carries
  the same as `deepHostedTierFailed`.
