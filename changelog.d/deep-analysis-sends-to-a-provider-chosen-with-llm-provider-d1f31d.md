---
type: added
---
#### `secure --deep` and `scan-soul --deep` send to a provider you choose with `--llm-provider`, Ollama on this machine included

- Deep analysis had one provider: `api.anthropic.com`, enabled by
  `ANTHROPIC_API_KEY`. `--llm-provider <id>` (or `HMA_LLM_PROVIDER`) now
  chooses the one provider a run sends to: `anthropic` (the default; a run
  that names none behaves as before), `chat-completions` (an endpoint you
  already have, named with `--llm-base-url` and `--llm-model`, its key read
  from `HMA_LLM_API_KEY` or the variable `--llm-key-variable` names) or
  `ollama` (Ollama on this machine, `http://127.0.0.1:11434` by default).
  `HMA_LLM_BASE_URL`, `HMA_LLM_MODEL` and `HMA_LLM_KEY_VARIABLE` set the same
  as the options.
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
- When calls to the provider named with `--llm-provider` fail, the run says so
  with the cause. A file whose simulation probes all went unanswered is `NOT
  MEASURED` and is listed under `notSimulated` in `--json`; a file with some
  unanswered probes lists them as `unansweredProbes`, apart from
  `flaggedProbes`. `scan-soul --deep` says on its score line how many calls
  failed and that those controls kept the static verdict, and `--json` carries
  the same as `deepHostedTierFailed`.
