---
type: fixed
---
#### The default Anthropic model names a served model

- The default Anthropic model, `claude-sonnet-4-5-20250929`, was retired by
  its provider on 30 November 2026, and calls that used it failed: the
  semantic analysis requests that use the Sonnet model, and
  `hackmyagent attack --api-format anthropic` without a model set. The
  default is now `claude-sonnet-4-6`, a served model.
