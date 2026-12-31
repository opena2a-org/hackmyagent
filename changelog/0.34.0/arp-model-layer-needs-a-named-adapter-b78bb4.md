---
type: changed
---
#### `hackmyagent/arp` makes no model call unless the config names an adapter

- With no `intelligence.adapter` in the config, or with `agent-proxy`, the
  model layer (L2) of the runtime engine picked its destination from the
  model key found in the environment, or a local Ollama when there was none.
  For an event it assessed it sent the agent's name, description and declared
  capabilities, and the event's source, category, severity, description and
  up to 500 characters of its data (for a prompt, MCP or A2A event, up to 300
  characters of the matched text in place of the data).
  `AgentRuntimeProtection` and the ARP command line's `start` and `proxy` now
  allow that layer no call for such a config.
- To use the model layer, name where it runs: `intelligence.adapter` set to
  `anthropic`, `openai` or `ollama`. A config that already names one of them
  behaves as before.
- `start` prints `Intelligence: L0+L1 (L2: no call allowed, no adapter named)`
  for a config that names none, and the help says that L2 makes no call unless
  the config names `intelligence.adapter`.
- Unchanged: the rules (L0), the statistical layer (L1), the runtime twin,
  `intelligence.enabled`, and every other export of `hackmyagent/arp`,
  `IntelligenceCoordinator` and `defaultConfig` among them.
