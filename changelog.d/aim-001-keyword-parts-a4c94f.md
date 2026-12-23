---
type: changed
---
- AIM-001 (no agent identity declaration) reads each `package.json` keyword
  by its parts. A keyword, trimmed and lower-cased, is split at hyphens,
  underscores, dots, slashes and spaces, and the package is taken as an agent
  project when one part is exactly `agent`, `agents`, `agentic` or `a2a`. So
  `agents`, `ai-agent`, `ai-agents`, `agentic`, `multi-agent`, `llm-agent`,
  `agent-framework` and `a2a-protocol` now raise the finding, as the bare
  `agent` and `a2a` already did. An `agent` part inside the name of an HTTP
  connection agent is read as that network sense of the word. This changes
  what a security check reports: a package that carries one of these keywords
  and has no identity file gets a medium AIM-001 finding it did not get
  under the exact-match rule that this release's other AIM-001 entry
  describes. An `agentCard` or `a2a` field still marks an agent project, and
  an identity file still settles the check, as before.
