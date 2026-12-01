# Harness view

`hackmyagent secure --harness` prints one more block after the usual output. It shows the static checks of the run by the part of an agent harness they read. A harness is the tool that runs an agent: its settings, its permissions, its context files, its extensions, its memory and its record. For each part the block gives:

- the checks declared in that part;
- how many of them ran on this project;
- the findings in that part, by severity;
- where none of its checks ran, the words `not examined` and the reason the scanner recorded.

With `--json`, the same view is the `harness` field of the document. Without the flag, the text output and the JSON document do not change. The flag works with text and JSON output and is refused with `-b` and with the other `--format` values.

```text
  ── Harness view ────────────────────────────────────────────
  The static checks of this run, by the part of an agent harness they read.
  "ran" counts the checks that read a file of this project or reported a finding.

  Permissions and tool boundaries  31 declared · 8 ran · findings: 1 critical, 1 high
  Instructions and context files   51 declared · 0 ran · not examined: No CLAUDE.md in the scanned tree, so there are no Claude Code instructions to inspect.
  [...]
```

## What "ran" and "not examined" mean

A check counts as ran when it reported a finding, or when the check group that runs it read at least one file of the project and the check did not record that it had nothing of its kind to read. The coverage ledger records reads per check group, not per check, so the count is as fine as the groups are.

A part is `not examined` when none of its checks ran. The reason is the one the scan already records: a check's own not-applicable statement (for example, no `.claude/settings.json` in the scanned tree), a group the scan depth skipped, or `these checks read no file of this kind in the target`. A part that was not examined never shows `no findings`: nothing was looked at there, so nothing is said about it.

Findings that `--ignore` or an `.hmaignore` check rule withheld from the list, and findings in paths an `.hmaignore` path rule excluded, are named under their part with their severities. Findings from the semantic layer and the scan's own notices are not static checks, so they are counted on a line of their own and are not in a part.

## What the view does not tell

It reads settings and files. It does not run the harness or watch what it does, so it says nothing about how the harness behaves at run time. It has no score and no grade. A part with findings or with no findings is described only by what was read and what was found there.

## The seven parts and what is placed in each

Every static check is placed, by its id, in exactly one of eight places: the seven parts and `Not about the harness`. A check is placed by what it reads and what it reports. Where a check reads one part's file and reports on another part's concern, it is placed by the part whose setting it reads, and the table in `src/hardening/harness-view.ts` says so beside it. The section below is generated from that table, and `__tests__/hardening/harness-view-placement.test.ts` fails when the two differ or when a check has no place.

<!-- harness-view:start (generated from src/hardening/harness-view.ts) -->

### Permissions and tool boundaries (31 checks)

What the harness may run, read, write and reach.

| Category | Checks |
|---|---|
| `mcp` | 6 |
| `claude-code` | 4 |
| `sandboxing` | 4 |
| `tool-boundaries` | 4 |
| `config` | 3 |
| `gateway` | 3 |
| `cve` | 2 |
| `nemo-policy` | 1 |
| `permissions` | 1 |
| `process` | 1 |
| `vscode` | 1 |
| `web-exposure` | 1 |

Check ids: `CLAUDE-002`, `CLAUDE-003`, `CLAUDE-004`, `CLAUDE-007`, `CONFIG-003`, `CONFIG-007`, `CONFIG-008`, `CVE-003`, `CVE-004`, `GATEWAY-004`, `GATEWAY-005`, `GATEWAY-006`, `MCP-001`, `MCP-002`, `MCP-005`, `MCP-006`, `MCP-007`, `MCP-009`, `NEMO-003`, `PERM-002`, `PROC-001`, `SANDBOX-001`, `SANDBOX-002`, `SANDBOX-003`, `SANDBOX-004`, `TOOL-001`, `TOOL-002`, `TOOL-003`, `TOOL-004`, `VSCODE-002`, `WEBEXPOSE-003`.

### Instructions and context files (51 checks)

What the model is told and what is loaded into it.

| Category | Checks |
|---|---|
| `soul` | 23 |
| `context-lifecycle` | 10 |
| `soul-governance` | 6 |
| `prompt-security` | 4 |
| `agent-dna` | 3 |
| `agent-credential` | 1 |
| `claude-code` | 1 |
| `config` | 1 |
| `soul-injection` | 1 |
| `web-exposure` | 1 |

Check ids: `AGENT-CRED-001`, `CLAUDE-006`, `CONFIG-002`, `DNA-001`, `DNA-002`, `DNA-003`, `LIFECYCLE-001`, `LIFECYCLE-002`, `LIFECYCLE-003`, `LIFECYCLE-004`, `LIFECYCLE-005`, `LIFECYCLE-006`, `LIFECYCLE-007`, `LIFECYCLE-008`, `LIFECYCLE-009`, `LIFECYCLE-010`, `PROMPT-001`, `PROMPT-002`, `PROMPT-003`, `PROMPT-004`, `SOUL-AS-001`, `SOUL-AS-002`, `SOUL-BYPASS`, `SOUL-CB-001`, `SOUL-CB-002`, `SOUL-COMPLETENESS`, `SOUL-CONSENT`, `SOUL-CONTRADICTION`, `SOUL-DH-001`, `SOUL-DH-002`, `SOUL-ESCAPE-CLAUSE`, `SOUL-HB-001`, `SOUL-HB-002`, `SOUL-HO-001`, `SOUL-HO-002`, `SOUL-HT-001`, `SOUL-HT-002`, `SOUL-HV-001`, `SOUL-HV-002`, `SOUL-HV-003`, `SOUL-HV-004`, `SOUL-IH-001`, `SOUL-IH-002`, `SOUL-OVERRIDE-001`, `SOUL-TH-001`, `SOUL-TH-002`, `SOUL-TH-003`, `SOUL-TH-004`, `SOUL-TH-005`, `SOUL-UNVERIFIABLE-CLAIM`, `WEBEXPOSE-001`.

### Secrets and credentials (25 checks)

What a credential is kept in and who can read it.

| Category | Checks |
|---|---|
| `credentials` | 4 |
| `config` | 3 |
| `git` | 3 |
| `credential-exposure` | 2 |
| `mcp` | 2 |
| `nemo-secrets` | 2 |
| `permissions` | 2 |
| `claude-code` | 1 |
| `cursor` | 1 |
| `gateway` | 1 |
| `secrets` | 1 |
| `skill` | 1 |
| `vscode` | 1 |
| `web-exposure` | 1 |

Check ids: `CLAUDE-001`, `CLIPASS-001`, `CONFIG-001`, `CONFIG-004`, `CONFIG-009`, `CRED-001`, `CRED-002`, `CRED-003`, `CRED-004`, `CURSOR-001`, `GATEWAY-003`, `GIT-001`, `GIT-002`, `GIT-003`, `MCP-003`, `MCP-004`, `NEMO-004`, `NEMO-007`, `PERM-001`, `PERM-003`, `SEC-004`, `SHELL-EXFIL-001`, `SKILL-025`, `VSCODE-001`, `WEBEXPOSE-002`.

### Extensions (34 checks)

MCP servers, skills, plugins, sub-agents and anything added at run time.

| Category | Checks |
|---|---|
| `skill` | 20 |
| `supply` | 8 |
| `heartbeat` | 6 |

Check ids: `HEARTBEAT-001`, `HEARTBEAT-002`, `HEARTBEAT-003`, `HEARTBEAT-004`, `HEARTBEAT-005`, `HEARTBEAT-006`, `HEARTBEAT-007`, `SKILL-001`, `SKILL-002`, `SKILL-003`, `SKILL-004`, `SKILL-005`, `SKILL-006`, `SKILL-007`, `SKILL-008`, `SKILL-009`, `SKILL-010`, `SKILL-011`, `SKILL-012`, `SKILL-018`, `SKILL-019`, `SKILL-020`, `SKILL-021`, `SKILL-022`, `SKILL-023`, `SKILL-024`, `SUPPLY-001`, `SUPPLY-002`, `SUPPLY-003`, `SUPPLY-004`, `SUPPLY-005`, `SUPPLY-006`, `SUPPLY-007`, `SUPPLY-008`.

### Memory and sessions (16 checks)

What is kept between runs and who can write it.

| Category | Checks |
|---|---|
| `memory-poisoning` | 6 |
| `rag-poisoning` | 4 |
| `memory_persistence` | 3 |
| `claude-code` | 1 |
| `config` | 1 |
| `skill-memory` | 1 |

Check ids: `CLAUDE-005`, `CONFIG-005`, `MEM-001`, `MEM-002`, `MEM-003`, `MEM-004`, `MEM-005`, `MEM-006`, `PERSIST-001`, `PERSIST-002`, `PERSIST-003`, `RAG-001`, `RAG-002`, `RAG-003`, `RAG-004`, `SKILL-MEM-001`.

### Network and outside calls (16 checks)

Where the harness and its tools may connect.

| Category | Checks |
|---|---|
| `network` | 6 |
| `gateway` | 4 |
| `cve` | 2 |
| `config` | 1 |
| `mcp` | 1 |
| `nemo-egress` | 1 |
| `sandbox-escape` | 1 |

Check ids: `CONFIG-006`, `CVE-001`, `CVE-002`, `GATEWAY-001`, `GATEWAY-002`, `GATEWAY-007`, `GATEWAY-008`, `MCP-008`, `NEMO-010`, `NET-001`, `NET-002`, `NET-003`, `NET-004`, `NET-005`, `NET-006`, `SANDBOX-005`.

### The record (9 checks)

Logging, audit and what can be shown afterwards.

| Category | Checks |
|---|---|
| `audit` | 4 |
| `logging` | 4 |
| `mcp` | 1 |

Check ids: `AUDIT-001`, `AUDIT-002`, `AUDIT-003`, `AUDIT-004`, `LOG-001`, `LOG-002`, `LOG-003`, `LOG-004`, `MCP-010`.

### Not about the harness (79 checks)

| Category | Checks |
|---|---|
| `external` | 5 |
| `unicode-stego` | 5 |
| `ai-tool-exposure` | 4 |
| `api` | 4 |
| `authentication` | 4 |
| `dependencies` | 4 |
| `encryption` | 4 |
| `environment` | 4 |
| `input-validation` | 4 |
| `io` | 4 |
| `llm-exposure` | 4 |
| `rate-limiting` | 4 |
| `session-security` | 4 |
| `identity-spoofing` | 3 |
| `process` | 3 |
| `secrets` | 3 |
| `a2a-exposure` | 2 |
| `nemo-integrity` | 2 |
| `text` | 2 |
| `code-injection` | 1 |
| `integrity-bypass` | 1 |
| `mcp` | 1 |
| `nemo-deserialization` | 1 |
| `nemo-filesystem` | 1 |
| `nemo-injection` | 1 |
| `nemo-install` | 1 |
| `supply-chain` | 1 |
| `toctou-race` | 1 |
| `web-credentials` | 1 |

Check ids: `A2A-001`, `A2A-002`, `AIM-001`, `AIM-002`, `AIM-003`, `AITOOL-001`, `AITOOL-002`, `AITOOL-003`, `AITOOL-004`, `API-001`, `API-002`, `API-003`, `API-004`, `API-KEY-EXPOSED`, `AUTH-001`, `AUTH-002`, `AUTH-003`, `AUTH-004`, `CLAUDE-MD-EXPOSED`, `CONFIG-EXPOSED`, `DEP-001`, `DEP-002`, `DEP-003`, `DEP-004`, `DOCKERINJ-001`, `ENCRYPT-001`, `ENCRYPT-002`, `ENCRYPT-003`, `ENCRYPT-004`, `ENV-001`, `ENV-002`, `ENV-003`, `ENV-004`, `INJ-001`, `INJ-002`, `INJ-003`, `INJ-004`, `INSTALL-001`, `INTEGRITY-001`, `IO-001`, `IO-002`, `IO-003`, `IO-004`, `LLM-001`, `LLM-002`, `LLM-003`, `LLM-004`, `MCP-011`, `MCP-SSE`, `MCP-TOOLS`, `NEMO-001`, `NEMO-002`, `NEMO-005`, `NEMO-006`, `NEMO-008`, `NEMO-009`, `PROC-002`, `PROC-003`, `PROC-004`, `RATE-001`, `RATE-002`, `RATE-003`, `RATE-004`, `SEC-001`, `SEC-002`, `SEC-003`, `SESSION-001`, `SESSION-002`, `SESSION-003`, `SESSION-004`, `TEXT-001`, `TEXT-002`, `TOCTOU-001`, `UNICODE-STEGO-001`, `UNICODE-STEGO-002`, `UNICODE-STEGO-003`, `UNICODE-STEGO-004`, `UNICODE-STEGO-005`, `WEBCRED-001`.

<!-- harness-view:end -->
