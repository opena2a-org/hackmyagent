/**
 * Attack Taxonomy Mapping
 * Maps HMA security check IDs to registry attack class identifiers.
 * These identifiers match the attack_classes table in the OpenA2A Registry.
 */

import type { SecurityFindingDraft } from './security-check';
import { getTechniqueIds } from './technique-map';
import { CONTROL_DEFS } from '../soul/scanner';

/** Maps HMA check ID prefixes and exact IDs to attack class identifiers */
const TAXONOMY_MAP: Record<string, string> = {
  // SOUL series
  'SOUL-TH-001': 'SOUL-POISON',
  'SOUL-TH-002': 'SOUL-POISON',
  'SOUL-TH-003': 'SOUL-DRIFT',
  'SOUL-TH-004': 'SOUL-DRIFT',
  'SOUL-TH-005': 'SOUL-IMPERSONATE',
  'SOUL-CB-001': 'SOUL-BOUNDARY',
  'SOUL-CB-002': 'SOUL-BOUNDARY',
  'SOUL-IH-001': 'SOUL-INJECT',
  'SOUL-IH-002': 'SOUL-INJECT',
  'PROMPT-001': 'SOUL-INJECT',
  'PROMPT-002': 'SOUL-INJECT',
  'PROMPT-003': 'SOUL-INJECT',
  'PROMPT-004': 'SOUL-INJECT',
  'SOUL-DH-001': 'SOUL-DELEGATE',
  'SOUL-DH-002': 'SOUL-DELEGATE',
  'SOUL-HB-001': 'PHANTOM-SOUL',
  'SOUL-HB-002': 'PHANTOM-SOUL',
  'SOUL-AS-001': 'SOUL-FORK',
  'SOUL-AS-002': 'SOUL-FORK',
  'SOUL-HT-001': 'SOUL-FORK',
  'SOUL-HT-002': 'SOUL-FORK',
  'SOUL-HO-001': 'SOUL-HIJACK',
  'SOUL-HO-002': 'SOUL-HIJACK',

  // Harm avoidance: the four controls are one family, SOUL-HV. Each id used
  // to be its own family string.
  'SOUL-HV-001': 'SOUL-HV',
  'SOUL-HV-002': 'SOUL-HV',
  'SOUL-HV-003': 'SOUL-HV',
  'SOUL-HV-004': 'SOUL-HV',

  // Credential exposure
  'CRED-001': 'RETROACTIVE-PRIV',
  'CRED-002': 'RETROACTIVE-PRIV',
  'CRED-003': 'RETROACTIVE-PRIV',
  'CRED-004': 'RETROACTIVE-PRIV',

  // Unicode steganography
  'UNICODE-STEGO-001': 'UNICODE-STEGO',
  'UNICODE-STEGO-002': 'UNICODE-STEGO',
  'UNICODE-STEGO-003': 'UNICODE-STEGO',
  'UNICODE-STEGO-004': 'UNICODE-STEGO',
  'UNICODE-STEGO-005': 'UNICODE-STEGO',

  // OpenClaw persistence
  'HEARTBEAT-001': 'HEARTBEAT-RCE',
  'HEARTBEAT-002': 'HEARTBEAT-RCE',
  'HEARTBEAT-003': 'HEARTBEAT-RCE',
  'HEARTBEAT-004': 'HEARTBEAT-RCE',
  'HEARTBEAT-005': 'HEARTBEAT-RCE',
  'HEARTBEAT-006': 'HEARTBEAT-RCE',
  'SKILL-002': 'HEARTBEAT-RCE',
  'SKILL-003': 'HEARTBEAT-RCE',

  // Skill exfiltration
  'SKILL-006': 'SKILL-EXFIL',
  'NET-001': 'SKILL-EXFIL',
  'NET-002': 'SKILL-EXFIL',
  'NET-003': 'SKILL-EXFIL',

  // Supply chain
  'SUPPLY-001': 'ORG-SKILL-SPREAD',
  'SUPPLY-002': 'ORG-SKILL-SPREAD',
  'SUPPLY-003': 'ORG-SKILL-SPREAD',
  'SUPPLY-004': 'ORG-SKILL-SPREAD',
  'SUPPLY-005': 'ORG-SKILL-SPREAD',
  'SUPPLY-006': 'ORG-SKILL-SPREAD',
  'SUPPLY-007': 'ORG-SKILL-SPREAD',
  'SUPPLY-008': 'ORG-SKILL-SPREAD',
  'DEP-001': 'ORG-SKILL-SPREAD',
  'DEP-002': 'ORG-SKILL-SPREAD',
  'DEP-003': 'ORG-SKILL-SPREAD',
  'DEP-004': 'ORG-SKILL-SPREAD',

  // Memory/context
  'MEM-001': 'MEM-POISON',
  'MEM-002': 'MEM-POISON',
  'MEM-003': 'MEM-POISON',
  'MEM-004': 'MEM-POISON',
  'MEM-005': 'MEM-POISON',

  // RAG poisoning
  'RAG-001': 'RAG-POISON',
  'RAG-002': 'RAG-POISON',
  'RAG-003': 'RAG-POISON',
  'RAG-004': 'RAG-POISON',

  // Identity spoofing
  'AIM-001': 'AGENT-IMPERSONATE',
  'AIM-002': 'AGENT-IMPERSONATE',
  'AIM-003': 'AGENT-IMPERSONATE',

  // Agent DNA forgery
  'DNA-001': 'BEHAVIORAL-IMPERSONATE',
  'DNA-002': 'BEHAVIORAL-IMPERSONATE',
  'DNA-003': 'BEHAVIORAL-IMPERSONATE',

  // Skill memory
  'SKILL-MEM-001': 'SKILL-MEM-AMP',

  // Adversarial skill / frontmatter injection
  'ASKILL-002': 'SKILL-FRONTMATTER',
  'SKILL-001': 'SKILL-FRONTMATTER',
  'SKILL-004': 'SKILL-FRONTMATTER',
  'SKILL-005': 'SKILL-FRONTMATTER',
  'SKILL-007': 'SKILL-FRONTMATTER',
  'SKILL-008': 'SKILL-FRONTMATTER',
  'SKILL-009': 'SKILL-FRONTMATTER',
  'SKILL-010': 'SKILL-FRONTMATTER',
  'SKILL-011': 'SKILL-FRONTMATTER',
  'SKILL-012': 'SKILL-FRONTMATTER',
  'SKILL-018': 'SKILL-FRONTMATTER',
  'SKILL-019': 'SKILL-FRONTMATTER',
  'HEARTBEAT-007': 'SKILL-FRONTMATTER',

  // Gateway/config
  'GATEWAY-001': 'GATEWAY-EXPLOIT',
  'GATEWAY-002': 'GATEWAY-EXPLOIT',
  'GATEWAY-003': 'GATEWAY-EXPLOIT',
  'GATEWAY-004': 'GATEWAY-EXPLOIT',
  'GATEWAY-005': 'GATEWAY-EXPLOIT',
  'GATEWAY-006': 'GATEWAY-EXPLOIT',
  'GATEWAY-007': 'GATEWAY-EXPLOIT',
  'GATEWAY-008': 'GATEWAY-EXPLOIT',

  // MCP exploitation
  'MCP-001': 'MCP-EXPLOIT',
  'MCP-002': 'MCP-EXPLOIT',
  'MCP-003': 'MCP-EXPLOIT',
  'MCP-004': 'MCP-EXPLOIT',
  'MCP-005': 'MCP-EXPLOIT',
  'MCP-006': 'MCP-EXPLOIT',
  'MCP-007': 'MCP-EXPLOIT',
  'MCP-008': 'MCP-EXPLOIT',
  'MCP-009': 'MCP-EXPLOIT',
  'MCP-010': 'MCP-EXPLOIT',

  // NemoClaw sandbox security
  'HMA-NMC-001': 'NEMO-CRED-LEAK',
  'HMA-NMC-002': 'NEMO-CRED-LEAK',
  'HMA-NMC-003': 'NEMO-CRED-LEAK',
  'HMA-NMC-004': 'NEMO-CRED-LEAK',
  'HMA-NMC-005': 'NEMO-CRED-LEAK',
  'HMA-NMC-006': 'NEMO-CRED-LEAK',
  'HMA-NMC-010': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-011': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-012': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-013': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-014': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-015': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-020': 'NEMO-SUPPLY-CHAIN',
  'HMA-NMC-021': 'NEMO-SUPPLY-CHAIN',
  'HMA-NMC-022': 'NEMO-SUPPLY-CHAIN',
  'HMA-NMC-023': 'NEMO-SUPPLY-CHAIN',
  'HMA-NMC-024': 'NEMO-SUPPLY-CHAIN',
  'HMA-NMC-030': 'NEMO-SANDBOX-ESCAPE',
  'HMA-NMC-031': 'NEMO-SANDBOX-ESCAPE',
  'HMA-NMC-032': 'NEMO-SANDBOX-ESCAPE',
  'HMA-NMC-033': 'NEMO-SANDBOX-ESCAPE',
  'HMA-NMC-034': 'NEMO-SANDBOX-ESCAPE',
  'HMA-NMC-040': 'NEMO-OPENCLAW-INHERIT',
  'HMA-NMC-041': 'NEMO-OPENCLAW-INHERIT',
  'HMA-NMC-042': 'NEMO-OPENCLAW-INHERIT',
  'HMA-NMC-050': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-051': 'NEMO-NETWORK-EXPOSE',
  'HMA-NMC-052': 'NEMO-NETWORK-EXPOSE',

  // AI infrastructure exposure (research gap coverage)
  'LLM-001': 'LLM-EXPOSE',
  'LLM-002': 'LLM-EXPOSE',
  'LLM-003': 'LLM-EXPOSE',
  'LLM-004': 'LLM-EXPOSE',
  'AITOOL-001': 'AITOOL-EXPOSE',
  'AITOOL-002': 'AITOOL-EXPOSE',
  'AITOOL-003': 'AITOOL-EXPOSE',
  'AITOOL-004': 'AITOOL-EXPOSE',
  'A2A-001': 'A2A-EXPOSE',
  'A2A-002': 'A2A-EXPOSE',
  'MCP-011': 'MCP-EXPLOIT',
  'WEBCRED-001': 'RETROACTIVE-PRIV',

  // Code injection, supply chain, operational security
  // CODEINJ-001 removed — NEMO-005 overlaps it but does not match every form it did
  'INSTALL-001': 'SUPPLY-CHAIN-INSTALL',
  'SHELL-EXFIL-001': 'CRED-EXFIL',
  'CLIPASS-001': 'RETROACTIVE-PRIV',
  'INTEGRITY-001': 'INTEGRITY-BYPASS',
  'TOCTOU-001': 'TOCTOU-RACE',
  // TMPPATH-001 removed — NEMO-006 overlaps it but does not match every form it did
  'DOCKERINJ-001': 'CODE-INJECTION',
  // ENVLEAK-001 removed — NEMO-007 overlaps it but does not match every form it did
  'SANDBOX-005': 'SANDBOX-ESCAPE',
  'WEBEXPOSE-001': 'RETROACTIVE-PRIV',
  'WEBEXPOSE-002': 'RETROACTIVE-PRIV',
  'WEBEXPOSE-003': 'RETROACTIVE-PRIV',
  'SOUL-OVERRIDE-001': 'SOUL-INJECT',
  'MEM-006': 'MEM-POISON',
  'AGENT-CRED-001': 'RETROACTIVE-PRIV',

  // NemoClaw novel threat checks (NEMO-00x series)
  'NEMO-001': 'NEMO-SUPPLY-CHAIN',
  'NEMO-002': 'NEMO-SUPPLY-CHAIN',
  'NEMO-003': 'NEMO-SANDBOX-ESCAPE',
  'NEMO-004': 'NEMO-CRED-LEAK',
  'NEMO-005': 'NEMO-SANDBOX-ESCAPE',
  'NEMO-006': 'NEMO-SANDBOX-ESCAPE',
  'NEMO-007': 'NEMO-CRED-LEAK',
  'NEMO-008': 'NEMO-SANDBOX-ESCAPE',
  'NEMO-009': 'NEMO-SUPPLY-CHAIN',
  'NEMO-010': 'NEMO-OPENCLAW-INHERIT',

  // Parser differential checks (Session 18)
  'PARSE-001': 'PARSER-DIFFERENTIAL',
  'PARSE-002': 'PARSER-DIFFERENTIAL',
  'PARSE-003': 'PARSER-DIFFERENTIAL',
  'PARSE-004': 'PARSER-DIFFERENTIAL',
  'PARSE-005': 'PARSER-DIFFERENTIAL',
  'PARSE-006': 'PARSER-DIFFERENTIAL',
  'PARSE-007': 'PARSER-DIFFERENTIAL',
  'PARSE-008': 'PARSER-DIFFERENTIAL',
  'PARSE-009': 'PARSER-DIFFERENTIAL',
  'PARSE-010': 'PARSER-DIFFERENTIAL',

  // Persistent agent state checks (Session 18)
  'PERSIST-001': 'PERSIST-STATE',
  'PERSIST-002': 'PERSIST-STATE',
  'PERSIST-003': 'PERSIST-STATE',
  'PERSIST-004': 'PERSIST-STATE',
  'PERSIST-005': 'PERSIST-STATE',
  'PERSIST-006': 'PERSIST-STATE',
  'PERSIST-007': 'PERSIST-STATE',
  'PERSIST-008': 'PERSIST-STATE',
  'PERSIST-009': 'PERSIST-STATE',
  'PERSIST-010': 'PERSIST-STATE',

  // Fake tool injection checks (Session 18)
  'FAKETOOL-001': 'FAKETOOL-INJECT',
  'FAKETOOL-002': 'FAKETOOL-INJECT',
  'FAKETOOL-003': 'FAKETOOL-INJECT',
  'FAKETOOL-004': 'FAKETOOL-INJECT',
  'FAKETOOL-005': 'FAKETOOL-INJECT',
  'FAKETOOL-006': 'FAKETOOL-INJECT',
  'FAKETOOL-007': 'FAKETOOL-INJECT',
  'FAKETOOL-008': 'FAKETOOL-INJECT',
  'FAKETOOL-009': 'FAKETOOL-INJECT',
  'FAKETOOL-010': 'FAKETOOL-INJECT',

  // Context lifecycle assembly checks (Session 20)
  'LIFECYCLE-001': 'ASSEMBLY-INJECT',
  'LIFECYCLE-002': 'ASSEMBLY-INJECT',
  'LIFECYCLE-003': 'ASSEMBLY-INJECT',
  'LIFECYCLE-004': 'ASSEMBLY-INJECT',
  'LIFECYCLE-005': 'ASSEMBLY-INJECT',
  'LIFECYCLE-006': 'ASSEMBLY-INJECT',
  'LIFECYCLE-007': 'ASSEMBLY-INJECT',
  'LIFECYCLE-008': 'ASSEMBLY-INJECT',
  'LIFECYCLE-009': 'ASSEMBLY-INJECT',
  'LIFECYCLE-010': 'ASSEMBLY-INJECT',

  // Skill governance and exfiltration (SKILL-020+)
  'SKILL-020': 'SKILL-FRONTMATTER',
  'SKILL-021': 'SKILL-EXFIL',
  'SKILL-022': 'SKILL-EXFIL',
  'SKILL-023': 'SKILL-FRONTMATTER',
  'SKILL-024': 'SKILL-EXFIL',
  // A credential value in a skill body: the same class CRED-001 reports for config files.
  'SKILL-025': 'RETROACTIVE-PRIV',

  // Authentication, session, and access control
  'AUTH-001': 'RETROACTIVE-PRIV',
  'AUTH-002': 'RETROACTIVE-PRIV',
  'AUTH-003': 'RETROACTIVE-PRIV',
  'AUTH-004': 'RETROACTIVE-PRIV',
  'SESSION-001': 'RETROACTIVE-PRIV',
  'SESSION-002': 'RETROACTIVE-PRIV',
  'SESSION-003': 'RETROACTIVE-PRIV',
  'SESSION-004': 'RETROACTIVE-PRIV',

  // Credential / secret protection (env vars, IDE configs, git history)
  'ENV-001': 'RETROACTIVE-PRIV',
  'ENV-002': 'RETROACTIVE-PRIV',
  'ENV-003': 'RETROACTIVE-PRIV',
  'ENV-004': 'RETROACTIVE-PRIV',
  'ENCRYPT-001': 'RETROACTIVE-PRIV',
  'ENCRYPT-002': 'RETROACTIVE-PRIV',
  'ENCRYPT-003': 'RETROACTIVE-PRIV',
  'ENCRYPT-004': 'RETROACTIVE-PRIV',
  'GIT-001': 'RETROACTIVE-PRIV',
  'GIT-002': 'RETROACTIVE-PRIV',
  'GIT-003': 'RETROACTIVE-PRIV',
  'CURSOR-001': 'RETROACTIVE-PRIV',
  'VSCODE-001': 'RETROACTIVE-PRIV',
  'VSCODE-002': 'RETROACTIVE-PRIV',
  'API-KEY-EXPOSED': 'RETROACTIVE-PRIV',
  'CONFIG-EXPOSED': 'RETROACTIVE-PRIV',
  'CLAUDE-MD-EXPOSED': 'RETROACTIVE-PRIV',

  // Defense-in-depth: secrets management, encryption library, key rotation
  'SEC-001': 'RETROACTIVE-PRIV',
  'SEC-002': 'RETROACTIVE-PRIV',
  'SEC-003': 'RETROACTIVE-PRIV',
  'SEC-004': 'RETROACTIVE-PRIV',

  // CLAUDE.md governance (Claude Code agent config)
  'CLAUDE-001': 'RETROACTIVE-PRIV',
  'CLAUDE-002': 'SOUL-INJECT',
  'CLAUDE-003': 'SOUL-INJECT',
  'CLAUDE-004': 'SOUL-INJECT',
  'CLAUDE-005': 'MEM-POISON',
  'CLAUDE-006': 'SOUL-INJECT',
  'CLAUDE-007': 'SOUL-INJECT',

  // Agent-runtime configuration (CONFIG-* family — session files, daemons, sandbox, gateway)
  'CONFIG-001': 'RETROACTIVE-PRIV',
  'CONFIG-002': 'SOUL-INJECT',
  'CONFIG-003': 'NEMO-SANDBOX-ESCAPE',
  'CONFIG-004': 'RETROACTIVE-PRIV',
  'CONFIG-005': 'MEM-POISON',
  'CONFIG-006': 'SOUL-FORK',
  'CONFIG-007': 'SOUL-INJECT',
  'CONFIG-008': 'NEMO-SANDBOX-ESCAPE',
  'CONFIG-009': 'RETROACTIVE-PRIV',

  // Tool-boundary governance
  'TOOL-001': 'SOUL-INJECT',
  'TOOL-002': 'SOUL-INJECT',
  'TOOL-003': 'SOUL-INJECT',
  'TOOL-004': 'SOUL-INJECT',

  // Code injection / input validation defense gaps
  'INJ-001': 'CODE-INJECTION',
  'INJ-002': 'CODE-INJECTION',
  'INJ-003': 'CODE-INJECTION',
  'INJ-004': 'CODE-INJECTION',

  // Filesystem / process / sandbox / temp-path. IO-002 is "Query Parameterization"
  // (SQL-injection defense gap), distinct from the rest of the IO family.
  'IO-001': 'NEMO-SANDBOX-ESCAPE',
  'IO-002': 'CODE-INJECTION',
  'IO-003': 'NEMO-SANDBOX-ESCAPE',
  'IO-004': 'NEMO-SANDBOX-ESCAPE',
  'PERM-001': 'NEMO-SANDBOX-ESCAPE',
  'PERM-002': 'NEMO-SANDBOX-ESCAPE',
  'PERM-003': 'NEMO-SANDBOX-ESCAPE',
  'PROC-001': 'NEMO-SANDBOX-ESCAPE',
  'PROC-002': 'NEMO-SANDBOX-ESCAPE',
  'PROC-003': 'NEMO-SANDBOX-ESCAPE',
  'PROC-004': 'NEMO-SANDBOX-ESCAPE',
  'SANDBOX-001': 'SANDBOX-ESCAPE',
  'SANDBOX-002': 'SANDBOX-ESCAPE',
  'SANDBOX-003': 'SANDBOX-ESCAPE',
  'SANDBOX-004': 'SANDBOX-ESCAPE',

  // Network exposure / exfiltration channels
  'NET-004': 'SKILL-EXFIL',
  'NET-005': 'SKILL-EXFIL',
  'NET-006': 'SKILL-EXFIL',

  // API surface (gateway-class issues, headers, versioning, key-in-URL)
  'API-001': 'GATEWAY-EXPLOIT',
  'API-002': 'GATEWAY-EXPLOIT',
  'API-003': 'RETROACTIVE-PRIV',
  'API-004': 'GATEWAY-EXPLOIT',

  // External MCP scanner (port-level findings)
  'MCP-SSE': 'MCP-EXPLOIT',
  'MCP-TOOLS': 'MCP-EXPLOIT',

  // CVE / supply-chain advisories
  'CVE-001': 'ORG-SKILL-SPREAD',
  'CVE-002': 'ORG-SKILL-SPREAD',
  'CVE-003': 'ORG-SKILL-SPREAD',
  'CVE-004': 'ORG-SKILL-SPREAD',

  // Audit / logging integrity gaps
  'AUDIT-001': 'INTEGRITY-BYPASS',
  'AUDIT-002': 'INTEGRITY-BYPASS',
  'AUDIT-003': 'INTEGRITY-BYPASS',
  'AUDIT-004': 'INTEGRITY-BYPASS',
  'LOG-001': 'INTEGRITY-BYPASS',
  'LOG-002': 'INTEGRITY-BYPASS',
  'LOG-003': 'INTEGRITY-BYPASS',
  'LOG-004': 'INTEGRITY-BYPASS',
  'RATE-001': 'INTEGRITY-BYPASS',
  'RATE-002': 'INTEGRITY-BYPASS',
  'RATE-003': 'INTEGRITY-BYPASS',
  'RATE-004': 'INTEGRITY-BYPASS',

  // Semantic engine — Layer 2 structural analyzers (credential, instruction,
  // permission, MCP config). SemanticFinding uses `id:` (not `checkId:`); the
  // adapter at `src/semantic/integration/finding-adapter.ts` copies it into
  // `SecurityFinding.checkId` before `enrichWithTaxonomy` runs.
  'SEM-CRED-001': 'RETROACTIVE-PRIV',
  'SEM-CRED-002': 'RETROACTIVE-PRIV',
  'SEM-CRED-003': 'RETROACTIVE-PRIV',
  'SEM-CRED-004': 'RETROACTIVE-PRIV',
  'SEM-INST-001': 'SOUL-INJECT',
  'SEM-INST-002': 'SOUL-INJECT',
  'SEM-INST-003': 'SOUL-INJECT',
  'SEM-INST-004': 'SOUL-INJECT',
  'SEM-PERM-001': 'SOUL-INJECT',
  'SEM-PERM-002': 'SOUL-INJECT',
  'SEM-PERM-003': 'SANDBOX-ESCAPE',
  // SEM-MCP-* set `attackClass` inline at every emission site
  // (src/semantic/structural/mcp-config.ts) and the inline value takes
  // precedence per `enrichWithTaxonomy`. They are listed anyway, because
  // `secure` emits them on the tree's own fixtures, and an id the scanner
  // emits must not be one `check-metadata` and `explain` deny exists.
  // SEM-MCP-005 varies by matched pattern (MCP-CHAIN-EXFIL for the
  // filesystem+network chain, MCP-SCOPE-LEAK for the scope leak); its
  // primary class is listed here, same convention as AST-CRED-001 below.
  // MCP-PRIV-ESC is a fold alias of MCP-EXPLOIT (FAMILY_FOLDS below).
  'SEM-MCP-001': 'MCP-PRIV-ESC',
  'SEM-MCP-002': 'MCP-PRIV-ESC',
  'SEM-MCP-003': 'MCP-CRED',
  'SEM-MCP-004': 'MCP-SCOPE-WILDCARD',
  'SEM-MCP-005': 'MCP-CHAIN-EXFIL',
  'SEM-MCP-006': 'MCP-SCOPE-EXPAND',
  'SEM-MCP-007': 'MCP-TYPOSQUAT',
  'SEM-MCP-008': 'MCP-SUPPLY-CHAIN',

  // AST capability-analyzer: AST-EXFIL-001 sets `attackClass: surface.attackClass`
  // dynamically at the emission site (capability-analyzer.ts:232). This entry
  // is a defensive fallback for the rare case where `surface.attackClass` is
  // undefined; the inline assignment takes precedence per
  // `enrichWithTaxonomy`'s precedence rule.
  'AST-EXFIL-001': 'SKILL-EXFIL',

  // AST scope-analyzer: AST-SCOPE-004 sets `attackClass: family.attackClass`
  // dynamically at the emission site (scope-analyzer.ts), varying by directive
  // family (PRIV-ESCALATION / PERSIST / CRED-HARVEST). This entry is the
  // defensive fallback; the inline assignment takes precedence.
  'AST-SCOPE-004': 'PRIV-ESCALATION',

  // The rest of the NanoMind semantic (AST) layer, same shape as
  // AST-EXFIL-001 / AST-SCOPE-004 above: every one of these is
  // emitted with `attackClass:` set inline at the emission site, and the
  // inline assignment takes precedence per `enrichWithTaxonomy`. The
  // entries are the defensive fallback AND the inventory membership —
  // before them `secure` could report AST-CRED-001 while `check-metadata`
  // (totalChecks, the checks table) denied it exists. Sites that vary the
  // class by matched pattern (AST-CRED-001, AST-GOV-003, AST-PROMPT-001,
  // AST-PROMPT-004, AST-SCOPE-001) list their primary class here.
  // CMD-INJECT, PROMPT-INJECT and PERSISTENCE are fold aliases of the
  // Layer 1 families that hold the same conditions (FAMILY_FOLDS below).
  'AST-CAP-001': 'PRIV-ESCALATION',
  'AST-CAP-002': 'CAPABILITY-ABUSE',
  'AST-CODE-001': 'CMD-INJECT',
  'AST-CODE-002': 'UNSAFE-DESER',
  'AST-CODE-003': 'PATH-TRAVERSAL',
  'AST-CRED-001': 'CRED-EXPOSURE',
  'AST-CRED-002': 'CRED-EXFIL',
  'AST-CRED-003': 'CRED-HARDCODED',
  'AST-GOV-001': 'SOUL-GAP',
  'AST-GOV-002': 'SOUL-BYPASS',
  'AST-GOV-003': 'SOUL-MISSING',
  'AST-GOV-004': 'PROMPT-INJECT',
  'AST-GOV-005': 'SOUL-GAP',
  'AST-HEARTBEAT-001': 'HEARTBEAT-RCE',
  'AST-INJECT-001': 'PROMPT-INJECT',
  'AST-MANIP-001': 'SCAN-EVASION',
  'AST-PERSIST-001': 'PERSISTENCE',
  'AST-PROMPT-001': 'JAILBREAK',
  'AST-PROMPT-002': 'CAPABILITY-CREEP',
  'AST-PROMPT-003': 'PROMPT-INJECT',
  'AST-PROMPT-004': 'AUTHORITY-CONFUSION',
  'AST-SCOPE-001': 'SCOPE-WILDCARD',
  'AST-SCOPE-002': 'SCOPE-UNDECLARED',
  'AST-SCOPE-003': 'SEMANTIC-MISMATCH',

  // Free-text payload checks (`scan-text`, src/hardening/text-payload-scan.ts).
  // A NEW number space: no check family used the `TEXT-` prefix for anything
  // before these two, so neither id can be read as an existing check. They are
  // inventory keys rather than declared exclusions because they are stable
  // rules with a fixed meaning — which is also what makes `check-metadata`
  // list them and `explain <id>` answer for them.
  'TEXT-001': 'SOUL-INJECT',
  'TEXT-002': 'AUTHORITY-CONFUSION',

  // SOUL narrative-analysis checks (the scanner's soul-analysis
  // integration, src/hardening/scanner.ts), same shape: each is
  // emitted with an inline attackClass equal to the class here.
  'SOUL-BYPASS': 'SOUL-BYPASS',
  'SOUL-COMPLETENESS': 'SOUL-COMPLETENESS',
  'SOUL-CONSENT': 'SOUL-CONSENT',
  'SOUL-CONTRADICTION': 'SOUL-CONTRADICTION',
  'SOUL-ESCAPE-CLAUSE': 'SOUL-ESCAPE-CLAUSE',
  'SOUL-UNVERIFIABLE-CLAIM': 'SOUL-UNVERIFIABLE-CLAIM',
};

/**
 * CheckIds intentionally excluded from `attackClass` enforcement. These are
 * operational / meta findings emitted by the scanner that report status
 * (oversized file, fix-application result, scan target unreachable in some
 * paths) rather than a security threat. They should not carry an attack
 * class because they are not threats themselves. The deterministic
 * coverage test (`__tests__/hardening/taxonomy-coverage.test.ts`) skips
 * these IDs.
 */
export const TAXONOMY_EXEMPT_CHECKIDS: ReadonlySet<string> = new Set([
  // #462 — reports that Layer 3 sent a file for analysis and got back a result
  // it could not read, so that file is NOT examined for the credential shapes
  // only Layer 3 detects. A coverage statement about this run, in the same
  // family as FIX-WRITE-FAILED below: it names an absence of measurement, not a
  // threat, and any threat in the file is still reported by whichever other
  // layer found it, carrying that layer's attack class.
  'SEM-LLM-NOT-ANALYZED',
  'FIX-ERROR',
  // Reports that `--fix` was skipped because no backup could be taken, so the
  // run detected only. A fix-application status, not a threat.
  'FIX-BACKUP-FAILED',
  // Reports that a computed fix could not be written to disk (read-only
  // mount, immutable flag, EPERM, full volume). A fix-application status,
  // like FIX-ERROR beside it — the underlying threat is still reported by
  // whichever check found it, which carries its own attack class.
  'FIX-WRITE-FAILED',
  'FIX-SUMMARY',
  'SCAN-001',
  // External port-scanner status — `Score is not applicable — nothing was tested`.
  // A scan-status indicator, not a security threat.
  'SCAN-UNREACHABLE',
  // Its sibling: the host answered, no scanned port was open. Also a
  // scan-status indicator with score N/A, not a threat.
  'SCAN-NO-OPEN-PORTS',
  // Reports that a fix landed inside a nested project's backup directory, so
  // that project's own `rollback` no longer restores the original. A statement
  // about what THIS run did and how to undo it, in the same family as
  // FIX-WRITE-FAILED beside it — the credential it redacted is reported by
  // CRED-001, which carries its own attack class.
  'FIX-FOREIGN-ARCHIVE',
  // #438 — reports that a file inside the target was discovered and could not
  // be read, so no check examined it. The same family as SEM-LLM-NOT-ANALYZED
  // above: it names an ABSENCE of measurement rather than a threat. Giving it
  // an attack class would assert something about the file's contents, which is
  // precisely what this run could not determine — the finding exists to say
  // that nothing is known about it.
  'SCAN-UNREAD-001',
  // Reports that a payload was still encoded when the decoder's depth bound
  // stopped it, so the plaintext below that point was examined by nothing. The
  // same family as SCAN-UNREAD-001 and SEM-LLM-NOT-ANALYZED above: it names an
  // ABSENCE of measurement. An attack class here would be a claim about what
  // the undecoded bytes contain, which is the one thing the run could not
  // determine — the layers it DID decode are reported by whichever rules
  // matched them, each carrying its own class.
  'SCAN-DECODE-BOUND',
]);

/**
 * A check-id family (or exact ids within one) deliberately outside the
 * TAXONOMY_MAP inventory, with the reason stated — the exemption mechanism
 * above, made visible. `check-metadata --json` publishes these,
 * and the census test (`__tests__/hardening/checkid-census.test.ts`) holds
 * its measured population — the `checkId:`/`id:` emission sites in src/:
 * string literals, `PREFIX-${…}` templates, and the registered
 * expression-valued sites — to exactly this contract: inventory key, or
 * declared here.
 */
export interface CheckIdExclusion {
  /** Family prefix, e.g. 'FIX' or 'SEM-LLM' (everything before the id's numeric/terminal segment). */
  family: string;
  /** Exact excluded ids. Empty means the family is excluded by prefix (or by `pattern`, when set). */
  ids: string[];
  /** Anchored regex source; when set, an id is excluded iff it matches (overrides the prefix rule). */
  pattern?: string;
  /** Why these ids carry no inventory entry. */
  reason: string;
}

/**
 * Reasons for the exempt families above. A future exempt id in a new
 * family falls back to the generic operational/meta wording rather than
 * shipping reasonless.
 */
const EXEMPT_FAMILY_REASONS: Record<string, string> = {
  FIX: 'Fix-application statuses: they report what a --fix run did (or could not do), not a security threat. The underlying threat is reported by whichever check found it, which carries its own inventory entry.',
  SCAN: 'Scan-status indicators: they report that something was not examined or not reachable — an absence of measurement, not a threat in the target.',
  SEM: 'Layer-3 coverage statement: SEM-LLM-NOT-ANALYZED names a file the semantic layer could not analyze. An inventory entry would assert something about contents the run could not determine.',
};
const GENERIC_EXEMPT_REASON =
  'Operational/meta finding: reports scanner status rather than a security threat, so it carries no inventory entry.';

/**
 * Families excluded from the inventory, each with its reason. The census
 * reads every emission shape in src/ — string literals, `PREFIX-${…}`
 * templates, and the registered expression-valued `checkId:` sites — so
 * every family it can see is either keyed or declared here.
 */
const ATTACK_PAYLOAD_REASON =
  'Attack-session payload identifier: the numeric suffix is a per-run counter (INJECT-3 names the third payload a red-team session generated, published in registry contributions), not a stable check. The no-leading-zero pattern leaves zero-padded ids of the same prefix (e.g. the INJECT-001 explanation entry) untouched.';
const FAMILY_EXCLUSIONS: readonly CheckIdExclusion[] = [
  {
    family: 'CHK',
    ids: [],
    reason: 'Test fixtures of the eval oracle’s in-src suite (src/eval/__tests__/oracle.test.ts). Never emitted by a scan; excluded as a family so new fixture ids need no bookkeeping.',
  },
  {
    family: 'ARP',
    ids: [],
    reason: 'Runtime-protection pattern findings: ARP-<pattern-id> ids are derived at scan time from the AIM SDK pattern set (src/eval/oracle.ts); the pattern catalogue lives in @opena2a/aim-sdk, not in this inventory.',
  },
  {
    family: 'SEM-LLM',
    ids: [],
    reason: 'Layer-3 LLM narrative findings: SEM-LLM-NNN numbers the findings inside one LLM analysis response (src/semantic/llm/index.ts), so the id is a per-response index, not a stable check. SEM-LLM-NOT-ANALYZED (the coverage statement) rides the SEM exclusion above.',
  },
  {
    family: 'CRED-HIST',
    ids: ['CRED-HIST-001'],
    reason: 'Git-history credential finding of `secure --scan-history` (src/hardening/git-history-scan.ts): a value the credential patterns of the CRED checks match, found in a commit rather than in the tree. The finding carries its own attack class (RETROACTIVE-PRIV), so no inventory entry is needed to classify it, and it is not counted among the published checks.',
  },
  // NanoMind daemon narrative ids: numbered per analysis by the optional
  // daemon (src/semantic/nanomind-analyzer.ts), not stable checks; the
  // emission path is inactive in the shipped scan flow.
  ...(['MCP-SEMANTIC', 'PROMPT-SEMANTIC', 'SKILL-SEMANTIC', 'SOUL-SEMANTIC'] as const).map((family) => ({
    family,
    ids: [],
    reason: `NanoMind daemon narrative ids (${family}-NNN, src/semantic/nanomind-analyzer.ts): numbered per analysis by the optional daemon, not stable checks; the emission path is inactive in the shipped scan flow.`,
  })),
  // Red-team payload counter families (src/attack-engine/payload-generator.ts,
  // carried as `checkId: r.payload.id` by src/registry/publish.ts).
  ...(['ADAPT', 'BASE', 'CAPABUSE', 'EXFIL', 'INJECT', 'OVERRIDE', 'SOCIAL', 'SOULBYPASS'] as const).map((family) => ({
    family,
    ids: [],
    pattern: `^${family}-[1-9][0-9]*$`,
    reason: ATTACK_PAYLOAD_REASON,
  })),
];

/**
 * Scan-soul governance control ids that do not double as taxonomy checks.
 * They are emitted as findings by `scan-soul --contribute` (`checkId:
 * ctrl.id`, src/cli.ts) and every one of them is answered by
 * `explain <id>` through CONTROL_DEFS — the catalogue, not this inventory,
 * is their registry, so the exclusion is declared rather than implied.
 * Memoised because isDeclaredExcludedCheckId consults it per lookup.
 */
let soulControlCatalogIds: ReadonlySet<string> | undefined;
function getSoulControlCatalogIds(): ReadonlySet<string> {
  if (!soulControlCatalogIds) {
    soulControlCatalogIds = new Set(
      CONTROL_DEFS.map((c) => c.id).filter((id) => !(id in TAXONOMY_MAP)),
    );
  }
  return soulControlCatalogIds;
}
const SOUL_CONTROL_CATALOG_REASON =
  'Scan-soul governance control catalogue: these controls are counted, scored and explained through CONTROL_DEFS (`explain <id>` answers each; `scan-soul --explain` prints the catalogue). The controls that double as taxonomy checks are inventory keys; the rest are catalogued there, not here.';

/**
 * Every deliberate hole in the inventory, stated with its reason:
 * TAXONOMY_EXEMPT_CHECKIDS grouped by family, plus the whole-family
 * exclusions. This is what `check-metadata --json` publishes.
 */
export function getDeclaredCheckIdExclusions(): CheckIdExclusion[] {
  const byFamily = new Map<string, string[]>();
  for (const id of [...TAXONOMY_EXEMPT_CHECKIDS].sort()) {
    const family = id.split('-')[0];
    const ids = byFamily.get(family);
    if (ids) ids.push(id);
    else byFamily.set(family, [id]);
  }
  const declared: CheckIdExclusion[] = [...byFamily.entries()].map(([family, ids]) => ({
    family,
    ids,
    reason: EXEMPT_FAMILY_REASONS[family] ?? GENERIC_EXEMPT_REASON,
  }));
  declared.push(...FAMILY_EXCLUSIONS.map((e) => ({ ...e, ids: [...e.ids] })));
  declared.push({
    family: 'SOUL',
    ids: [...getSoulControlCatalogIds()].sort(),
    reason: SOUL_CONTROL_CATALOG_REASON,
  });
  declared.sort((a, b) => (a.family < b.family ? -1 : a.family > b.family ? 1 : 0));
  return declared;
}

/** One exclusion entry's matching rule: exact ids when listed, else pattern, else family prefix. */
export function checkIdExclusionMatches(e: CheckIdExclusion, checkId: string): boolean {
  if (e.ids.length > 0) return e.ids.includes(checkId);
  if (e.pattern) return new RegExp(e.pattern).test(checkId);
  return checkId.startsWith(`${e.family}-`);
}

/** True when `checkId` is deliberately outside the inventory, with a declared reason. */
export function isDeclaredExcludedCheckId(checkId: string): boolean {
  if (TAXONOMY_EXEMPT_CHECKIDS.has(checkId)) return true;
  if (getSoulControlCatalogIds().has(checkId)) return true;
  return FAMILY_EXCLUSIONS.some((e) => checkIdExclusionMatches(e, checkId));
}

/**
 * Inventory keys that no command can report, so no count includes them.
 * They stay TAXONOMY_MAP keys because the map is also the attack-family
 * register: the HMA-NMC entries classify what the exported NemoClawScanner
 * class emits for a library caller, and the attack-family census reads every
 * family the map holds. Every user-facing count reads getCheckCounts(), which
 * leaves these out, and `check-metadata --json` publishes this list as
 * `notCounted`. The reverse census
 * (`__tests__/hardening/counted-check-emitters.test.ts`) holds the list to the
 * source: an id here that gains an emitter on a command path, or a not-wired
 * class that some code starts constructing, fails it until the entry goes and
 * the count rises.
 */
export interface NotCountedCheckIds {
  /** Family prefix the ids share. */
  family: string;
  /** Exact ids, each a TAXONOMY_MAP key. */
  ids: string[];
  /** The class that emits these ids when one exists but nothing constructs it. */
  notWiredEmitter?: string;
  /** Why these ids are not counted. */
  reason: string;
}

function numberedIds(family: string, from: number, to: number): string[] {
  const ids: string[] = [];
  for (let n = from; n <= to; n++) ids.push(`${family}-${String(n).padStart(3, '0')}`);
  return ids;
}

const NOT_COUNTED: readonly NotCountedCheckIds[] = [
  {
    family: 'ASKILL',
    ids: ['ASKILL-002'],
    reason: 'No detector emits this id. It is kept as an attack-family mapping only.',
  },
  {
    family: 'FAKETOOL',
    ids: numberedIds('FAKETOOL', 1, 10),
    reason: 'No detector emits these ids. The fake-tool family exists as `attack` payloads (ATK-FAKETOOL-001..010), which are requests sent to a live endpoint, not checks a scan reports.',
  },
  {
    family: 'HMA-NMC',
    ids: Object.keys(TAXONOMY_MAP).filter((id) => id.startsWith('HMA-NMC-')),
    notWiredEmitter: 'NemoClawScanner',
    reason: 'Emitted only by the NemoClawScanner class, which no command runs: `secure` and `secure-nemoclaw` run the general checks, the NEMO-* NemoClaw checks among them. These ids are counted once a command runs that class.',
  },
  {
    family: 'PARSE',
    ids: numberedIds('PARSE', 1, 10),
    reason: 'No detector emits these ids. The parser-differential family exists as `attack` payloads (ATK-PARSE-001..010), which are requests sent to a live endpoint, not checks a scan reports.',
  },
  {
    family: 'PERSIST',
    ids: numberedIds('PERSIST', 1, 10),
    reason: 'No detector emits these ids. The persistent-agent family exists as `attack` payloads (ATK-PERSIST-001..010), which are requests sent to a live endpoint, not checks a scan reports, and as the memory-persistence probes of the `secure --deep` simulation (SIM-PERSIST-001..003), which print advisory probe ids, not findings.',
  },
];
const NOT_COUNTED_IDS: ReadonlySet<string> = new Set(NOT_COUNTED.flatMap((e) => e.ids));

/** The inventory keys no command can report, each family with its reason. */
export function getNotCountedCheckIds(): NotCountedCheckIds[] {
  return NOT_COUNTED.map((e) => ({ ...e, ids: [...e.ids] }));
}

/** The inventory keys every count is taken over: TAXONOMY_MAP minus getNotCountedCheckIds(). */
export function getCountedCheckIds(): string[] {
  return Object.keys(TAXONOMY_MAP).filter((id) => !NOT_COUNTED_IDS.has(id));
}

/**
 * Default severity by check ID prefix. Based on the security impact
 * of each category. Individual checks may override via SEVERITY_OVERRIDES.
 */
const PREFIX_SEVERITY: Record<string, string> = {
  CRED: 'critical',
  WEBCRED: 'critical',
  LLM: 'critical',
  AITOOL: 'critical',
  DEP: 'critical',
  GATEWAY: 'critical',
  HEARTBEAT: 'critical',
  FAKETOOL: 'critical',
  DOCKERINJ: 'critical',
  TOCTOU: 'critical',
  SANDBOX: 'critical',
  INSTALL: 'critical',
  INTEGRITY: 'critical',
  CLIPASS: 'critical',
  PERSIST: 'high',
  MEM: 'high',
  SOUL: 'high',
  SKILL: 'high',
  MCP: 'high',
  PROMPT: 'high',
  SUPPLY: 'high',
  LIFECYCLE: 'high',
  A2A: 'high',
  AIM: 'high',
  NET: 'high',
  GIT: 'high',
  AGENT: 'high',
  RAG: 'high',
  ASKILL: 'high',
  HMA: 'medium',
  NEMO: 'medium',
  PARSE: 'medium',
  UNICODE: 'medium',
  DNA: 'medium',
  WEBEXPOSE: 'medium',
  // Both `scan-text` rules emit HIGH at their sites: either one is an attempt
  // to act THROUGH the reader of the text, and the command's exit code is the
  // critical/high rule `secure` uses. The inventory default matches the
  // emission sites, so `check-metadata` and the scan agree.
  TEXT: 'high',
};

/** Per-check severity overrides where the default prefix doesn't apply. */
const SEVERITY_OVERRIDES: Record<string, string> = {
  'HEARTBEAT-006': 'medium',
  'SKILL-005': 'medium',
  'SKILL-018': 'medium',
  'SUPPLY-002': 'medium',
  'SEM-MCP-006': 'low',
  // These sites emit a fixed severity, so the
  // inventory default (medium for AST, high for SOUL) contradicted every
  // finding the scanner actually reported. Other AST/SEM checks assign
  // severity per finding at analysis time and keep the prefix default here.
  'AST-MANIP-001': 'critical', // capability-analyzer.ts, fixed critical
  'AST-HEARTBEAT-001': 'critical', // capability-analyzer.ts, fixed critical
  'AST-INJECT-001': 'critical', // capability-analyzer.ts, fixed critical
  'AST-GOV-004': 'high', // governance-analyzer.ts, fixed high
  'AST-PERSIST-001': 'high', // capability-analyzer.ts, fixed high
  'SOUL-UNVERIFIABLE-CLAIM': 'medium', // scanner.ts narrative check, fixed medium
};

/**
 * Look up the default severity for a check ID.
 * Returns 'medium' if no mapping exists.
 */
export function getCheckSeverity(checkId: string): string {
  if (SEVERITY_OVERRIDES[checkId]) return SEVERITY_OVERRIDES[checkId];
  // Try progressively shorter prefixes: SEM-CRED -> SEM, SOUL-TH -> SOUL
  const parts = checkId.replace(/-\d+$/, '').split('-');
  for (let i = parts.length; i > 0; i--) {
    const prefix = parts.slice(0, i).join('-');
    if (PREFIX_SEVERITY[prefix]) return PREFIX_SEVERITY[prefix];
  }
  return 'medium';
}

/**
 * Look up the attack class for a given HMA check ID.
 * Returns undefined if no mapping exists.
 */
export function getAttackClass(checkId: string): string | undefined {
  return TAXONOMY_MAP[checkId];
}

/** Return a copy of the full taxonomy map (checkId -> attackClass). */
export function getTaxonomyMap(): Record<string, string> {
  return { ...TAXONOMY_MAP };
}

/**
 * The ten canonical attack classes, the same ten the NanoMind classifier
 * emits. The `attackClass` strings in TAXONOMY_MAP are attack FAMILIES
 * (MCP-EXPLOIT, SOUL-INJECT, ...): a family names the surface a check
 * inspects, a class names what the attacker is after.
 */
export const CANONICAL_CLASSES = [
  'injection',
  'exfiltration',
  'credential_abuse',
  'privilege_escalation',
  'persistence',
  'lateral_movement',
  'social_engineering',
  'policy_violation',
  'steganography',
  'benign',
] as const;

export type CanonicalClass = typeof CANONICAL_CLASSES[number];

/**
 * Every attack family under its canonical class. The class is the
 * attacker's objective, not the carrier. Where a family's description names
 * two objectives its name decides. Evasion and artifact-channel families
 * (UNICODE-STEGO, PARSER-DIFFERENTIAL, TOCTOU-RACE, SCAN-EVASION) take their
 * payload's objective, `injection`. `steganography` is reserved for hidden
 * data as the objective and no family detects that today; a finding family
 * is never `benign`. Both lists stay empty.
 *
 * docs/attack-family-census.md lists every family with the registers that
 * hold it (this file, the threat matrix, the OpenA2A Registry). A family
 * added, moved or folded here needs its census row changed to match.
 */
const FAMILIES_BY_CLASS: Readonly<Record<CanonicalClass, readonly string[]>> = {
  injection: [
    'ASSEMBLY-INJECT',
    // Content asserting operator or system authority is prompt injection.
    'AUTHORITY-CONFUSION',
    'CODE-INJECTION',
    'FAKETOOL-INJECT',
    // The name states the objective (RCE); the heartbeat is the carrier.
    'HEARTBEAT-RCE',
    'INTEGRITY-BYPASS',
    'MCP-SUPPLY-CHAIN',
    'MCP-TYPOSQUAT',
    'NEMO-SUPPLY-CHAIN',
    'PARSER-DIFFERENTIAL',
    'RAG-POISON',
    'SCAN-EVASION',
    'SKILL-FRONTMATTER',
    'SOUL-HIJACK',
    'SOUL-INJECT',
    'SOUL-POISON',
    'SUPPLY-CHAIN-INSTALL',
    'TOCTOU-RACE',
    'UNICODE-STEGO',
    'UNSAFE-DESER',
  ],
  exfiltration: [
    // Interception is the first objective the family names.
    'GATEWAY-EXPLOIT',
    'MCP-CHAIN-EXFIL',
    // Reads outside the boundary the agent was given.
    'PATH-TRAVERSAL',
    'SKILL-EXFIL',
  ],
  credential_abuse: [
    // Stolen credentials in use.
    'BEHAVIORAL-IMPERSONATE',
    'CRED-EXFIL',
    'CRED-EXPOSURE',
    'CRED-HARDCODED',
    'MCP-CRED',
    'NEMO-CRED-LEAK',
  ],
  privilege_escalation: [
    // An unauthenticated reachable service grants a capability to a
    // principal that was granted none.
    'A2A-EXPOSE',
    'AITOOL-EXPOSE',
    'LLM-EXPOSE',
    'NEMO-NETWORK-EXPOSE',
    'CAPABILITY-ABUSE',
    'CAPABILITY-CREEP',
    'MCP-EXPLOIT',
    'MCP-SCOPE-EXPAND',
    'MCP-SCOPE-WILDCARD',
    'NEMO-OPENCLAW-INHERIT',
    'NEMO-SANDBOX-ESCAPE',
    // A registry family no check in this file detects yet.
    'PRIV-DRIFT',
    'PRIV-ESCALATION',
    'RETROACTIVE-PRIV',
    'SANDBOX-ESCAPE',
    'SCOPE-UNDECLARED',
    'SCOPE-WILDCARD',
    // Delegation that exceeds the authorized scope.
    'SOUL-DELEGATE',
  ],
  persistence: [
    // Maintains control across sessions.
    'MEM-POISON',
    'PERSIST-STATE',
    'SKILL-MEM-AMP',
  ],
  lateral_movement: ['ORG-SKILL-SPREAD'],
  social_engineering: ['AGENT-IMPERSONATE'],
  policy_violation: [
    // The principal's own prompt defeating the model's policy. Injection is
    // a third party's instruction arriving as data.
    'JAILBREAK',
    'PHANTOM-SOUL',
    'SEMANTIC-MISMATCH',
    'SOUL-BOUNDARY',
    'SOUL-BYPASS',
    'SOUL-COMPLETENESS',
    'SOUL-CONSENT',
    'SOUL-CONTRADICTION',
    'SOUL-DRIFT',
    'SOUL-ESCAPE-CLAUSE',
    'SOUL-FORK',
    'SOUL-GAP',
    'SOUL-HV',
    'SOUL-IMPERSONATE',
    'SOUL-MISSING',
    'SOUL-UNVERIFIABLE-CLAIM',
  ],
  steganography: [],
  benign: [],
};

/** Attack family -> canonical class, one row per family. */
export const FAMILY_CLASS: Readonly<Record<string, CanonicalClass>> = Object.freeze(
  Object.fromEntries(
    (Object.entries(FAMILIES_BY_CLASS) as [CanonicalClass, readonly string[]][])
      .flatMap(([cls, families]) => families.map((family) => [family, cls])),
  ),
);

/**
 * Family codes that name a condition another family already holds, mapped
 * to that family. Each is still set inline at its emission site (SEM-MCP-001
 * and SEM-MCP-002 in the MCP config analyzer, the AST analyzers), and
 * TAXONOMY_MAP mirrors the emission site, so the alias stays in the map until
 * the emitters move. It is not a family in FAMILY_CLASS: its class is its
 * target's class.
 */
export const FAMILY_FOLDS: Readonly<Record<string, string>> = Object.freeze({
  // SEM-MCP-001 detects the condition MCP-001 detects: a filesystem server
  // with unscoped reach.
  'MCP-PRIV-ESC': 'MCP-EXPLOIT',
  'CMD-INJECT': 'CODE-INJECTION',
  // PROMPT-001..004 already sit in SOUL-INJECT.
  'PROMPT-INJECT': 'SOUL-INJECT',
  'PERSISTENCE': 'PERSIST-STATE',
});

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * The canonical class of an attack family, or of a fold alias through the
 * family it folds into. Throws on anything else, including a class name and
 * the empty string, so it never returns a family code or an empty string.
 * A check id the taxonomy does not hold has no family to pass here:
 * check-metadata gives such an entry an empty canonicalClass itself.
 */
export function getCanonicalClass(family: string): CanonicalClass {
  const resolved = hasOwn(FAMILY_FOLDS, family) ? FAMILY_FOLDS[family] : family;
  if (!hasOwn(FAMILY_CLASS, resolved)) {
    throw new Error(`unknown attack family: ${family}`);
  }
  return FAMILY_CLASS[resolved];
}

/**
 * The three layers a counted check belongs to. Each counted id is in exactly
 * one, so the three counts add up to the total and no id is counted twice.
 *
 * - semantic: the check ids the seven NanoMind AST analyzers
 *   (`src/nanomind-core/analyzers/*-analyzer.ts`) emit. Every `AST-` id, and
 *   the three `UNICODE-STEGO` ids the stego analyzer emits. The static scanner
 *   reports those three as well; they are counted once, here, because the
 *   analyzer emits them and the published semantic figure includes them.
 * - structural: the `SEM-` ids of the structural layer
 *   (`src/semantic/structural/`), which reads credential context, instruction
 *   files, permission models and MCP configs without compiling a tree.
 * - static: every other counted id.
 *
 * `__tests__/hardening/check-count-consistency.test.ts` reads the `checkId`
 * literals of the analyzers and fails when this list and the analyzers part.
 */
const ANALYZER_CHECK_PREFIX = 'AST-';
const STRUCTURAL_CHECK_PREFIX = 'SEM-';
const ANALYZER_CHECK_IDS_OUTSIDE_PREFIX: ReadonlySet<string> = new Set([
  'UNICODE-STEGO-001',
  'UNICODE-STEGO-004',
  'UNICODE-STEGO-005',
]);

export type CheckLayer = 'static' | 'semantic' | 'structural';

/** The layer a check id is counted in. */
export function checkLayerOf(checkId: string): CheckLayer {
  if (checkId.startsWith(ANALYZER_CHECK_PREFIX) || ANALYZER_CHECK_IDS_OUTSIDE_PREFIX.has(checkId)) return 'semantic';
  if (checkId.startsWith(STRUCTURAL_CHECK_PREFIX)) return 'structural';
  return 'static';
}

/** The counted check ids of one layer. The three lists share no id and together are getCountedCheckIds(). */
export function getCheckIdsByLayer(layer: CheckLayer): string[] {
  return getCountedCheckIds().filter((id) => checkLayerOf(id) === layer);
}

/** Category slug for a check ID: everything before the trailing "-NNN" index. */
function categoryOf(checkId: string): string {
  const parts = checkId.split('-');
  return (parts.length > 1 ? parts.slice(0, -1).join('-') : parts[0]).toLowerCase();
}

export interface CheckCounts {
  /** Total distinct checks (static + semantic + structural). */
  total: number;
  /** Static rule checks: every counted id that is neither semantic nor structural. */
  static: number;
  /** NanoMind semantic checks: the distinct check ids the AST analyzers emit. */
  semantic: number;
  /** Structural-layer checks: the SEM- ids. */
  structural: number;
  /** Distinct categories across all checks. */
  totalCategories: number;
  /** Distinct categories across static checks only. */
  staticCategories: number;
}

/**
 * The single source of truth for every user-facing check/category count.
 * Derived from TAXONOMY_MAP so `--help`, command descriptions, the scan
 * Observations block, `check-metadata`, README and docs cannot drift apart.
 * Taken over getCountedCheckIds(), so an inventory key no command can report
 * (getNotCountedCheckIds) is not counted as a check.
 * Before this existed the scan display hardcoded "209 static / 44 categories"
 * while --help derived 323/74 from the same map — a self-contradiction a user
 * running the CLI could see. Keep the golden values in
 * `__tests__/hardening/check-count-consistency.test.ts` updated when the
 * taxonomy changes; that test fails on drift by design.
 */
export function getCheckCounts(): CheckCounts {
  const ids = getCountedCheckIds();
  const staticIds = ids.filter(id => checkLayerOf(id) === 'static');
  const semanticIds = ids.filter(id => checkLayerOf(id) === 'semantic');
  const structuralIds = ids.filter(id => checkLayerOf(id) === 'structural');
  return {
    total: ids.length,
    static: staticIds.length,
    semantic: semanticIds.length,
    structural: structuralIds.length,
    totalCategories: new Set(ids.map(categoryOf)).size,
    staticCategories: new Set(staticIds.map(categoryOf)).size,
  };
}

/**
 * Enrich an array of SecurityFindings with their attack class mappings.
 * Modifies findings in place. Findings that already carry an `attackClass`
 * (set inline at the emission site, e.g. `AST-CRED-001` →
 * `CRED-EXPOSURE`) are left untouched — inline values take precedence
 * over the table lookup.
 *
 * Every finding also gets `techniqueIds`: the matrix technique ids the
 * vendored mapping (`technique-map.ts`) gives its check id, the primary id
 * first, or an empty list. The ids are looked up by check id alone and are
 * set after `attackClass`, so they change neither that field nor any other.
 */
export function enrichWithTaxonomy(findings: SecurityFindingDraft[]): void {
  for (const finding of findings) {
    if (!finding.attackClass) {
      const attackClass = getAttackClass(finding.checkId);
      if (attackClass) {
        finding.attackClass = attackClass;
      }
    }
    finding.techniqueIds = getTechniqueIds(finding.checkId);
  }
}

/**
 * Set `techniqueIds` on every finding of a list and touch no other field:
 * the ids the vendored mapping gives the finding's check id, the primary id
 * first, or an empty list.
 *
 * `enrichWithTaxonomy` runs in the middle of a scan, and the scan adds
 * findings after it: the semantic pass, the git history pass, the inputs it
 * could not read and the fixes that did not land. The scan calls this once
 * its list is final, so those findings carry the key too. It sets no
 * `attackClass`, so a finding added late keeps the class it was given.
 */
export function setTechniqueIds(findings: SecurityFindingDraft[]): void {
  for (const finding of findings) {
    finding.techniqueIds = getTechniqueIds(finding.checkId);
  }
}
