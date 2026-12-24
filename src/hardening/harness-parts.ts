/**
 * Which part of an agent harness each static check is about.
 *
 * A harness is what surrounds the model: what it may do, what it is told,
 * what it holds, and what it can reach. Every id in CHECK_DEFINITIONS has
 * exactly one place among the eight below. A check is placed by the setting
 * it reads, taken from its own definition. The table goes by category; the
 * exceptions name the ids whose category spans two parts.
 *
 * A check's place says nothing about its severity or whether it is reported.
 *
 * __tests__/hardening/harness-parts.test.ts fails when a check has no place,
 * so a new category needs a row here.
 */
import { getCheckDefinition } from './check-definitions';

/** The eight places, by printed name, in the order they are listed. */
export const HARNESS_PARTS = [
  'Permissions and tool boundaries',
  'Instructions and context files',
  'Secrets and credentials',
  'Extensions',
  'Memory and sessions',
  'Network and outside calls',
  'The record',
  'Not about the harness',
] as const;

export type HarnessPart = (typeof HARNESS_PARTS)[number];

/** The place of each check category. */
export const HARNESS_PART_BY_CATEGORY: Readonly<Record<string, HarnessPart>> = {
  // What the agent, its tools and its MCP servers may do, and the sandbox
  // they run in. An MCP server's entry is here because it sets what the
  // server may reach.
  'Capability Security': 'Permissions and tool boundaries',
  'Persistence Security': 'Permissions and tool boundaries',
  'Scope Security': 'Permissions and tool boundaries',
  'claude-code': 'Permissions and tool boundaries',
  config: 'Permissions and tool boundaries',
  mcp: 'Permissions and tool boundaries',
  'mcp-config': 'Permissions and tool boundaries',
  'nemo-policy': 'Permissions and tool boundaries',
  permission: 'Permissions and tool boundaries',
  sandboxing: 'Permissions and tool boundaries',
  'tool-boundaries': 'Permissions and tool boundaries',
  vscode: 'Permissions and tool boundaries',

  // The text the model is given: system prompts, SOUL.md, heartbeat files,
  // and the prompt assembled from them.
  Governance: 'Instructions and context files',
  'Injection Security': 'Instructions and context files',
  'Prompt Security': 'Instructions and context files',
  'Scanner Evasion': 'Instructions and context files',
  // AGENT-CRED-001 reads the system prompt for a rule; it reads no credential.
  'agent-credential': 'Instructions and context files',
  'agent-dna': 'Instructions and context files',
  'context-lifecycle': 'Instructions and context files',
  heartbeat: 'Instructions and context files',
  instruction: 'Instructions and context files',
  'prompt-security': 'Instructions and context files',
  soul: 'Instructions and context files',
  'soul-governance': 'Instructions and context files',
  'soul-injection': 'Instructions and context files',
  text: 'Instructions and context files',

  // Credential values wherever they sit, and what keeps them from leaking.
  'Credential Security': 'Secrets and credentials',
  credential: 'Secrets and credentials',
  'credential-exposure': 'Secrets and credentials',
  credentials: 'Secrets and credentials',
  cursor: 'Secrets and credentials',
  // The .gitignore entries that keep key and .env files out of a commit.
  git: 'Secrets and credentials',
  'nemo-secrets': 'Secrets and credentials',
  // File modes of .env and other credential files, not the agent's permissions.
  permissions: 'Secrets and credentials',
  secrets: 'Secrets and credentials',
  'web-credentials': 'Secrets and credentials',

  // Skills, and where they come from.
  skill: 'Extensions',
  supply: 'Extensions',

  // What the agent keeps and reads back, including a retrieval store.
  'memory-poisoning': 'Memory and sessions',
  'rag-poisoning': 'Memory and sessions',
  'skill-memory': 'Memory and sessions',

  // What can reach the agent, and what it can reach.
  'Data Security': 'Network and outside calls',
  // AST-HEARTBEAT-001: instructions fetched from a remote source at run time.
  'Remote Code Execution': 'Network and outside calls',
  'a2a-exposure': 'Network and outside calls',
  'ai-tool-exposure': 'Network and outside calls',
  cve: 'Network and outside calls',
  external: 'Network and outside calls',
  gateway: 'Network and outside calls',
  // The AIM checks read the agent card, which other agents use to verify it.
  'identity-spoofing': 'Network and outside calls',
  'llm-exposure': 'Network and outside calls',
  'nemo-egress': 'Network and outside calls',
  network: 'Network and outside calls',
  // SANDBOX-005 reads the sandbox's list of hosts it may call.
  'sandbox-escape': 'Network and outside calls',
  'web-exposure': 'Network and outside calls',

  // What is logged, and who can read it.
  audit: 'The record',
  logging: 'The record',

  // The project's own code, packages, scripts and web application.
  'Code Security': 'Not about the harness',
  api: 'Not about the harness',
  authentication: 'Not about the harness',
  'code-injection': 'Not about the harness',
  dependencies: 'Not about the harness',
  encryption: 'Not about the harness',
  environment: 'Not about the harness',
  'input-validation': 'Not about the harness',
  'integrity-bypass': 'Not about the harness',
  io: 'Not about the harness',
  'nemo-deserialization': 'Not about the harness',
  'nemo-filesystem': 'Not about the harness',
  'nemo-injection': 'Not about the harness',
  'nemo-install': 'Not about the harness',
  'nemo-integrity': 'Not about the harness',
  process: 'Not about the harness',
  'rate-limiting': 'Not about the harness',
  // Web cookies, session expiry and CSRF, not the agent's sessions.
  'session-security': 'Not about the harness',
  'supply-chain': 'Not about the harness',
  'toctou-race': 'Not about the harness',
  'unicode-stego': 'Not about the harness',
};

/** Checks whose place is not their category's, each with the reason. */
export const HARNESS_PART_EXCEPTIONS: Readonly<Record<string, HarnessPart>> = {
  // Looks for a credential value in CLAUDE.md, not at a permission.
  'CLAUDE-001': 'Secrets and credentials',
  // Reads whether Claude's memory persists between sessions.
  'CLAUDE-005': 'Memory and sessions',
  // Reads the instructions CLAUDE.md gives.
  'CLAUDE-006': 'Instructions and context files',

  // Finds session and token files, which hold credentials.
  'CONFIG-001': 'Secrets and credentials',
  // Reads the text of SOUL.md.
  'CONFIG-002': 'Instructions and context files',
  // Looks for plaintext API keys in an environment file.
  'CONFIG-004': 'Secrets and credentials',
  // Reads memory.json, the agent's stored memory.
  'CONFIG-005': 'Memory and sessions',
  // Reads the Moltbook auto-follow setting: which outside agents it listens to.
  'CONFIG-006': 'Network and outside calls',
  // Measures the length of the gateway's token, a credential.
  'CONFIG-009': 'Secrets and credentials',

  // The flaw is in the Docker sandbox; the category's other checks are about
  // the control UI and remote connections.
  'CVE-004': 'Permissions and tool boundaries',

  // The finding is an API key, found in a response.
  'API-KEY-EXPOSED': 'Secrets and credentials',

  // Looks for a plaintext token in the gateway's configuration.
  'GATEWAY-003': 'Secrets and credentials',
  // Reads whether execution needs an approval.
  'GATEWAY-004': 'Permissions and tool boundaries',
  // Reads whether the execution sandbox is on.
  'GATEWAY-005': 'Permissions and tool boundaries',
  // Reads the Docker options that hold the sandbox closed.
  'GATEWAY-006': 'Permissions and tool boundaries',

  // Reads the external URL a heartbeat contacts.
  'HEARTBEAT-001': 'Network and outside calls',
  // Reads the capabilities a heartbeat asks for, such as shell:*.
  'HEARTBEAT-004': 'Permissions and tool boundaries',

  // Looks for secrets in an MCP server's environment.
  'MCP-003': 'Secrets and credentials',
  // Looks for a default password on an MCP server.
  'MCP-004': 'Secrets and credentials',
  // Reads the address an MCP server binds to.
  'MCP-008': 'Network and outside calls',
  // Reads whether an MCP server logs its requests.
  'MCP-010': 'The record',
  // Finds the discovery file that makes MCP servers visible from outside.
  'MCP-011': 'Network and outside calls',

  // Looks for a credential in an MCP server's arguments.
  'SEM-MCP-003': 'Secrets and credentials',
  // Counts the MCP servers installed, not what one of them may do.
  'SEM-MCP-006': 'Extensions',
  // Reads the name of the package an MCP server is installed from.
  'SEM-MCP-007': 'Extensions',
  // Reads the install script an MCP server is started from.
  'SEM-MCP-008': 'Extensions',

  // Reads the digest a blueprint manifest declares for what it loads; the
  // category's other check reads a race in source code.
  'NEMO-002': 'Extensions',

  // Reads the executable bit of configuration files, an operating system
  // setting; the category's other checks read who can open credential files.
  'PERM-002': 'Not about the harness',

  // Reads the user a container runs as, the setting SANDBOX-002 also reads.
  'PROC-001': 'Permissions and tool boundaries',

  // Looks for an encryption library among the project's packages, as the
  // encryption category does; it reads no secret.
  'SEC-002': 'Not about the harness',

  // Looks for a credential value in a skill file.
  'SKILL-025': 'Secrets and credentials',

  // Looks for credentials in the MCP configuration, not at what it grants.
  'VSCODE-001': 'Secrets and credentials',

  // Finds an environment file, which holds credentials.
  'WEBEXPOSE-002': 'Secrets and credentials',
};

function own(table: Readonly<Record<string, HarnessPart>>, key: string): HarnessPart | undefined {
  return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
}

/** The place of `checkId`, or undefined when no check carries that id. */
export function harnessPartOf(checkId: string): HarnessPart | undefined {
  const definition = getCheckDefinition(checkId);
  if (!definition) return undefined;
  return own(HARNESS_PART_EXCEPTIONS, checkId) ?? own(HARNESS_PART_BY_CATEGORY, definition.category);
}
