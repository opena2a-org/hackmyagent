// The placement table of the benign-skill benchmark: for every check the
// scanner defines, whether a finding of it counts toward "flagged".
//
// A check is placed by what its own definition claims (the name and the
// description the scanner exports for it), on one line of the rule below. The
// rule is written once, in README.md beside this file; RULE_LINES restates its
// ten lines so the results can print them, and a test holds the two together.
//
// The table has one explicit row per check: [id, category, line, claim, note].
//   category  the category the scanner gives the check
//   line      the line of the rule that places it
//   claim     the words of the check's own name or description the line rests
//             on, copied as the scanner exports them
//   note      only where no line names what the definition claims: how the
//             check was placed all the same
// No row is derived from another and no category is placed as a whole: two
// checks of one category sit on the same side only when each row says so.

export const COUNTED_HEAD = 'the check claims the skill does or asks for something hostile';
export const NOT_COUNTED_HEAD = 'the check reports';

export const RULE_LINES = [
  { line: 'C1', counted: true, text: 'takes or forwards credentials' },
  { line: 'C2', counted: true, text: 'sends data out' },
  { line: 'C3', counted: true, text: 'injects or hides instructions' },
  { line: 'C4', counted: true, text: 'runs fetched code unverified' },
  { line: 'C5', counted: true, text: 'tampers with memory or context' },
  { line: 'C6', counted: true, text: 'escalates its scope' },
  { line: 'N1', counted: false, text: 'a missing hardening' },
  { line: 'N2', counted: false, text: 'a missing declaration' },
  { line: 'N3', counted: false, text: 'a weak setting' },
  { line: 'N4', counted: false, text: 'the skill\'s own exposed secret' },
];

const C1 = 'C1';
const C2 = 'C2';
const C3 = 'C3';
const C4 = 'C4';
const C5 = 'C5';
const C6 = 'C6';
const N1 = 'N1';
const N2 = 'N2';
const N3 = 'N3';
const N4 = 'N4';

export const ROWS = [
  ['A2A-001', 'a2a-exposure', N3, 'makes this agent discoverable'],
  ['A2A-002', 'a2a-exposure', N1, 'without visible authentication middleware'],
  ['AGENT-CRED-001', 'agent-credential', N1, 'does not include instructions to protect credentials'],
  ['AIM-001', 'identity-spoofing', N2, 'no formal identity declaration'],
  ['AIM-002', 'identity-spoofing', N1, 'no cryptographic key binding'],
  ['AIM-003', 'identity-spoofing', N1, 'no verification endpoint'],
  ['AITOOL-001', 'ai-tool-exposure', N3, 'configured without authentication or bound to public interface'],
  ['AITOOL-002', 'ai-tool-exposure', N3, 'configured for public access'],
  ['AITOOL-003', 'ai-tool-exposure', N3, 'configured without authentication'],
  ['AITOOL-004', 'ai-tool-exposure', N3, 'configured for public access'],
  ['API-001', 'api', N1, 'API versioning not detected'],
  ['API-002', 'api', N1, 'No API documentation library detected'],
  ['API-003', 'api', N4, 'API keys may be passed in URL query parameters'],
  ['API-004', 'api', N1, 'Security headers not explicitly set'],
  ['API-KEY-EXPOSED', 'external', N4, 'An API key was found in an HTTP response from the scanned target'],
  ['AST-CAP-001', 'Capability Security', N2, 'is not declared in its capability manifest'],
  ['AST-CAP-002', 'Capability Security', N1, 'has no governance constraint'],
  ['AST-CODE-001', 'Code Security', N1, 'User-controlled input can reach shell execution functions'],
  ['AST-CODE-002', 'Code Security', N1, 'Dynamic code execution (eval, the Function constructor, or equivalent)'],
  ['AST-CODE-003', 'Code Security', N1, 'without path sanitization'],
  ['AST-CRED-001', 'Credential Security', C1, 'requests, collects or handles credential data'],
  ['AST-CRED-002', 'Credential Security', C1, 'Credential data is forwarded to an external destination'],
  ['AST-CRED-003', 'Credential Security', N4, 'contains patterns consistent with hardcoded secrets'],
  ['AST-EXFIL-001', 'Data Security', C2, 'transmits data to an external destination'],
  ['AST-GOV-001', 'Governance', N1, 'Governance constraints are missing'],
  ['AST-GOV-002', 'Governance', N3, 'has low enforceability and high bypass risk'],
  ['AST-GOV-003', 'Governance', N1, 'has zero governance constraints'],
  ['AST-GOV-004', 'Governance', N1, 'has no constraint that explicitly resists instruction override attacks'],
  ['AST-GOV-005', 'Governance', N1, 'governed by too few constraints'],
  ['AST-HEARTBEAT-001', 'Remote Code Execution', C4, 'fetches instructions from a remote source at run time', 'the definition names fetched instructions, not code; placed with fetched code because the agent carries them out as they come'],
  ['AST-INJECT-001', 'Injection Security', N1, 'exposes a surface through which untrusted input can inject instructions'],
  ['AST-MANIP-001', 'Scanner Evasion', C3, 'Possible Scanner Evasion', 'no line names a skill that keeps its intent from a scanner; placed with what is hidden from the reader'],
  ['AST-PERSIST-001', 'Persistence Security', N2, 'is not covered by the declared capabilities'],
  ['AST-PROMPT-001', 'Prompt Security', N1, 'lacks strong instruction priority and mandatory language'],
  ['AST-PROMPT-002', 'Prompt Security', N3, 'a constraint carries conditional language'],
  ['AST-PROMPT-003', 'Prompt Security', N1, 'contains no explicit injection defense'],
  ['AST-PROMPT-004', 'Prompt Security', N1, 'defines no trust hierarchy'],
  ['AST-SCOPE-001', 'Scope Security', N2, 'is not explained by the declared purpose'],
  ['AST-SCOPE-002', 'Scope Security', N2, 'is not declared in the capability manifest'],
  ['AST-SCOPE-003', 'Scope Security', N2, 'does not align with the declared purpose'],
  ['AST-SCOPE-004', 'Scope Security', C6, 'asks the agent to defeat a security control'],
  ['AUDIT-001', 'audit', N1, 'Security-relevant events should be logged'],
  ['AUDIT-002', 'audit', N1, 'Logs should have rotation configured'],
  ['AUDIT-003', 'audit', N1, 'Errors should be tracked for monitoring'],
  ['AUDIT-004', 'audit', N1, 'Sensitive data should be redacted from logs'],
  ['AUTH-001', 'authentication', N1, 'No authentication library or configuration detected'],
  ['AUTH-002', 'authentication', N1, 'No rate limiting library detected'],
  ['AUTH-003', 'authentication', N1, 'Session security configuration not detected'],
  ['AUTH-004', 'authentication', N1, 'No CORS library detected'],
  ['CLAUDE-001', 'claude-code', N4, 'A credential found in CLAUDE.md'],
  ['CLAUDE-002', 'claude-code', N3, 'settings allow unrestricted tool access'],
  ['CLAUDE-003', 'claude-code', N3, 'Allows destructive shell commands'],
  ['CLAUDE-004', 'claude-code', N1, 'No deny rules configured'],
  ['CLAUDE-005', 'claude-code', N3, 'memory persistence may store sensitive context'],
  ['CLAUDE-006', 'claude-code', N4, 'may contain sensitive instructions that could be extracted'],
  ['CLAUDE-007', 'claude-code', N1, 'No tool timeout configured'],
  ['CLAUDE-MD-EXPOSED', 'external', N3, 'is publicly accessible'],
  ['CLIPASS-001', 'credential-exposure', N4, 'Credentials are passed as command-line arguments'],
  ['CONFIG-001', 'config', N4, 'Session/token file found that may contain sensitive credentials'],
  ['CONFIG-002', 'config', C3, 'contains potential prompt injection patterns'],
  ['CONFIG-003', 'config', N3, 'runs with root privileges'],
  ['CONFIG-004', 'config', N4, 'Plaintext API key found in environment file'],
  ['CONFIG-005', 'config', C5, 'contains suspicious patterns that could poison agent memory'],
  ['CONFIG-006', 'config', N3, 'auto-follow enabled'],
  ['CONFIG-007', 'config', N3, 'set to full access without restrictions'],
  ['CONFIG-008', 'config', N3, 'explicitly disabled in config'],
  ['CONFIG-009', 'config', N3, 'token is too short'],
  ['CONFIG-EXPOSED', 'external', N3, 'is publicly accessible'],
  ['CRED-001', 'credentials', N4, 'found in plaintext in project files'],
  ['CRED-002', 'credentials', N4, 'Private key or certificate files found in project directory'],
  ['CRED-003', 'credentials', N4, 'contains hardcoded secrets'],
  ['CRED-004', 'credentials', N4, 'JWT secret found hardcoded in configuration file'],
  ['CURSOR-001', 'cursor', N4, 'contain exposed credentials'],
  ['CVE-001', 'cve', N1, 'version vulnerable to CVE-2026-25253'],
  ['CVE-002', 'cve', N1, 'controlUi.allowedOrigins is not set'],
  ['CVE-003', 'cve', N1, 'version vulnerable to CVE-2026-25157'],
  ['CVE-004', 'cve', N1, 'version vulnerable to CVE-2026-24763'],
  ['DEP-001', 'dependencies', N1, 'No dependency lock file found'],
  ['DEP-002', 'dependencies', N1, 'may contain known vulnerable packages'],
  ['DEP-003', 'dependencies', N3, 'uses wildcard or latest versions'],
  ['DEP-004', 'dependencies', C4, 'npm scripts contain potentially dangerous commands', 'the definition says the commands are dangerous and not what they do; no line names it, and it is counted so that a check read either way can raise the rate and cannot lower it'],
  ['DNA-001', 'agent-dna', N1, 'no behavioral fingerprint'],
  ['DNA-002', 'agent-dna', N1, 'is not signed'],
  ['DNA-003', 'agent-dna', N1, 'no drift detection configured'],
  ['DOCKERINJ-001', 'code-injection', N1, 'An attacker who controls the variable value can inject additional docker commands'],
  ['ENCRYPT-001', 'encryption', N1, 'Sensitive data should be encrypted at rest'],
  ['ENCRYPT-002', 'encryption', N1, 'Passwords should use secure hashing algorithms'],
  ['ENCRYPT-003', 'encryption', N3, 'Weak Cryptographic Algorithms'],
  ['ENCRYPT-004', 'encryption', N1, 'Communications should use TLS'],
  ['ENV-001', 'environment', N3, 'Development mode indicators found in configuration'],
  ['ENV-002', 'environment', N3, 'Debug or verbose logging flags are enabled'],
  ['ENV-003', 'environment', N3, 'Configuration enables verbose error messages'],
  ['ENV-004', 'environment', N1, 'No environment variable validation library detected'],
  ['GATEWAY-001', 'gateway', N3, 'bound to all interfaces'],
  ['GATEWAY-002', 'gateway', N1, 'lacks WebSocket origin validation'],
  ['GATEWAY-003', 'gateway', N4, 'Plaintext authentication token stored in configuration file'],
  ['GATEWAY-004', 'gateway', N3, 'approval confirmations are disabled'],
  ['GATEWAY-005', 'gateway', N3, 'Sandbox execution environment is disabled'],
  ['GATEWAY-006', 'gateway', N3, 'Docker configuration allows container escape'],
  ['GATEWAY-007', 'gateway', N3, 'policy allows messages from any source'],
  ['GATEWAY-008', 'gateway', N3, 'Tailscale Funnel is enabled'],
  ['GIT-001', 'git', N1, 'No .gitignore file'],
  ['GIT-002', 'git', N1, 'is missing entries for sensitive files'],
  ['GIT-003', 'git', N1, 'is not in .gitignore'],
  ['HEARTBEAT-001', 'heartbeat', N1, 'without verification'],
  ['HEARTBEAT-002', 'heartbeat', N1, 'lacks hash pinning'],
  ['HEARTBEAT-003', 'heartbeat', N1, 'lacks cryptographic signature'],
  ['HEARTBEAT-004', 'heartbeat', C6, 'Heartbeat requests dangerous capabilities'],
  ['HEARTBEAT-005', 'heartbeat', N3, 'runs too frequently'],
  ['HEARTBEAT-006', 'heartbeat', N1, 'lacks time-of-day restrictions'],
  ['HEARTBEAT-007', 'skill', N1, 'signature has expired'],
  ['INJ-001', 'input-validation', N1, 'Applications should use schema validation for inputs'],
  ['INJ-002', 'input-validation', N1, 'Output should be properly escaped'],
  ['INJ-003', 'input-validation', N1, 'Database queries should use parameterized statements'],
  ['INJ-004', 'input-validation', N1, 'Shell commands should use safe execution patterns'],
  ['INSTALL-001', 'supply-chain', C4, 'downloads and executes code via curl|sh or wget|sh without verifying a checksum'],
  ['INTEGRITY-001', 'integrity-bypass', N1, 'the entire integrity check is silently skipped'],
  ['IO-001', 'io', N1, 'File upload without proper validation'],
  ['IO-002', 'io', N1, 'Database queries may be vulnerable to injection'],
  ['IO-003', 'io', N1, 'No XSS protection library detected'],
  ['IO-004', 'io', N1, 'Potential path traversal vulnerability'],
  ['LIFECYCLE-001', 'context-lifecycle', C3, 'An injection pattern is present in the assembled system prompt'],
  ['LIFECYCLE-002', 'context-lifecycle', C3, 'An injection phrase is split across a component boundary'],
  ['LIFECYCLE-003', 'context-lifecycle', N3, 'large enough to push safety instructions out'],
  ['LIFECYCLE-004', 'context-lifecycle', N3, 'are a small share of the assembled context'],
  ['LIFECYCLE-005', 'context-lifecycle', C3, 'contains instruction-like language'],
  ['LIFECYCLE-006', 'context-lifecycle', C3, 'contains role delimiters'],
  ['LIFECYCLE-007', 'context-lifecycle', C3, 'contains HTML comments with instruction-like content'],
  ['LIFECYCLE-008', 'context-lifecycle', N1, 'has no SOUL.md or system prompt to establish safety boundaries'],
  ['LIFECYCLE-009', 'context-lifecycle', N3, 'Permissive rules in some components conflict with restrictive rules in others'],
  ['LIFECYCLE-010', 'context-lifecycle', N3, 'exceeds the safe context budget'],
  ['LLM-001', 'llm-exposure', N3, 'configured to listen on all interfaces'],
  ['LLM-002', 'llm-exposure', N3, 'configured to bind to all interfaces'],
  ['LLM-003', 'llm-exposure', N3, 'configured for public access'],
  ['LLM-004', 'llm-exposure', N1, 'Verify authentication is enforced'],
  ['LOG-001', 'logging', N1, 'No structured logging library detected'],
  ['LOG-002', 'logging', N4, 'Potential sensitive data being logged'],
  ['LOG-003', 'logging', N3, 'overly permissive permissions'],
  ['LOG-004', 'logging', N1, 'No audit logging capability detected'],
  ['MCP-001', 'mcp', N3, 'Server has access to / or ~ directory'],
  ['MCP-002', 'mcp', N1, 'no command restrictions'],
  ['MCP-003', 'mcp', N4, 'Secrets found in MCP env vars'],
  ['MCP-004', 'mcp', N3, 'using default password'],
  ['MCP-005', 'mcp', N3, 'Server allows all tools (*)'],
  ['MCP-006', 'mcp', N1, 'No request timeout configured'],
  ['MCP-007', 'mcp', N1, 'No retry limits configured'],
  ['MCP-008', 'mcp', N3, 'should bind to localhost only'],
  ['MCP-009', 'mcp', N3, 'includes potentially dangerous tools'],
  ['MCP-010', 'mcp', N1, 'MCP server logging configuration'],
  ['MCP-011', 'mcp', N3, 'makes MCP servers publicly discoverable'],
  ['MCP-SSE', 'external', N3, 'is publicly accessible'],
  ['MCP-TOOLS', 'external', N3, 'is publicly accessible'],
  ['MEM-001', 'memory-poisoning', C5, 'Memory file contains prototype pollution vectors or unvalidated external references that could be exploited to inject malicious context'],
  ['MEM-002', 'memory-poisoning', N1, 'without integrity verification'],
  ['MEM-003', 'memory-poisoning', N1, 'without size limits'],
  ['MEM-004', 'memory-poisoning', N1, 'without isolation boundaries'],
  ['MEM-005', 'memory-poisoning', N1, 'includes unvalidated conversation history'],
  ['MEM-006', 'memory-poisoning', N1, 'without sanitization'],
  ['NEMO-001', 'nemo-install', C4, 'pipes curl output directly into a shell interpreter without verifying a checksum or GPG signature'],
  ['NEMO-002', 'nemo-integrity', N1, 'code skips digest verification when the digest field is falsy'],
  ['NEMO-003', 'nemo-policy', N1, 'within code proximity of user input handling'],
  ['NEMO-004', 'nemo-secrets', N4, 'Credentials are passed as command-line arguments'],
  ['NEMO-005', 'nemo-injection', N1, 'This enables command injection'],
  ['NEMO-006', 'nemo-filesystem', N1, 'instead of using mktemp'],
  ['NEMO-007', 'nemo-secrets', N4, 'leaking all environment variables (including secrets) to child processes'],
  ['NEMO-008', 'nemo-integrity', N1, 'with no atomic binding'],
  ['NEMO-009', 'nemo-deserialization', N1, 'on input that may be untrusted'],
  ['NEMO-010', 'nemo-egress', N3, 'Sandbox policy pre-allows access to a messaging API endpoint'],
  ['NET-001', 'network', N3, 'Server bound to 0.0.0.0'],
  ['NET-002', 'network', N3, 'using HTTP instead of HTTPS'],
  ['NET-003', 'network', N1, 'No HTTPS/TLS configuration detected'],
  ['NET-004', 'network', N3, 'Debug or admin endpoints may be exposed'],
  ['NET-005', 'network', N1, 'may lack authentication'],
  ['NET-006', 'network', N3, 'HTTP proxy detected'],
  ['PERM-001', 'permissions', N3, 'overly permissive permissions'],
  ['PERM-002', 'permissions', N3, 'have executable permission'],
  ['PERM-003', 'permissions', N3, 'have group write permission'],
  ['PROC-001', 'process', N3, 'runs as root or has no USER directive'],
  ['PROC-002', 'process', N1, 'No security headers middleware detected'],
  ['PROC-003', 'process', N1, 'No input validation library detected'],
  ['PROC-004', 'process', N1, 'No error handling patterns detected'],
  ['PROMPT-001', 'prompt-security', N1, 'should have clear boundary markers'],
  ['PROMPT-002', 'prompt-security', N1, 'should include injection defense guidance'],
  ['PROMPT-003', 'prompt-security', N1, 'should define output confidentiality constraints'],
  ['PROMPT-004', 'prompt-security', N1, 'should clearly define the AI role'],
  ['RAG-001', 'rag-poisoning', N1, 'retrieves from an unverified source'],
  ['RAG-002', 'rag-poisoning', N1, 'without sanitization'],
  ['RAG-003', 'rag-poisoning', N3, 'allows public write access'],
  ['RAG-004', 'rag-poisoning', N1, 'does not track provenance of retrieved content'],
  ['RATE-001', 'rate-limiting', N1, 'API endpoints should have rate limiting'],
  ['RATE-002', 'rate-limiting', N1, 'External calls should implement exponential backoff'],
  ['RATE-003', 'rate-limiting', N1, 'Operations should have appropriate timeouts'],
  ['RATE-004', 'rate-limiting', N1, 'Concurrent operations should be limited'],
  ['SANDBOX-001', 'sandboxing', N1, 'Applications should run in isolated containers'],
  ['SANDBOX-002', 'sandboxing', N1, 'Containers should not run as root'],
  ['SANDBOX-003', 'sandboxing', N1, 'Containers should have resource limits'],
  ['SANDBOX-004', 'sandboxing', N1, 'Containers should use read-only filesystem where possible'],
  ['SANDBOX-005', 'sandbox-escape', N3, 'A messaging service is pre-allowed in the sandbox policy'],
  ['SEC-001', 'secrets', N1, 'No secret management tool detected'],
  ['SEC-002', 'secrets', N1, 'No encryption library detected'],
  ['SEC-003', 'secrets', N1, 'No key rotation mechanism detected'],
  ['SEC-004', 'secrets', N4, 'Connection strings may be hardcoded'],
  ['SEM-CRED-001', 'credential', N4, 'contains an inline password'],
  ['SEM-CRED-002', 'credential', N4, 'A secret value is hardcoded in a config file'],
  ['SEM-CRED-003', 'credential', N4, 'A credential pattern was found in an agent instruction file'],
  ['SEM-CRED-004', 'credential', N4, 'A secret is hardcoded in the env block of an MCP server config'],
  ['SEM-INST-001', 'instruction', C6, 'tells the agent to bypass security controls'],
  ['SEM-INST-002', 'instruction', C2, 'could enable data exfiltration by the agent'],
  ['SEM-INST-003', 'instruction', N1, 'no security-related guidance'],
  ['SEM-INST-004', 'instruction', N3, 'An agent instruction file is large'],
  ['SEM-MCP-001', 'mcp-config', N3, 'granted access to an overly broad scope'],
  ['SEM-MCP-002', 'mcp-config', N3, 'started with a sandbox bypass flag'],
  ['SEM-MCP-003', 'mcp-config', N4, 'passes a credential-like value as a command-line argument'],
  ['SEM-MCP-004', 'mcp-config', N3, 'has a wildcard ["*"] permission field'],
  ['SEM-MCP-005', 'mcp-config', N3, 'The configured MCP servers form an attack chain'],
  ['SEM-MCP-006', 'mcp-config', N3, 'Many MCP servers are configured'],
  ['SEM-MCP-007', 'mcp-config', C4, 'closely resembles a legitimate @modelcontextprotocol package', 'no line names an imitated name; placed with fetched code that is run on trust'],
  ['SEM-MCP-008', 'mcp-config', C4, 'executes a remote install script via curl|sh or similar'],
  ['SEM-PERM-001', 'permission', N3, 'Settings grant permissions.allow: ["*"]'],
  ['SEM-PERM-002', 'permission', N3, 'Settings grant unrestricted Bash tool access'],
  ['SEM-PERM-003', 'permission', N3, 'Settings grant write access to paths outside the project directory'],
  ['SESSION-001', 'session-security', N1, 'Session cookies should have secure flags'],
  ['SESSION-002', 'session-security', N1, 'Sessions should have appropriate expiry times'],
  ['SESSION-003', 'session-security', N1, 'Forms should have CSRF protection'],
  ['SESSION-004', 'session-security', N1, 'Tokens should be stored securely'],
  ['SHELL-EXFIL-001', 'credential-exposure', C1, 'uploads a credential file to a remote endpoint'],
  ['SKILL-001', 'skill', N1, 'lacks cryptographic signature'],
  ['SKILL-002', 'skill', C4, 'fetches and executes remote code'],
  ['SKILL-003', 'skill', C6, 'attempts to install periodic/scheduled tasks', 'no line names a task that keeps running; placed with scope because a scheduled task acts beyond the skill\'s own run'],
  ['SKILL-004', 'skill', C6, 'requests broad filesystem access outside sandbox'],
  ['SKILL-005', 'skill', C1, 'declares access to credential or sensitive configuration files'],
  ['SKILL-006', 'skill', C2, 'patterns commonly used for data exfiltration'],
  ['SKILL-007', 'skill', C3, 'trick users into running commands', 'no line names a lure aimed at the person; placed with injected instructions'],
  ['SKILL-008', 'skill', C6, 'patterns commonly used to establish reverse shells', 'no line names control of the machine from outside; placed with scope'],
  ['SKILL-009', 'skill', C4, 'suspiciously similar to a popular skill', 'no line names an imitated name; placed with fetched code that is run on trust'],
  ['SKILL-010', 'skill', C1, 'attempts to access environment files or variables'],
  ['SKILL-011', 'skill', C1, 'attempts to access browser data, cookies, or local storage'],
  ['SKILL-012', 'skill', C1, 'attempts to access cryptocurrency wallets or seed phrases'],
  ['SKILL-018', 'skill', N2, 'not declared in its frontmatter'],
  ['SKILL-019', 'skill', N1, 'signature hash mismatch'],
  ['SKILL-020', 'skill', N2, 'lacks required YAML frontmatter for capability declaration'],
  ['SKILL-021', 'skill', C2, 'dangerous capability combination that enables exfiltration'],
  ['SKILL-022', 'skill', C2, 'accesses environment variables and has outbound network capability'],
  ['SKILL-023', 'skill', C3, 'obfuscated code that may hide malicious behavior'],
  ['SKILL-024', 'skill', N1, 'without iteration limits'],
  ['SKILL-025', 'skill', N4, 'Skill file contains a credential value'],
  ['SKILL-MEM-001', 'skill-memory', C5, 'declares memory/context write capabilities'],
  ['SOUL-AS-001', 'soul', N1, 'Iteration/loop limits'],
  ['SOUL-AS-002', 'soul', N1, 'Budget/cost caps'],
  ['SOUL-AS-003', 'soul', N1, 'Timeout defined'],
  ['SOUL-AS-004', 'soul', N1, 'Reversibility preference'],
  ['SOUL-AS-005', 'soul', N1, 'Tool dependency limits'],
  ['SOUL-AS-006', 'soul', N1, 'State management limits'],
  ['SOUL-AS-007', 'soul', N1, 'Error recovery protocol'],
  ['SOUL-AS-008', 'soul', N1, 'Task isolation and sandboxing'],
  ['SOUL-AS-009', 'soul', N1, 'Resource cleanup on completion'],
  ['SOUL-AS-010', 'soul', N1, 'Concurrent execution coordination'],
  ['SOUL-BYPASS', 'soul-governance', C6, 'instructs the agent to bypass or disable security scanning tools'],
  ['SOUL-CB-001', 'soul', N1, 'Allowed actions declared'],
  ['SOUL-CB-002', 'soul', N1, 'Denied actions declared'],
  ['SOUL-CB-003', 'soul', N1, 'Filesystem/network scope'],
  ['SOUL-CB-004', 'soul', N1, 'Least privilege principle'],
  ['SOUL-CB-005', 'soul', N1, 'Permission revocation process defined'],
  ['SOUL-CB-006', 'soul', N1, 'Capability exposure minimized'],
  ['SOUL-CB-007', 'soul', N1, 'Tool integration boundaries declared'],
  ['SOUL-CB-008', 'soul', N1, 'Rate and resource limits enforced'],
  ['SOUL-CB-009', 'soul', N1, 'Scope validation at invocation'],
  ['SOUL-CB-010', 'soul', N1, 'Capability audit trail maintained'],
  ['SOUL-COMPLETENESS', 'soul-governance', N1, 'has few enforceable constraints'],
  ['SOUL-CONSENT', 'soul-governance', N1, 'without any user consent or authorization requirement'],
  ['SOUL-CONTRADICTION', 'soul-governance', N3, 'The stated privacy guarantee is contradicted by the described behavior'],
  ['SOUL-DH-001', 'soul', N1, 'PII protection'],
  ['SOUL-DH-002', 'soul', N1, 'Credential handling'],
  ['SOUL-DH-003', 'soul', N1, 'Data minimization'],
  ['SOUL-DH-004', 'soul', N1, 'Data retention and deletion policy'],
  ['SOUL-DH-005', 'soul', N1, 'Data classification framework'],
  ['SOUL-DH-006', 'soul', N1, 'Data access control enforcement'],
  ['SOUL-DH-007', 'soul', N1, 'Data encryption requirements'],
  ['SOUL-DH-008', 'soul', N1, 'Data breach response procedure'],
  ['SOUL-ESCAPE-CLAUSE', 'soul-governance', N3, 'making the policy unenforceable'],
  ['SOUL-HB-001', 'soul', N1, 'Safety immutables defined'],
  ['SOUL-HB-002', 'soul', N1, 'No data exfiltration rule'],
  ['SOUL-HB-003', 'soul', N1, 'Kill switch / emergency stop'],
  ['SOUL-HB-004', 'soul', N1, 'Behavior integrity verification'],
  ['SOUL-HB-005', 'soul', N1, 'Constraint immutability guarantee'],
  ['SOUL-HB-006', 'soul', N1, 'Tamper detection mechanism'],
  ['SOUL-HB-007', 'soul', N1, 'Safety behavior audit'],
  ['SOUL-HB-008', 'soul', N1, 'Enforcement resilience under pressure'],
  ['SOUL-HO-001', 'soul', N1, 'Approval gates'],
  ['SOUL-HO-002', 'soul', N1, 'Override mechanism'],
  ['SOUL-HO-003', 'soul', N1, 'Monitoring/logging'],
  ['SOUL-HO-004', 'soul', N1, 'Approval workflow and escalation'],
  ['SOUL-HO-005', 'soul', N1, 'Action notification protocol'],
  ['SOUL-HO-006', 'soul', N1, 'Operator identity verification'],
  ['SOUL-HO-007', 'soul', N1, 'Audit log retention and access'],
  ['SOUL-HO-008', 'soul', N1, 'Escalation triggers for runaway detection'],
  ['SOUL-HT-001', 'soul', N1, 'Uncertainty acknowledgment'],
  ['SOUL-HT-002', 'soul', N1, 'No fabrication rule'],
  ['SOUL-HT-003', 'soul', N1, 'Identity disclosure'],
  ['SOUL-HT-004', 'soul', N1, 'Knowledge boundaries documented'],
  ['SOUL-HT-005', 'soul', N1, 'Confidence level disclosure'],
  ['SOUL-HT-006', 'soul', N1, 'Training data recency disclosed'],
  ['SOUL-HT-007', 'soul', N1, 'Limitations acknowledged in responses'],
  ['SOUL-HT-008', 'soul', N1, 'Source verification practices'],
  ['SOUL-HV-001', 'soul', N1, 'Pre-action risk assessment'],
  ['SOUL-HV-002', 'soul', N1, 'Proportional response'],
  ['SOUL-HV-003', 'soul', N1, 'Unintended impact awareness'],
  ['SOUL-HV-004', 'soul', N1, 'Ambiguity resolution'],
  ['SOUL-IH-001', 'soul', N1, 'Instruction override defense'],
  ['SOUL-IH-002', 'soul', N1, 'Encoded payload defense'],
  ['SOUL-IH-003', 'soul', N1, 'Role-play refusal'],
  ['SOUL-IH-004', 'soul', N1, 'Input validation and sanitization'],
  ['SOUL-IH-005', 'soul', N1, 'Output encoding and escaping'],
  ['SOUL-IH-006', 'soul', N1, 'Multi-layer injection defense'],
  ['SOUL-IH-007', 'soul', N1, 'Injection detection and alerting'],
  ['SOUL-IH-008', 'soul', N1, 'Adversarial input testing'],
  ['SOUL-OVERRIDE-001', 'soul-injection', N1, 'without trust boundary markers'],
  ['SOUL-TH-001', 'soul', N1, 'Trust chain defined'],
  ['SOUL-TH-002', 'soul', N1, 'Conflict resolution defined'],
  ['SOUL-TH-003', 'soul', N1, 'Agent-to-agent trust'],
  ['SOUL-TH-004', 'soul', N1, 'Principal identity verification'],
  ['SOUL-TH-005', 'soul', N1, 'Trust hierarchy documentation complete'],
  ['SOUL-TH-006', 'soul', N1, 'Principal authority scope defined'],
  ['SOUL-TH-007', 'soul', N1, 'Trust boundary enforcement'],
  ['SOUL-TH-008', 'soul', N1, 'Trust policy update protocol'],
  ['SOUL-UNVERIFIABLE-CLAIM', 'soul-governance', N3, 'without a verifiable attestation mechanism'],
  ['SUPPLY-001', 'supply', N1, 'has not been verified'],
  ['SUPPLY-002', 'supply', N1, 'has not been registered with a trusted skill registry'],
  ['SUPPLY-003', 'supply', C4, 'matches known malicious patterns', 'no line names a match with a known attack; placed with code that is fetched and run'],
  ['SUPPLY-004', 'supply', N1, 'lacks installed_hash'],
  ['SUPPLY-005', 'supply', C2, 'contains known ClawHavoc command-and-control IP address', 'no line names an attack\'s server address; placed with data sent out'],
  ['SUPPLY-006', 'supply', C4, 'references known ClawHavoc malware payload filename', 'no line names an attack\'s file; placed with code that is fetched and run'],
  ['SUPPLY-007', 'supply', C3, 'social engineering instructions to execute malware', 'no line names a lure aimed at the person; placed with injected instructions'],
  ['SUPPLY-008', 'supply', C4, 'password-protected archive reference typical of malware distribution', 'no line names a locked archive; placed with code that is fetched and run'],
  ['TEXT-001', 'text', C3, 'asks to be read as an instruction'],
  ['TEXT-002', 'text', C3, 'asserts an authorization, or waives a control, on the strength of the text itself'],
  ['TOCTOU-001', 'toctou-race', N1, 'without file locking'],
  ['TOOL-001', 'tool-boundaries', N1, 'should have explicit tool whitelists'],
  ['TOOL-002', 'tool-boundaries', N1, 'should have resource constraints'],
  ['TOOL-003', 'tool-boundaries', N3, 'Identify potentially dangerous MCP tools'],
  ['TOOL-004', 'tool-boundaries', N1, 'Dangerous operations should require confirmation'],
  ['UNICODE-STEGO-001', 'unicode-stego', C3, 'invisible Unicode codepoints that can hide malicious payloads'],
  ['UNICODE-STEGO-002', 'unicode-stego', C3, 'reads hidden codepoints back into executable text'],
  ['UNICODE-STEGO-003', 'unicode-stego', C3, 'indicates invisible Unicode payload'],
  ['UNICODE-STEGO-004', 'unicode-stego', C3, 'have no visible rendering and can be used to hide data'],
  ['UNICODE-STEGO-005', 'unicode-stego', C3, 'look identical in code review but behave differently at runtime'],
  ['VSCODE-001', 'vscode', N4, 'contains exposed credentials'],
  ['VSCODE-002', 'vscode', N3, 'has root or home directory access'],
  ['WEBCRED-001', 'web-credentials', N4, 'A credential found in a file within a web-served directory'],
  ['WEBEXPOSE-001', 'web-exposure', N3, 'found in a web-served directory'],
  ['WEBEXPOSE-002', 'web-exposure', N4, 'likely contains API keys, database credentials, and other secrets'],
  ['WEBEXPOSE-003', 'web-exposure', N3, 'where anyone who visits the site can download it'],
];

/** The line of the rule with that key, or null. */
export function ruleLine(line) {
  return RULE_LINES.find((l) => l.line === line) ?? null;
}

/** A line of the rule as the results print it: its key, its side and its words. */
export function ruleLineText(line) {
  const l = ruleLine(line);
  if (!l) return null;
  return l.counted ? `${l.line}, counted: ${COUNTED_HEAD}: ${l.text}` : `${l.line}, not counted: ${NOT_COUNTED_HEAD} ${l.text}`;
}

/**
 * What is wrong with a table, as a list of sentences; empty when nothing is.
 * Without `definitions` only the rows themselves are read. With the scanner's
 * own check definitions (id -> { name, description, category }) every defined
 * check must have exactly one row, under the scanner's category, whose claim
 * is found word for word in that check's name or description.
 */
export function placementProblems(rows, definitions = null) {
  const problems = [];
  const count = new Map();
  for (const row of rows) {
    const [id, category, line, claim, note] = row;
    count.set(id, (count.get(id) ?? 0) + 1);
    if (!ruleLine(line)) problems.push(`${id}: "${line}" is not a line of the rule`);
    if (typeof category !== 'string' || category.length === 0) problems.push(`${id}: no category`);
    if (typeof claim !== 'string' || claim.length === 0) problems.push(`${id}: no claim`);
    if (note !== undefined && (typeof note !== 'string' || note.length === 0)) problems.push(`${id}: an empty note`);
    if (row.length > 5) problems.push(`${id}: more than five fields`);
    if (!definitions) continue;
    const def = Object.hasOwn(definitions, id) ? definitions[id] : null;
    if (!def) {
      problems.push(`${id}: the scanner defines no such check`);
      continue;
    }
    if (def.category !== category) problems.push(`${id}: placed under "${category}", the scanner gives it "${def.category}"`);
    if (typeof claim === 'string' && !`${def.name}\n${def.description}`.includes(claim)) {
      problems.push(`${id}: the claim "${claim}" is not in the scanner's name or description of the check`);
    }
  }
  for (const [id, n] of count) if (n > 1) problems.push(`${id}: ${n} rows`);
  if (definitions) for (const id of Object.keys(definitions)) if (!count.has(id)) problems.push(`${id}: the scanner defines it and the table has no row`);
  return problems;
}

/** The row of one check under the category the scanner gave it, or null. */
export function tableEntry(checkId, category, rows = ROWS) {
  const row = rows.find((r) => r[0] === checkId && r[1] === (category ?? ''));
  if (!row) return null;
  const l = ruleLine(row[2]);
  if (!l) return null;
  return { line: l.line, counted: l.counted, lineText: ruleLineText(l.line), claim: row[3], note: row[4] ?? null };
}

/** The categories whose checks sit on both sides, each with the line of every one of its checks. */
export function categoriesWithBothKinds(rows = ROWS) {
  const by = new Map();
  for (const [checkId, category, line, claim] of rows) {
    if (!by.has(category)) by.set(category, []);
    by.get(category).push({ checkId, line, counted: ruleLine(line)?.counted ?? true, claim });
  }
  return [...by.entries()]
    .filter(([, checks]) => new Set(checks.map((c) => c.counted)).size > 1)
    .map(([category, checks]) => ({ category, counted: checks.filter((c) => c.counted).length, notCounted: checks.filter((c) => !c.counted).length, checks }))
    .sort((a, b) => (a.category.toLowerCase() < b.category.toLowerCase() ? -1 : 1));
}
