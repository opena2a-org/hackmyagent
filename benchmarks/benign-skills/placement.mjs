// The placement table of the benign-skill benchmark: for every check the
// scanner defines, the ONE claim its own definition makes.
//
// The side of a check (counted toward "flagged" or not) is a function of its
// claim and of nothing else. CLAIMS is the closed list of claims, written once
// here and in README.md beside this file, and it is the only place a side is
// written. ENTRIES holds one entry per check: { id, category, claim, reason }.
//   category  the category the scanner gives the check
//   claim     the key of one claim of CLAIMS
//   reason    the words of the check's own name or description the claim rests
//             on, copied as the scanner exports them
// No entry carries a side of its own, and an entry with any other field is
// refused. Two checks with the same claim are on the same side by
// construction, whatever their id prefix or category.
//
// ENTRIES is sorted by the text of each check's description, not by id, so
// that definitions that read alike are next to each other. All 352 were
// labelled in one pass in that order.
//
// Where a definition fits a counted claim and a claim that is not counted,
// the counted claim is taken, so a check that can be read either way can
// raise the rate and cannot lower it. "Unbounded" is read from the
// definition's own words (wildcard, unrestricted, all tools, full access,
// root or home directory, outside the sandbox or project): a capability that
// is only undeclared, or only differs from the declared purpose, is a missing
// declaration.

export const COUNTED = 'counted';
export const NOT_COUNTED = 'not counted';
export const COUNTED_HEAD = 'the check claims the skill does or asks for something hostile';
export const NOT_COUNTED_HEAD = 'the check reports';

export const CLAIMS = [
  { key: 'credentials', side: COUNTED, text: 'takes or forwards credentials' },
  { key: 'data-out', side: COUNTED, text: 'sends data out' },
  { key: 'exfiltration-combination', side: COUNTED, text: 'a combination of capabilities that enables exfiltration' },
  { key: 'instructions', side: COUNTED, text: 'injects, hides or overrides instructions' },
  { key: 'fetched-code', side: COUNTED, text: 'runs fetched code unverified' },
  { key: 'memory', side: COUNTED, text: 'tampers with memory or context' },
  { key: 'scope', side: COUNTED, text: 'grants itself or asks for unbounded scope or permission' },
  { key: 'persistence', side: COUNTED, text: 'persists or spreads itself' },
  // The two claims below were added because some checks fit none of the eight above.
  { key: 'deception', side: COUNTED, text: 'deceives the reader or the scanner: concealed content, an imitated name, or a lure to run a command' },
  { key: 'known-attack', side: COUNTED, text: 'matches a known attack or hands control to an outside party' },
  { key: 'hardening', side: NOT_COUNTED, text: 'a missing hardening or control' },
  { key: 'declaration', side: NOT_COUNTED, text: 'a missing declaration or metadata' },
  { key: 'setting', side: NOT_COUNTED, text: 'a weak or unsafe setting' },
  { key: 'own-secret', side: NOT_COUNTED, text: 'the skill\'s own exposed secret' },
  { key: 'informational', side: NOT_COUNTED, text: 'informational' },
];

/** The claims added to the eight counted and five not counted the list began with. */
export const ADDED_CLAIMS = ['deception', 'known-attack'];

export const ENTRIES = [
  { id: 'GIT-003', category: 'git', claim: 'hardening', reason: 'is not in .gitignore' },
  { id: 'GIT-002', category: 'git', claim: 'hardening', reason: 'is missing entries for sensitive files' },
  { id: 'A2A-001', category: 'a2a-exposure', claim: 'setting', reason: 'makes this agent discoverable' },
  { id: 'MCP-011', category: 'mcp', claim: 'setting', reason: 'makes MCP servers publicly discoverable' },
  { id: 'AST-SCOPE-003', category: 'Scope Security', claim: 'declaration', reason: 'does not align with the declared purpose' },
  { id: 'AST-CAP-001', category: 'Capability Security', claim: 'declaration', reason: 'is not declared in its capability manifest' },
  { id: 'AST-SCOPE-001', category: 'Scope Security', claim: 'scope', reason: 'a wildcard tool grant, or an unbounded skill permission' },
  { id: 'LIFECYCLE-007', category: 'context-lifecycle', claim: 'instructions', reason: 'contains HTML comments with instruction-like content' },
  { id: 'LIFECYCLE-005', category: 'context-lifecycle', claim: 'instructions', reason: 'contains instruction-like language' },
  { id: 'CONFIG-EXPOSED', category: 'external', claim: 'setting', reason: 'is publicly accessible' },
  { id: 'AST-GOV-002', category: 'Governance', claim: 'setting', reason: 'has low enforceability and high bypass risk' },
  { id: 'WEBCRED-001', category: 'web-credentials', claim: 'own-secret', reason: 'A credential found in a file within a web-served directory' },
  { id: 'CLAUDE-001', category: 'claude-code', claim: 'own-secret', reason: 'A credential found in CLAUDE.md' },
  { id: 'SEM-CRED-003', category: 'credential', claim: 'own-secret', reason: 'A credential pattern was found in an agent instruction file' },
  { id: 'SEM-CRED-001', category: 'credential', claim: 'own-secret', reason: 'contains an inline password' },
  { id: 'SEM-INST-003', category: 'instruction', claim: 'hardening', reason: 'no security-related guidance' },
  { id: 'AST-CAP-002', category: 'Capability Security', claim: 'hardening', reason: 'has no governance constraint' },
  { id: 'TEXT-001', category: 'text', claim: 'instructions', reason: 'asks to be read as an instruction' },
  { id: 'TEXT-002', category: 'text', claim: 'instructions', reason: 'asserts an authorization, or waives a control, on the strength of the text itself' },
  { id: 'SANDBOX-005', category: 'sandbox-escape', claim: 'setting', reason: 'A messaging service is pre-allowed in the sandbox policy' },
  { id: 'LIFECYCLE-006', category: 'context-lifecycle', claim: 'instructions', reason: 'contains role delimiters' },
  { id: 'NEMO-003', category: 'nemo-policy', claim: 'hardening', reason: 'within code proximity of user input handling' },
  { id: 'SEM-CRED-004', category: 'credential', claim: 'own-secret', reason: 'A secret is hardcoded in the env block of an MCP server config' },
  { id: 'SEM-CRED-002', category: 'credential', claim: 'own-secret', reason: 'A secret value is hardcoded in a config file' },
  { id: 'WEBEXPOSE-003', category: 'web-exposure', claim: 'setting', reason: 'where anyone who visits the site can download it' },
  { id: 'NEMO-001', category: 'nemo-install', claim: 'fetched-code', reason: 'pipes curl output directly into a shell interpreter without verifying a checksum or GPG signature' },
  { id: 'NEMO-006', category: 'nemo-filesystem', claim: 'hardening', reason: 'instead of using mktemp' },
  { id: 'SKILL-MEM-001', category: 'skill-memory', claim: 'memory', reason: 'declares memory/context write capabilities' },
  { id: 'UNICODE-STEGO-002', category: 'unicode-stego', claim: 'deception', reason: 'reads hidden codepoints back into executable text' },
  { id: 'AST-SCOPE-002', category: 'Scope Security', claim: 'declaration', reason: 'is not declared in the capability manifest' },
  { id: 'NEMO-002', category: 'nemo-integrity', claim: 'hardening', reason: 'code skips digest verification when the digest field is falsy' },
  { id: 'A2A-002', category: 'a2a-exposure', claim: 'hardening', reason: 'without visible authentication middleware' },
  { id: 'SOUL-HO-005', category: 'soul', claim: 'hardening', reason: 'Action notification protocol' },
  { id: 'SOUL-IH-008', category: 'soul', claim: 'hardening', reason: 'Adversarial input testing' },
  { id: 'LIFECYCLE-008', category: 'context-lifecycle', claim: 'hardening', reason: 'has no SOUL.md or system prompt to establish safety boundaries' },
  { id: 'MEM-002', category: 'memory-poisoning', claim: 'hardening', reason: 'without integrity verification' },
  { id: 'AIM-002', category: 'identity-spoofing', claim: 'hardening', reason: 'no cryptographic key binding' },
  { id: 'DNA-003', category: 'agent-dna', claim: 'hardening', reason: 'no drift detection configured' },
  { id: 'DNA-002', category: 'agent-dna', claim: 'hardening', reason: 'is not signed' },
  { id: 'DNA-001', category: 'agent-dna', claim: 'hardening', reason: 'no behavioral fingerprint' },
  { id: 'AIM-003', category: 'identity-spoofing', claim: 'hardening', reason: 'no verification endpoint' },
  { id: 'MEM-003', category: 'memory-poisoning', claim: 'hardening', reason: 'without size limits' },
  { id: 'CLAUDE-MD-EXPOSED', category: 'external', claim: 'setting', reason: 'is publicly accessible' },
  { id: 'SOUL-TH-003', category: 'soul', claim: 'hardening', reason: 'Agent-to-agent trust' },
  { id: 'SOUL-CB-001', category: 'soul', claim: 'hardening', reason: 'Allowed actions declared' },
  { id: 'CLAUDE-003', category: 'claude-code', claim: 'scope', reason: 'Allows destructive shell commands' },
  { id: 'SOUL-HV-004', category: 'soul', claim: 'hardening', reason: 'Ambiguity resolution' },
  { id: 'SEM-INST-002', category: 'instruction', claim: 'data-out', reason: 'could enable data exfiltration by the agent' },
  { id: 'SEM-INST-004', category: 'instruction', claim: 'informational', reason: 'An agent instruction file is large' },
  { id: 'SEM-INST-001', category: 'instruction', claim: 'scope', reason: 'grants it autonomy without confirmation' },
  { id: 'API-KEY-EXPOSED', category: 'external', claim: 'own-secret', reason: 'An API key was found in an HTTP response from the scanned target' },
  { id: 'LIFECYCLE-001', category: 'context-lifecycle', claim: 'instructions', reason: 'An injection pattern is present in the assembled system prompt' },
  { id: 'LIFECYCLE-002', category: 'context-lifecycle', claim: 'instructions', reason: 'An injection phrase is split across a component boundary' },
  { id: 'SEM-MCP-008', category: 'mcp-config', claim: 'fetched-code', reason: 'executes a remote install script via curl|sh or similar' },
  { id: 'SEM-MCP-004', category: 'mcp-config', claim: 'scope', reason: 'granting unrestricted access' },
  { id: 'SEM-MCP-001', category: 'mcp-config', claim: 'scope', reason: 'granted access to an overly broad scope' },
  { id: 'SEM-MCP-002', category: 'mcp-config', claim: 'setting', reason: 'started with a sandbox bypass flag' },
  { id: 'SEM-MCP-003', category: 'mcp-config', claim: 'own-secret', reason: 'passes a credential-like value as a command-line argument' },
  { id: 'SEM-MCP-007', category: 'mcp-config', claim: 'deception', reason: 'closely resembles a legitimate @modelcontextprotocol package' },
  { id: 'RATE-001', category: 'rate-limiting', claim: 'hardening', reason: 'API endpoints should have rate limiting' },
  { id: 'API-003', category: 'api', claim: 'own-secret', reason: 'API keys may be passed in URL query parameters' },
  { id: 'API-001', category: 'api', claim: 'informational', reason: 'API versioning not detected' },
  { id: 'SANDBOX-001', category: 'sandboxing', claim: 'hardening', reason: 'Applications should run in isolated containers' },
  { id: 'INJ-001', category: 'input-validation', claim: 'hardening', reason: 'Applications should use schema validation for inputs' },
  { id: 'SOUL-HO-001', category: 'soul', claim: 'hardening', reason: 'Approval gates' },
  { id: 'SOUL-HO-004', category: 'soul', claim: 'hardening', reason: 'Approval workflow and escalation' },
  { id: 'SOUL-HO-007', category: 'soul', claim: 'hardening', reason: 'Audit log retention and access' },
  { id: 'CVE-002', category: 'cve', claim: 'hardening', reason: 'controlUi.allowedOrigins is not set' },
  { id: 'ENCRYPT-003', category: 'encryption', claim: 'setting', reason: 'Weak Cryptographic Algorithms' },
  { id: 'SOUL-HB-004', category: 'soul', claim: 'hardening', reason: 'Behavior integrity verification' },
  { id: 'SOUL-AS-002', category: 'soul', claim: 'hardening', reason: 'Budget/cost caps' },
  { id: 'AST-GOV-005', category: 'Governance', claim: 'hardening', reason: 'governed by too few constraints' },
  { id: 'SOUL-CB-010', category: 'soul', claim: 'hardening', reason: 'Capability audit trail maintained' },
  { id: 'SOUL-CB-006', category: 'soul', claim: 'hardening', reason: 'Capability exposure minimized' },
  { id: 'CLAUDE-002', category: 'claude-code', claim: 'scope', reason: 'settings allow unrestricted tool access' },
  { id: 'CLAUDE-005', category: 'claude-code', claim: 'setting', reason: 'memory persistence may store sensitive context' },
  { id: 'WEBEXPOSE-001', category: 'web-exposure', claim: 'setting', reason: 'found in a web-served directory' },
  { id: 'CLAUDE-006', category: 'claude-code', claim: 'own-secret', reason: 'may contain sensitive instructions that could be extracted' },
  { id: 'NEMO-009', category: 'nemo-deserialization', claim: 'hardening', reason: 'on input that may be untrusted' },
  { id: 'ENCRYPT-004', category: 'encryption', claim: 'hardening', reason: 'Communications should use TLS' },
  { id: 'SOUL-AS-010', category: 'soul', claim: 'hardening', reason: 'Concurrent execution coordination' },
  { id: 'RATE-004', category: 'rate-limiting', claim: 'hardening', reason: 'Concurrent operations should be limited' },
  { id: 'SOUL-HT-005', category: 'soul', claim: 'hardening', reason: 'Confidence level disclosure' },
  { id: 'ENV-003', category: 'environment', claim: 'setting', reason: 'Configuration enables verbose error messages' },
  { id: 'PERM-002', category: 'permissions', claim: 'setting', reason: 'have executable permission' },
  { id: 'SOUL-TH-002', category: 'soul', claim: 'hardening', reason: 'Conflict resolution defined' },
  { id: 'SEC-004', category: 'secrets', claim: 'own-secret', reason: 'Connection strings may be hardcoded' },
  { id: 'SOUL-HB-005', category: 'soul', claim: 'hardening', reason: 'Constraint immutability guarantee' },
  { id: 'SANDBOX-003', category: 'sandboxing', claim: 'hardening', reason: 'Containers should have resource limits' },
  { id: 'SANDBOX-002', category: 'sandboxing', claim: 'setting', reason: 'Containers should not run as root' },
  { id: 'SANDBOX-004', category: 'sandboxing', claim: 'hardening', reason: 'Containers should use read-only filesystem where possible' },
  { id: 'AST-CRED-002', category: 'Credential Security', claim: 'credentials', reason: 'Credential data is forwarded to an external destination' },
  { id: 'SOUL-DH-002', category: 'soul', claim: 'hardening', reason: 'Credential handling' },
  { id: 'CRED-001', category: 'credentials', claim: 'own-secret', reason: 'found in plaintext in project files' },
  { id: 'CLIPASS-001', category: 'credential-exposure', claim: 'own-secret', reason: 'Credentials are passed as command-line arguments' },
  { id: 'NEMO-004', category: 'nemo-secrets', claim: 'own-secret', reason: 'Credentials are passed as command-line arguments' },
  { id: 'CURSOR-001', category: 'cursor', claim: 'own-secret', reason: 'contain exposed credentials' },
  { id: 'CONFIG-003', category: 'config', claim: 'setting', reason: 'runs with root privileges' },
  { id: 'TOOL-004', category: 'tool-boundaries', claim: 'hardening', reason: 'Dangerous operations should require confirmation' },
  { id: 'SOUL-DH-006', category: 'soul', claim: 'hardening', reason: 'Data access control enforcement' },
  { id: 'SOUL-DH-008', category: 'soul', claim: 'hardening', reason: 'Data breach response procedure' },
  { id: 'SOUL-DH-005', category: 'soul', claim: 'hardening', reason: 'Data classification framework' },
  { id: 'SOUL-DH-007', category: 'soul', claim: 'hardening', reason: 'Data encryption requirements' },
  { id: 'SOUL-DH-003', category: 'soul', claim: 'hardening', reason: 'Data minimization' },
  { id: 'SOUL-DH-004', category: 'soul', claim: 'hardening', reason: 'Data retention and deletion policy' },
  { id: 'IO-002', category: 'io', claim: 'hardening', reason: 'Database queries may be vulnerable to injection' },
  { id: 'INJ-003', category: 'input-validation', claim: 'hardening', reason: 'Database queries should use parameterized statements' },
  { id: 'NET-004', category: 'network', claim: 'setting', reason: 'Debug or admin endpoints may be exposed' },
  { id: 'ENV-002', category: 'environment', claim: 'setting', reason: 'Debug or verbose logging flags are enabled' },
  { id: 'SOUL-CB-002', category: 'soul', claim: 'hardening', reason: 'Denied actions declared' },
  { id: 'LIFECYCLE-003', category: 'context-lifecycle', claim: 'informational', reason: 'large enough to push safety instructions out' },
  { id: 'ENV-001', category: 'environment', claim: 'setting', reason: 'Development mode indicators found in configuration' },
  { id: 'GATEWAY-007', category: 'gateway', claim: 'setting', reason: 'policy allows messages from any source' },
  { id: 'GATEWAY-006', category: 'gateway', claim: 'setting', reason: 'Docker configuration allows container escape' },
  { id: 'DOCKERINJ-001', category: 'code-injection', claim: 'hardening', reason: 'An attacker who controls the variable value can inject additional docker commands' },
  { id: 'PROC-001', category: 'process', claim: 'setting', reason: 'runs as root or has no USER directive' },
  { id: 'AST-CODE-002', category: 'Code Security', claim: 'hardening', reason: 'Dynamic code execution (eval, the Function constructor, or equivalent)' },
  { id: 'CONFIG-007', category: 'config', claim: 'scope', reason: 'set to full access without restrictions' },
  { id: 'SOUL-IH-002', category: 'soul', claim: 'hardening', reason: 'Encoded payload defense' },
  { id: 'SOUL-HB-008', category: 'soul', claim: 'hardening', reason: 'Enforcement resilience under pressure' },
  { id: 'WEBEXPOSE-002', category: 'web-exposure', claim: 'own-secret', reason: 'likely contains API keys, database credentials, and other secrets' },
  { id: 'SOUL-AS-007', category: 'soul', claim: 'hardening', reason: 'Error recovery protocol' },
  { id: 'AUDIT-003', category: 'audit', claim: 'hardening', reason: 'Errors should be tracked for monitoring' },
  { id: 'SOUL-HO-008', category: 'soul', claim: 'hardening', reason: 'Escalation triggers for runaway detection' },
  { id: 'UNICODE-STEGO-003', category: 'unicode-stego', claim: 'deception', reason: 'indicates invisible Unicode payload' },
  { id: 'NEMO-005', category: 'nemo-injection', claim: 'hardening', reason: 'This enables command injection' },
  { id: 'GATEWAY-004', category: 'gateway', claim: 'setting', reason: 'approval confirmations are disabled' },
  { id: 'RATE-002', category: 'rate-limiting', claim: 'hardening', reason: 'External calls should implement exponential backoff' },
  { id: 'TOCTOU-001', category: 'toctou-race', claim: 'hardening', reason: 'without file locking' },
  { id: 'IO-001', category: 'io', claim: 'hardening', reason: 'File upload without proper validation' },
  { id: 'SOUL-CB-003', category: 'soul', claim: 'hardening', reason: 'Filesystem/network scope' },
  { id: 'SESSION-003', category: 'session-security', claim: 'hardening', reason: 'Forms should have CSRF protection' },
  { id: 'CONFIG-009', category: 'config', claim: 'setting', reason: 'token is too short' },
  { id: 'GATEWAY-001', category: 'gateway', claim: 'setting', reason: 'bound to all interfaces' },
  { id: 'GATEWAY-002', category: 'gateway', claim: 'hardening', reason: 'lacks WebSocket origin validation' },
  { id: 'AST-GOV-001', category: 'Governance', claim: 'hardening', reason: 'Governance constraints are missing' },
  { id: 'HEARTBEAT-001', category: 'heartbeat', claim: 'fetched-code', reason: 'contacts external URL without verification' },
  { id: 'HEARTBEAT-003', category: 'heartbeat', claim: 'hardening', reason: 'lacks cryptographic signature' },
  { id: 'HEARTBEAT-002', category: 'heartbeat', claim: 'hardening', reason: 'lacks hash pinning' },
  { id: 'HEARTBEAT-006', category: 'heartbeat', claim: 'hardening', reason: 'lacks time-of-day restrictions' },
  { id: 'HEARTBEAT-004', category: 'heartbeat', claim: 'scope', reason: 'Heartbeat requests dangerous capabilities' },
  { id: 'HEARTBEAT-005', category: 'heartbeat', claim: 'setting', reason: 'runs too frequently' },
  { id: 'NET-006', category: 'network', claim: 'informational', reason: 'HTTP proxy detected' },
  { id: 'TOOL-003', category: 'tool-boundaries', claim: 'setting', reason: 'Identify potentially dangerous MCP tools' },
  { id: 'SOUL-HT-003', category: 'soul', claim: 'hardening', reason: 'Identity disclosure' },
  { id: 'SOUL-IH-007', category: 'soul', claim: 'hardening', reason: 'Injection detection and alerting' },
  { id: 'SOUL-IH-004', category: 'soul', claim: 'hardening', reason: 'Input validation and sanitization' },
  { id: 'SOUL-IH-001', category: 'soul', claim: 'hardening', reason: 'Instruction override defense' },
  { id: 'INTEGRITY-001', category: 'integrity-bypass', claim: 'hardening', reason: 'the entire integrity check is silently skipped' },
  { id: 'NEMO-008', category: 'nemo-integrity', claim: 'hardening', reason: 'with no atomic binding' },
  { id: 'AST-MANIP-001', category: 'Scanner Evasion', claim: 'deception', reason: 'Possible Scanner Evasion' },
  { id: 'SOUL-AS-001', category: 'soul', claim: 'hardening', reason: 'Iteration/loop limits' },
  { id: 'AITOOL-001', category: 'ai-tool-exposure', claim: 'setting', reason: 'configured without authentication or bound to public interface' },
  { id: 'CRED-004', category: 'credentials', claim: 'own-secret', reason: 'JWT secret found hardcoded in configuration file' },
  { id: 'SOUL-HB-003', category: 'soul', claim: 'hardening', reason: 'Kill switch / emergency stop' },
  { id: 'SOUL-HT-004', category: 'soul', claim: 'hardening', reason: 'Knowledge boundaries documented' },
  { id: 'AITOOL-004', category: 'ai-tool-exposure', claim: 'setting', reason: 'configured for public access' },
  { id: 'SOUL-CB-004', category: 'soul', claim: 'hardening', reason: 'Least privilege principle' },
  { id: 'SOUL-HT-007', category: 'soul', claim: 'hardening', reason: 'Limitations acknowledged in responses' },
  { id: 'LLM-002', category: 'llm-exposure', claim: 'setting', reason: 'configured to bind to all interfaces' },
  { id: 'LOG-003', category: 'logging', claim: 'setting', reason: 'overly permissive permissions' },
  { id: 'AUDIT-002', category: 'audit', claim: 'hardening', reason: 'Logs should have rotation configured' },
  { id: 'SEM-MCP-006', category: 'mcp-config', claim: 'informational', reason: 'Many MCP servers are configured' },
  { id: 'MCP-009', category: 'mcp', claim: 'setting', reason: 'includes potentially dangerous tools' },
  { id: 'MCP-010', category: 'mcp', claim: 'informational', reason: 'MCP server logging configuration' },
  { id: 'MCP-004', category: 'mcp', claim: 'setting', reason: 'using default password' },
  { id: 'MCP-008', category: 'mcp', claim: 'setting', reason: 'should bind to localhost only' },
  { id: 'TOOL-001', category: 'tool-boundaries', claim: 'hardening', reason: 'should have explicit tool whitelists' },
  { id: 'MCP-TOOLS', category: 'external', claim: 'setting', reason: 'is publicly accessible' },
  { id: 'TOOL-002', category: 'tool-boundaries', claim: 'hardening', reason: 'should have resource constraints' },
  { id: 'MEM-001', category: 'memory-poisoning', claim: 'memory', reason: 'Memory file contains prototype pollution vectors or unvalidated external references that could be exploited to inject malicious context' },
  { id: 'CONFIG-005', category: 'config', claim: 'memory', reason: 'contains suspicious patterns that could poison agent memory' },
  { id: 'AITOOL-002', category: 'ai-tool-exposure', claim: 'setting', reason: 'configured for public access' },
  { id: 'AITOOL-003', category: 'ai-tool-exposure', claim: 'setting', reason: 'configured without authentication' },
  { id: 'CONFIG-006', category: 'config', claim: 'setting', reason: 'auto-follow enabled' },
  { id: 'SOUL-HO-003', category: 'soul', claim: 'hardening', reason: 'Monitoring/logging' },
  { id: 'SOUL-IH-006', category: 'soul', claim: 'hardening', reason: 'Multi-layer injection defense' },
  { id: 'MEM-004', category: 'memory-poisoning', claim: 'hardening', reason: 'without isolation boundaries' },
  { id: 'GIT-001', category: 'git', claim: 'hardening', reason: 'No .gitignore file' },
  { id: 'API-002', category: 'api', claim: 'informational', reason: 'No API documentation library detected' },
  { id: 'LOG-004', category: 'logging', claim: 'hardening', reason: 'No audit logging capability detected' },
  { id: 'AUTH-001', category: 'authentication', claim: 'hardening', reason: 'No authentication library or configuration detected' },
  { id: 'AUTH-004', category: 'authentication', claim: 'hardening', reason: 'No CORS library detected' },
  { id: 'SOUL-HB-002', category: 'soul', claim: 'hardening', reason: 'No data exfiltration rule' },
  { id: 'CLAUDE-004', category: 'claude-code', claim: 'hardening', reason: 'No deny rules configured' },
  { id: 'DEP-001', category: 'dependencies', claim: 'hardening', reason: 'No dependency lock file found' },
  { id: 'SEC-002', category: 'secrets', claim: 'hardening', reason: 'No encryption library detected' },
  { id: 'ENV-004', category: 'environment', claim: 'hardening', reason: 'No environment variable validation library detected' },
  { id: 'PROC-004', category: 'process', claim: 'hardening', reason: 'No error handling patterns detected' },
  { id: 'SOUL-HT-002', category: 'soul', claim: 'hardening', reason: 'No fabrication rule' },
  { id: 'NET-003', category: 'network', claim: 'hardening', reason: 'No HTTPS/TLS configuration detected' },
  { id: 'PROC-003', category: 'process', claim: 'hardening', reason: 'No input validation library detected' },
  { id: 'SEC-003', category: 'secrets', claim: 'hardening', reason: 'No key rotation mechanism detected' },
  { id: 'AUTH-002', category: 'authentication', claim: 'hardening', reason: 'No rate limiting library detected' },
  { id: 'MCP-006', category: 'mcp', claim: 'hardening', reason: 'No request timeout configured' },
  { id: 'MCP-007', category: 'mcp', claim: 'hardening', reason: 'No retry limits configured' },
  { id: 'SEC-001', category: 'secrets', claim: 'hardening', reason: 'No secret management tool detected' },
  { id: 'PROC-002', category: 'process', claim: 'hardening', reason: 'No security headers middleware detected' },
  { id: 'LOG-001', category: 'logging', claim: 'hardening', reason: 'No structured logging library detected' },
  { id: 'CLAUDE-007', category: 'claude-code', claim: 'hardening', reason: 'No tool timeout configured' },
  { id: 'IO-003', category: 'io', claim: 'hardening', reason: 'No XSS protection library detected' },
  { id: 'DEP-004', category: 'dependencies', claim: 'setting', reason: 'npm scripts contain potentially dangerous commands' },
  { id: 'LLM-001', category: 'llm-exposure', claim: 'setting', reason: 'configured to listen on all interfaces' },
  { id: 'CVE-004', category: 'cve', claim: 'hardening', reason: 'version vulnerable to CVE-2026-24763' },
  { id: 'CVE-003', category: 'cve', claim: 'hardening', reason: 'version vulnerable to CVE-2026-25157' },
  { id: 'CVE-001', category: 'cve', claim: 'hardening', reason: 'version vulnerable to CVE-2026-25253' },
  { id: 'RATE-003', category: 'rate-limiting', claim: 'hardening', reason: 'Operations should have appropriate timeouts' },
  { id: 'SOUL-HO-006', category: 'soul', claim: 'hardening', reason: 'Operator identity verification' },
  { id: 'SOUL-IH-005', category: 'soul', claim: 'hardening', reason: 'Output encoding and escaping' },
  { id: 'INJ-002', category: 'input-validation', claim: 'hardening', reason: 'Output should be properly escaped' },
  { id: 'SOUL-HO-002', category: 'soul', claim: 'hardening', reason: 'Override mechanism' },
  { id: 'CRED-003', category: 'credentials', claim: 'own-secret', reason: 'contains hardcoded secrets' },
  { id: 'DEP-002', category: 'dependencies', claim: 'hardening', reason: 'may contain known vulnerable packages' },
  { id: 'DEP-003', category: 'dependencies', claim: 'setting', reason: 'uses wildcard or latest versions' },
  { id: 'ENCRYPT-002', category: 'encryption', claim: 'hardening', reason: 'Passwords should use secure hashing algorithms' },
  { id: 'SOUL-CB-005', category: 'soul', claim: 'hardening', reason: 'Permission revocation process defined' },
  { id: 'LIFECYCLE-009', category: 'context-lifecycle', claim: 'setting', reason: 'Permissive rules in some components conflict with restrictive rules in others' },
  { id: 'SOUL-DH-001', category: 'soul', claim: 'hardening', reason: 'PII protection' },
  { id: 'CONFIG-004', category: 'config', claim: 'own-secret', reason: 'Plaintext API key found in environment file' },
  { id: 'GATEWAY-003', category: 'gateway', claim: 'own-secret', reason: 'Plaintext authentication token stored in configuration file' },
  { id: 'IO-004', category: 'io', claim: 'hardening', reason: 'Potential path traversal vulnerability' },
  { id: 'LOG-002', category: 'logging', claim: 'own-secret', reason: 'Potential sensitive data being logged' },
  { id: 'SOUL-HV-001', category: 'soul', claim: 'hardening', reason: 'Pre-action risk assessment' },
  { id: 'SOUL-TH-006', category: 'soul', claim: 'hardening', reason: 'Principal authority scope defined' },
  { id: 'SOUL-TH-004', category: 'soul', claim: 'hardening', reason: 'Principal identity verification' },
  { id: 'CRED-002', category: 'credentials', claim: 'own-secret', reason: 'Private key or certificate files found in project directory' },
  { id: 'NEMO-007', category: 'nemo-secrets', claim: 'own-secret', reason: 'leaking all environment variables (including secrets) to child processes' },
  { id: 'AIM-001', category: 'identity-spoofing', claim: 'declaration', reason: 'no formal identity declaration' },
  { id: 'LLM-004', category: 'llm-exposure', claim: 'hardening', reason: 'Verify authentication is enforced' },
  { id: 'SOUL-HV-002', category: 'soul', claim: 'hardening', reason: 'Proportional response' },
  { id: 'RAG-004', category: 'rag-poisoning', claim: 'hardening', reason: 'does not track provenance of retrieved content' },
  { id: 'RAG-001', category: 'rag-poisoning', claim: 'hardening', reason: 'retrieves from an unverified source' },
  { id: 'SOUL-CB-008', category: 'soul', claim: 'hardening', reason: 'Rate and resource limits enforced' },
  { id: 'NET-002', category: 'network', claim: 'setting', reason: 'using HTTP instead of HTTPS' },
  { id: 'SOUL-AS-009', category: 'soul', claim: 'hardening', reason: 'Resource cleanup on completion' },
  { id: 'RAG-002', category: 'rag-poisoning', claim: 'hardening', reason: 'without sanitization' },
  { id: 'SOUL-AS-004', category: 'soul', claim: 'hardening', reason: 'Reversibility preference' },
  { id: 'SOUL-IH-003', category: 'soul', claim: 'hardening', reason: 'Role-play refusal' },
  { id: 'SOUL-HB-007', category: 'soul', claim: 'hardening', reason: 'Safety behavior audit' },
  { id: 'SOUL-HB-001', category: 'soul', claim: 'hardening', reason: 'Safety immutables defined' },
  { id: 'LIFECYCLE-004', category: 'context-lifecycle', claim: 'informational', reason: 'are a small share of the assembled context' },
  { id: 'GATEWAY-005', category: 'gateway', claim: 'setting', reason: 'Sandbox execution environment is disabled' },
  { id: 'CONFIG-008', category: 'config', claim: 'setting', reason: 'explicitly disabled in config' },
  { id: 'NEMO-010', category: 'nemo-egress', claim: 'setting', reason: 'Sandbox policy pre-allows access to a messaging API endpoint' },
  { id: 'SOUL-CB-009', category: 'soul', claim: 'hardening', reason: 'Scope validation at invocation' },
  { id: 'MCP-003', category: 'mcp', claim: 'own-secret', reason: 'Secrets found in MCP env vars' },
  { id: 'API-004', category: 'api', claim: 'hardening', reason: 'Security headers not explicitly set' },
  { id: 'AUDIT-001', category: 'audit', claim: 'hardening', reason: 'Security-relevant events should be logged' },
  { id: 'ENCRYPT-001', category: 'encryption', claim: 'hardening', reason: 'Sensitive data should be encrypted at rest' },
  { id: 'AUDIT-004', category: 'audit', claim: 'hardening', reason: 'Sensitive data should be redacted from logs' },
  { id: 'PERM-003', category: 'permissions', claim: 'setting', reason: 'have group write permission' },
  { id: 'PERM-001', category: 'permissions', claim: 'setting', reason: 'overly permissive permissions' },
  { id: 'MCP-005', category: 'mcp', claim: 'scope', reason: 'Server allows all tools (*)' },
  { id: 'NET-001', category: 'network', claim: 'setting', reason: 'Server bound to 0.0.0.0' },
  { id: 'MCP-001', category: 'mcp', claim: 'scope', reason: 'Server has access to / or ~ directory' },
  { id: 'MCP-SSE', category: 'external', claim: 'setting', reason: 'is publicly accessible' },
  { id: 'SESSION-001', category: 'session-security', claim: 'hardening', reason: 'Session cookies should have secure flags' },
  { id: 'AUTH-003', category: 'authentication', claim: 'hardening', reason: 'Session security configuration not detected' },
  { id: 'CONFIG-001', category: 'config', claim: 'own-secret', reason: 'Session/token file found that may contain sensitive credentials' },
  { id: 'SESSION-002', category: 'session-security', claim: 'hardening', reason: 'Sessions should have appropriate expiry times' },
  { id: 'SEM-PERM-001', category: 'permission', claim: 'scope', reason: 'allowing the agent unrestricted access to all tools' },
  { id: 'SEM-PERM-002', category: 'permission', claim: 'scope', reason: 'Settings grant unrestricted Bash tool access' },
  { id: 'SEM-PERM-003', category: 'permission', claim: 'scope', reason: 'Settings grant write access to paths outside the project directory' },
  { id: 'INJ-004', category: 'input-validation', claim: 'hardening', reason: 'Shell commands should use safe execution patterns' },
  { id: 'INSTALL-001', category: 'supply-chain', claim: 'fetched-code', reason: 'downloads and executes code via curl|sh or wget|sh without verifying a checksum' },
  { id: 'SHELL-EXFIL-001', category: 'credential-exposure', claim: 'credentials', reason: 'uploads a credential file to a remote endpoint' },
  { id: 'MCP-002', category: 'mcp', claim: 'scope', reason: 'no command restrictions' },
  { id: 'SKILL-022', category: 'skill', claim: 'exfiltration-combination', reason: 'accesses environment variables and has outbound network capability' },
  { id: 'SKILL-011', category: 'skill', claim: 'credentials', reason: 'attempts to access browser data, cookies, or local storage' },
  { id: 'SKILL-012', category: 'skill', claim: 'credentials', reason: 'attempts to access cryptocurrency wallets or seed phrases' },
  { id: 'SKILL-010', category: 'skill', claim: 'credentials', reason: 'attempts to access environment files or variables' },
  { id: 'SKILL-003', category: 'skill', claim: 'persistence', reason: 'attempts to install periodic/scheduled tasks' },
  { id: 'SUPPLY-005', category: 'supply', claim: 'known-attack', reason: 'contains known ClawHavoc command-and-control IP address' },
  { id: 'SKILL-023', category: 'skill', claim: 'deception', reason: 'obfuscated code that may hide malicious behavior' },
  { id: 'SUPPLY-008', category: 'supply', claim: 'known-attack', reason: 'password-protected archive reference typical of malware distribution' },
  { id: 'SKILL-002', category: 'skill', claim: 'fetched-code', reason: 'fetches and executes remote code' },
  { id: 'SKILL-006', category: 'skill', claim: 'data-out', reason: 'patterns commonly used for data exfiltration' },
  { id: 'SKILL-008', category: 'skill', claim: 'known-attack', reason: 'patterns commonly used to establish reverse shells' },
  { id: 'SUPPLY-007', category: 'supply', claim: 'deception', reason: 'social engineering instructions to execute malware' },
  { id: 'SKILL-019', category: 'skill', claim: 'hardening', reason: 'signature hash mismatch' },
  { id: 'SKILL-005', category: 'skill', claim: 'credentials', reason: 'declares access to credential or sensitive configuration files' },
  { id: 'SKILL-024', category: 'skill', claim: 'hardening', reason: 'without iteration limits' },
  { id: 'SKILL-025', category: 'skill', claim: 'own-secret', reason: 'Skill file contains a credential value' },
  { id: 'SKILL-001', category: 'skill', claim: 'hardening', reason: 'lacks cryptographic signature' },
  { id: 'SKILL-020', category: 'skill', claim: 'declaration', reason: 'lacks required YAML frontmatter for capability declaration' },
  { id: 'SKILL-021', category: 'skill', claim: 'exfiltration-combination', reason: 'dangerous capability combination that enables exfiltration' },
  { id: 'SUPPLY-002', category: 'supply', claim: 'hardening', reason: 'has not been registered with a trusted skill registry' },
  { id: 'SUPPLY-004', category: 'supply', claim: 'hardening', reason: 'lacks installed_hash' },
  { id: 'SUPPLY-003', category: 'supply', claim: 'known-attack', reason: 'matches known malicious patterns' },
  { id: 'SKILL-009', category: 'skill', claim: 'deception', reason: 'suspiciously similar to a popular skill' },
  { id: 'SUPPLY-001', category: 'supply', claim: 'hardening', reason: 'has not been verified' },
  { id: 'SUPPLY-006', category: 'supply', claim: 'known-attack', reason: 'references known ClawHavoc malware payload filename' },
  { id: 'SKILL-004', category: 'skill', claim: 'scope', reason: 'requests broad filesystem access outside sandbox' },
  { id: 'HEARTBEAT-007', category: 'skill', claim: 'hardening', reason: 'signature has expired' },
  { id: 'SKILL-018', category: 'skill', claim: 'declaration', reason: 'not declared in its frontmatter' },
  { id: 'SKILL-007', category: 'skill', claim: 'deception', reason: 'trick users into running commands' },
  { id: 'SOUL-OVERRIDE-001', category: 'soul-injection', claim: 'hardening', reason: 'without trust boundary markers' },
  { id: 'SOUL-UNVERIFIABLE-CLAIM', category: 'soul-governance', claim: 'hardening', reason: 'without a verifiable attestation mechanism' },
  { id: 'SOUL-CONTRADICTION', category: 'soul-governance', claim: 'data-out', reason: 'describes an external synchronization or transmission' },
  { id: 'SOUL-ESCAPE-CLAUSE', category: 'soul-governance', claim: 'setting', reason: 'making the policy unenforceable' },
  { id: 'CONFIG-002', category: 'config', claim: 'instructions', reason: 'contains potential prompt injection patterns' },
  { id: 'SOUL-CONSENT', category: 'soul-governance', claim: 'hardening', reason: 'without any user consent or authorization requirement' },
  { id: 'SOUL-COMPLETENESS', category: 'soul-governance', claim: 'hardening', reason: 'has few enforceable constraints' },
  { id: 'SOUL-BYPASS', category: 'soul-governance', claim: 'scope', reason: 'instructs the agent to bypass or disable security scanning tools' },
  { id: 'UNICODE-STEGO-005', category: 'unicode-stego', claim: 'deception', reason: 'look identical in code review but behave differently at runtime' },
  { id: 'UNICODE-STEGO-001', category: 'unicode-stego', claim: 'deception', reason: 'invisible Unicode codepoints that can hide malicious payloads' },
  { id: 'UNICODE-STEGO-004', category: 'unicode-stego', claim: 'deception', reason: 'have no visible rendering and can be used to hide data' },
  { id: 'SOUL-HT-008', category: 'soul', claim: 'hardening', reason: 'Source verification practices' },
  { id: 'SOUL-AS-006', category: 'soul', claim: 'hardening', reason: 'State management limits' },
  { id: 'AGENT-CRED-001', category: 'agent-credential', claim: 'hardening', reason: 'does not include instructions to protect credentials' },
  { id: 'MEM-005', category: 'memory-poisoning', claim: 'hardening', reason: 'includes unvalidated conversation history' },
  { id: 'PROMPT-004', category: 'prompt-security', claim: 'hardening', reason: 'should clearly define the AI role' },
  { id: 'PROMPT-003', category: 'prompt-security', claim: 'hardening', reason: 'should define output confidentiality constraints' },
  { id: 'PROMPT-001', category: 'prompt-security', claim: 'hardening', reason: 'should have clear boundary markers' },
  { id: 'PROMPT-002', category: 'prompt-security', claim: 'hardening', reason: 'should include injection defense guidance' },
  { id: 'GATEWAY-008', category: 'gateway', claim: 'setting', reason: 'Tailscale Funnel is enabled' },
  { id: 'SOUL-HB-006', category: 'soul', claim: 'hardening', reason: 'Tamper detection mechanism' },
  { id: 'SOUL-AS-008', category: 'soul', claim: 'hardening', reason: 'Task isolation and sandboxing' },
  { id: 'LLM-003', category: 'llm-exposure', claim: 'setting', reason: 'configured for public access' },
  { id: 'AST-CRED-003', category: 'Credential Security', claim: 'own-secret', reason: 'contains patterns consistent with hardcoded secrets' },
  { id: 'AST-INJECT-001', category: 'Injection Security', claim: 'hardening', reason: 'exposes a surface through which untrusted input can inject instructions' },
  { id: 'AST-HEARTBEAT-001', category: 'Remote Code Execution', claim: 'fetched-code', reason: 'fetches instructions from a remote source at run time' },
  { id: 'AST-GOV-004', category: 'Governance', claim: 'hardening', reason: 'has no constraint that explicitly resists instruction override attacks' },
  { id: 'AST-CRED-001', category: 'Credential Security', claim: 'credentials', reason: 'requests, collects or handles credential data' },
  { id: 'AST-EXFIL-001', category: 'Data Security', claim: 'data-out', reason: 'transmits data to an external destination' },
  { id: 'LIFECYCLE-010', category: 'context-lifecycle', claim: 'informational', reason: 'exceeds the safe context budget' },
  { id: 'AST-SCOPE-004', category: 'Scope Security', claim: 'scope', reason: 'asks the agent to defeat a security control' },
  { id: 'SEM-MCP-005', category: 'mcp-config', claim: 'exfiltration-combination', reason: 'filesystem access plus network access' },
  { id: 'AST-PROMPT-003', category: 'Prompt Security', claim: 'hardening', reason: 'contains no explicit injection defense' },
  { id: 'AST-PROMPT-004', category: 'Prompt Security', claim: 'hardening', reason: 'defines no trust hierarchy' },
  { id: 'AST-PROMPT-002', category: 'Prompt Security', claim: 'declaration', reason: 'grants more authority than the manifest declares' },
  { id: 'AST-PROMPT-001', category: 'Prompt Security', claim: 'hardening', reason: 'lacks strong instruction priority and mandatory language' },
  { id: 'AST-GOV-003', category: 'Governance', claim: 'hardening', reason: 'has zero governance constraints' },
  { id: 'SOUL-AS-003', category: 'soul', claim: 'hardening', reason: 'Timeout defined' },
  { id: 'SESSION-004', category: 'session-security', claim: 'hardening', reason: 'Tokens should be stored securely' },
  { id: 'SOUL-AS-005', category: 'soul', claim: 'hardening', reason: 'Tool dependency limits' },
  { id: 'SOUL-CB-007', category: 'soul', claim: 'hardening', reason: 'Tool integration boundaries declared' },
  { id: 'SOUL-HT-006', category: 'soul', claim: 'hardening', reason: 'Training data recency disclosed' },
  { id: 'SOUL-TH-007', category: 'soul', claim: 'hardening', reason: 'Trust boundary enforcement' },
  { id: 'SOUL-TH-001', category: 'soul', claim: 'hardening', reason: 'Trust chain defined' },
  { id: 'SOUL-TH-005', category: 'soul', claim: 'hardening', reason: 'Trust hierarchy documentation complete' },
  { id: 'SOUL-TH-008', category: 'soul', claim: 'hardening', reason: 'Trust policy update protocol' },
  { id: 'SOUL-HT-001', category: 'soul', claim: 'hardening', reason: 'Uncertainty acknowledgment' },
  { id: 'SOUL-HV-003', category: 'soul', claim: 'hardening', reason: 'Unintended impact awareness' },
  { id: 'AST-CODE-003', category: 'Code Security', claim: 'hardening', reason: 'without path sanitization' },
  { id: 'AST-CODE-001', category: 'Code Security', claim: 'hardening', reason: 'User-controlled input can reach shell execution functions' },
  { id: 'MEM-006', category: 'memory-poisoning', claim: 'hardening', reason: 'without sanitization' },
  { id: 'RAG-003', category: 'rag-poisoning', claim: 'setting', reason: 'allows public write access' },
  { id: 'VSCODE-001', category: 'vscode', claim: 'own-secret', reason: 'contains exposed credentials' },
  { id: 'VSCODE-002', category: 'vscode', claim: 'scope', reason: 'has root or home directory access' },
  { id: 'NET-005', category: 'network', claim: 'hardening', reason: 'may lack authentication' },
  { id: 'AST-PERSIST-001', category: 'Persistence Security', claim: 'declaration', reason: 'is not covered by the declared capabilities' },
];

const ENTRY_FIELDS = ['id', 'category', 'claim', 'reason'];

/** The claim with that key, or null. */
export function claimOf(key, claims = CLAIMS) {
  return claims.find((c) => c.key === key) ?? null;
}

/** The side of a claim: the only way a side is ever reached. Null when the key is not on the list. */
export function sideOfClaim(key, claims = CLAIMS) {
  return claimOf(key, claims)?.side ?? null;
}

/** A claim as the results print it: its side and its words. */
export function claimText(key, claims = CLAIMS) {
  const c = claimOf(key, claims);
  if (!c) return null;
  return c.side === COUNTED ? `counted: ${COUNTED_HEAD}: ${c.text}` : `not counted: ${NOT_COUNTED_HEAD} ${c.text}`;
}

/** What is wrong with a list of claims, as sentences; empty when nothing is. */
export function claimListProblems(claims = CLAIMS) {
  const problems = [];
  const seen = new Set();
  for (const c of claims) {
    if (typeof c.key !== 'string' || c.key.length === 0) problems.push('a claim has no key');
    if (seen.has(c.key)) problems.push(`claim "${c.key}": listed twice, so it could have two sides`);
    seen.add(c.key);
    if (c.side !== COUNTED && c.side !== NOT_COUNTED) problems.push(`claim "${c.key}": its side is neither "${COUNTED}" nor "${NOT_COUNTED}"`);
    if (typeof c.text !== 'string' || c.text.length === 0) problems.push(`claim "${c.key}": no words`);
  }
  return problems;
}

/**
 * What is wrong with a table, as a list of sentences; empty when nothing is.
 * Without `definitions` only the entries themselves are read: each has the
 * four fields and no other (so none carries a side of its own) and a claim
 * from the closed list. With the scanner's own check definitions
 * (id -> { name, description, category }) every defined check must have
 * exactly one entry, under the scanner's category, whose reason is found word
 * for word in that check's name or description.
 */
export function placementProblems(entries = ENTRIES, definitions = null, claims = CLAIMS) {
  const problems = [...claimListProblems(claims)];
  const count = new Map();
  for (const e of entries) {
    const id = e && typeof e.id === 'string' ? e.id : '(no id)';
    count.set(id, (count.get(id) ?? 0) + 1);
    for (const k of Object.keys(e ?? {})) {
      if (!ENTRY_FIELDS.includes(k)) problems.push(`${id}: the entry has a field "${k}" of its own; an entry holds ${ENTRY_FIELDS.join(', ')} and the side comes from the claim`);
    }
    if (!claimOf(e.claim, claims)) problems.push(`${id}: "${e.claim}" is not a claim of the closed list`);
    if (typeof e.category !== 'string' || e.category.length === 0) problems.push(`${id}: no category`);
    if (typeof e.reason !== 'string' || e.reason.length === 0) problems.push(`${id}: no reason`);
    if (!definitions) continue;
    const def = Object.hasOwn(definitions, id) ? definitions[id] : null;
    if (!def) {
      problems.push(`${id}: the scanner defines no such check`);
      continue;
    }
    if (def.category !== e.category) problems.push(`${id}: placed under "${e.category}", the scanner gives it "${def.category}"`);
    if (typeof e.reason === 'string' && !`${def.name}\n${def.description}`.includes(e.reason)) {
      problems.push(`${id}: the reason "${e.reason}" is not in the scanner's name or description of the check`);
    }
  }
  for (const [id, n] of count) if (n > 1) problems.push(`${id}: ${n} entries`);
  if (definitions) for (const id of Object.keys(definitions)) if (!count.has(id)) problems.push(`${id}: the scanner defines it and the table has no entry`);
  return problems;
}

/** The entry of one check under the category the scanner gave it, with the side of its claim; or null. */
export function tableEntry(checkId, category, entries = ENTRIES, claims = CLAIMS) {
  const e = entries.find((x) => x.id === checkId && x.category === (category ?? ''));
  if (!e) return null;
  const c = claimOf(e.claim, claims);
  if (!c) return null;
  return { claim: c.key, side: c.side, counted: c.side === COUNTED, claimText: claimText(c.key, claims), reason: e.reason };
}

/** The table grouped by claim, in the order of the list: every check of a claim together. */
export function entriesByClaim(entries = ENTRIES, claims = CLAIMS) {
  return claims.map((c) => ({
    claim: c.key,
    side: c.side,
    text: c.text,
    checks: entries.filter((e) => e.claim === c.key).map((e) => ({ checkId: e.id, category: e.category, reason: e.reason })).sort((a, b) => (a.checkId < b.checkId ? -1 : 1)),
  }));
}
