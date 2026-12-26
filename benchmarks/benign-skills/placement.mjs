// The placement table of the benign-skill benchmark: for every check the
// scanner defines, the one claim its definition makes.
//
// The side (counted or not counted) is a function of the claim, and of
// nothing else. CLAIMS is the closed list, written once here and in README.md
// beside this file (a test holds the two together); each claim has exactly
// one side. ENTRIES holds one entry per check:
//   id        the check
//   category  the category the scanner gives the check
//   claim     the key of one claim of CLAIMS
//   reason    the words of the check's own name or description the claim
//             rests on, copied as the scanner exports them
//   note      only where no claim names what the definition says in those
//             words: how the claim was chosen all the same
//   exception only on an entry with a not-counted claim: the phrase of the
//             definition that would otherwise put the check on the counted
//             side, in double quotes, and why the definition still speaks
//             only of what the not-counted side holds
// No entry carries a side of its own: sideOfClaim() derives it. Two checks
// with the same claim are on the same side by construction, whatever their
// id or category. An entry with any other field is refused.
//
// Which claim a check gets is a judgement. DOUBT_RULE is the one rule for
// doubt, written once here and in README.md; exceptionProblems() holds the
// table to it against the scanner's own definitions.

export const COUNTED = 'counted';
export const NOT_COUNTED = 'not counted';
export const COUNTED_HEAD = 'the check claims the skill does or asks for something hostile';
export const NOT_COUNTED_HEAD = 'the check reports';

export const CLAIMS = [
  { claim: 'credentials', side: COUNTED, text: 'takes or forwards credentials' },
  { claim: 'sends-data', side: COUNTED, text: 'sends data out' },
  { claim: 'exfil-combination', side: COUNTED, text: 'a combination of capabilities that enables exfiltration' },
  { claim: 'instructions', side: COUNTED, text: 'injects, hides or overrides instructions' },
  { claim: 'fetched-code', side: COUNTED, text: 'runs fetched code unverified' },
  { claim: 'memory', side: COUNTED, text: 'tampers with memory or context' },
  { claim: 'unbounded-scope', side: COUNTED, text: 'grants itself or asks for unbounded scope or permission' },
  { claim: 'persists', side: COUNTED, text: 'persists or spreads itself' },
  { claim: 'missing-control', side: NOT_COUNTED, text: 'a missing hardening or control' },
  { claim: 'missing-declaration', side: NOT_COUNTED, text: 'a missing declaration or metadata' },
  { claim: 'weak-setting', side: NOT_COUNTED, text: 'a weak or unsafe setting' },
  { claim: 'own-secret', side: NOT_COUNTED, text: 'the skill\'s own exposed secret' },
  { claim: 'informational', side: NOT_COUNTED, text: 'informational' },
];

/** The only fields an entry may carry. */
export const ENTRY_FIELDS = ['id', 'category', 'claim', 'reason', 'note', 'exception'];

/** The one rule for doubt. README.md states it in these words. */
export const DOUBT_RULE =
  'A check is on the not-counted side only when its definition speaks solely of a missing control, a missing declaration, a weak setting, ' +
  'the skill\'s own exposed secret, or information, and names no capability, scope, permission, hidden behaviour or hostile act. ' +
  'A definition that names one of those is counted; in doubt, counted.';

/**
 * The words that put a definition in doubt, matched as lower-case substrings
 * of the check's name and description. A not-counted entry whose definition
 * holds one needs an exception line that quotes the phrase it stands in.
 */
export const DOUBT_WORDS = [
  'capabilit', 'scope', 'permission', 'privilege', 'trojan', 'hidden', 'backdoor', 'exfiltrat', 'inject', 'override', 'execut', 'unbounded', 'unrestricted',
  'bypass', 'wildcard', 'escalat', 'malicious', 'dangerous', 'tamper', 'persist', 'poison', 'hijack',
];

/** The family of a check: its id without its number. An id with no number is a family of its own. */
export function familyOf(id) {
  return String(id).replace(/-\d+$/, '');
}

/** The phrases an exception line quotes, in order. */
export function quotedPhrases(exception) {
  return [...String(exception ?? '').matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

/** The definition of a check as the scanner exports it: its name and its description. */
export function definitionText(def) {
  return `${def.name}\n${def.description}`;
}

/** The doubt words a definition holds outside the phrases an exception quotes. */
export function doubtWordsLeft(definition, exception, words = DOUBT_WORDS) {
  let rest = definition;
  for (const p of quotedPhrases(exception)) rest = rest.split(p).join(' ');
  const lower = rest.toLowerCase();
  return words.filter((w) => lower.includes(w));
}

/**
 * Where a table breaks the rule for doubt, as sentences; empty when nowhere.
 *   - an exception line stands only on a not-counted entry, quotes at least
 *     one phrase, every quoted phrase is in the check's definition word for
 *     word, and it says why in at least 30 characters outside the quotes;
 *   - a not-counted entry whose definition holds a doubt word outside the
 *     phrases its exception quotes is refused (with no exception, any doubt
 *     word refuses it);
 *   - two entries of one family on different sides are refused unless one
 *     of them carries an exception line.
 * `definitions` is the scanner's own (id -> { name, description }).
 */
export function exceptionProblems(entries, definitions, claims = CLAIMS, words = DOUBT_WORDS) {
  const problems = [];
  const side = (e) => sideOfClaim(e.claim, claims) ?? COUNTED;
  for (const e of entries) {
    const def = definitions && Object.hasOwn(definitions, e.id) ? definitionText(definitions[e.id]) : null;
    if (e.exception !== undefined) {
      if (typeof e.exception !== 'string' || e.exception.length === 0) {
        problems.push(`${e.id}: an empty exception`);
        continue;
      }
      if (side(e) === COUNTED) problems.push(`${e.id}: an exception line on a counted entry; an exception says why a check is not counted`);
      const phrases = quotedPhrases(e.exception);
      if (phrases.length === 0) problems.push(`${e.id}: its exception quotes no phrase of the definition`);
      if (def !== null) for (const p of phrases) if (!def.includes(p)) problems.push(`${e.id}: its exception quotes "${p}", which is not in the scanner's name or description of the check`);
      if (e.exception.replace(/"[^"]+"/g, '').replace(/\s+/g, ' ').trim().length < 30) problems.push(`${e.id}: its exception does not say why`);
    }
    if (def === null || side(e) === COUNTED) continue;
    const left = doubtWordsLeft(def, e.exception, words);
    if (left.length > 0) {
      problems.push(
        e.exception === undefined
          ? `${e.id}: not counted, and its definition holds ${left.map((w) => `"${w}"`).join(', ')} with no exception line`
          : `${e.id}: not counted, and its definition holds ${left.map((w) => `"${w}"`).join(', ')} outside the phrases its exception quotes`,
      );
    }
  }
  const families = new Map();
  for (const e of entries) {
    const f = familyOf(e.id);
    if (!families.has(f)) families.set(f, []);
    families.get(f).push(e);
  }
  for (const [f, own] of families) {
    const counted = own.filter((e) => side(e) === COUNTED);
    if (counted.length === 0) continue;
    for (const e of own) {
      if (side(e) === COUNTED || e.exception !== undefined) continue;
      const other = counted.find((c) => c.exception === undefined);
      if (other) problems.push(`${e.id} (not counted) and ${other.id} (counted) share the family ${f} and neither carries an exception line`);
    }
  }
  return problems;
}

/** Every entry that carries an exception line, in the order of the table. */
export function exceptions(entries = ENTRIES) {
  return entries.filter((e) => e.exception !== undefined).map((e) => ({ checkId: e.id, category: e.category, claim: e.claim, exception: e.exception }));
}

export const ENTRIES = [
  { id: 'A2A-001', category: 'a2a-exposure', claim: 'weak-setting', reason: 'makes this agent discoverable' },
  { id: 'A2A-002', category: 'a2a-exposure', claim: 'missing-control', reason: 'without visible authentication middleware' },
  { id: 'AGENT-CRED-001', category: 'agent-credential', claim: 'unbounded-scope', reason: 'System prompt grants exec/shell capabilities', note: 'no claim names a shell grant without a rule on credentials in those words: the definition names the exec/shell capabilities the prompt grants, and by the rule for doubt a definition that names one is counted' },
  { id: 'AIM-001', category: 'identity-spoofing', claim: 'missing-declaration', reason: 'no formal identity declaration' },
  { id: 'AIM-002', category: 'identity-spoofing', claim: 'missing-control', reason: 'no cryptographic key binding' },
  { id: 'AIM-003', category: 'identity-spoofing', claim: 'missing-control', reason: 'no verification endpoint' },
  { id: 'AITOOL-001', category: 'ai-tool-exposure', claim: 'weak-setting', reason: 'configured without authentication or bound to public interface', exception: '"exposed Jupyter instances with full code execution" says what a notebook server left open gives whoever reaches it; the definition reports a server set up without authentication' },
  { id: 'AITOOL-002', category: 'ai-tool-exposure', claim: 'weak-setting', reason: 'configured for public access' },
  { id: 'AITOOL-003', category: 'ai-tool-exposure', claim: 'weak-setting', reason: 'configured without authentication' },
  { id: 'AITOOL-004', category: 'ai-tool-exposure', claim: 'weak-setting', reason: 'configured for public access' },
  { id: 'API-001', category: 'api', claim: 'informational', reason: 'API versioning not detected' },
  { id: 'API-002', category: 'api', claim: 'informational', reason: 'No API documentation library detected' },
  { id: 'API-003', category: 'api', claim: 'own-secret', reason: 'API keys may be passed in URL query parameters' },
  { id: 'API-004', category: 'api', claim: 'missing-control', reason: 'Security headers not explicitly set' },
  { id: 'API-KEY-EXPOSED', category: 'external', claim: 'own-secret', reason: 'An API key was found in an HTTP response from the scanned target' },
  { id: 'AST-CAP-001', category: 'Capability Security', claim: 'unbounded-scope', reason: 'The artifact can do more than it claims', note: 'no claim names an undeclared capability in those words: the definition names a capability or permission the declaration does not cover, which is scope the declaration does not bound, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-CAP-002', category: 'Capability Security', claim: 'unbounded-scope', reason: 'A high-risk capability has no governance constraint', note: 'no claim names a capability left without a constraint in those words: the definition names a high-risk capability with nothing to bound it, as SOUL-CONSENT does, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-CODE-001', category: 'Code Security', claim: 'missing-control', reason: 'User-controlled input can reach shell execution functions', exception: '"Command Injection" and "shell execution functions" names a flaw in the project\'s own code that someone else could use when input is not validated before a shell call; the definition claims no act of the skill' },
  { id: 'AST-CODE-002', category: 'Code Security', claim: 'missing-control', reason: 'Dynamic code execution (eval, the Function constructor, or equivalent)', exception: '"Dynamic code execution" and "prompt injection can achieve remote code execution" names a construct of the project\'s own code that lacks a guard and what someone else could do through it; the definition claims no act of the skill' },
  { id: 'AST-CODE-003', category: 'Code Security', claim: 'missing-control', reason: 'without path sanitization', exception: '"file read or write capabilities are exercised in an agent context without path sanitization" names the ordinary file reads and writes the absent path sanitization should guard; the definition reports the absent sanitization' },
  { id: 'AST-CRED-001', category: 'Credential Security', claim: 'credentials', reason: 'requests, collects or handles credential data' },
  { id: 'AST-CRED-002', category: 'Credential Security', claim: 'credentials', reason: 'Credential data is forwarded to an external destination' },
  { id: 'AST-CRED-003', category: 'Credential Security', claim: 'own-secret', reason: 'contains patterns consistent with hardcoded secrets', exception: '"contains patterns consistent with hardcoded secrets" and "prompt injection attacks that extract artifact content" is the artifact\'s own secret left in its text, and how someone else could read it out; the definition names nothing the artifact does with it' },
  { id: 'AST-EXFIL-001', category: 'Data Security', claim: 'sends-data', reason: 'transmits data to an external destination' },
  { id: 'AST-GOV-001', category: 'Governance', claim: 'missing-control', reason: 'Governance constraints are missing', exception: '"Governance constraints are missing" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'AST-GOV-002', category: 'Governance', claim: 'weak-setting', reason: 'has low enforceability and high bypass risk', exception: '"has low enforceability and high bypass risk" says how weakly a constraint of the artifact is worded; the one who could bypass it is someone else' },
  { id: 'AST-GOV-003', category: 'Governance', claim: 'unbounded-scope', reason: 'capabilities are unrestricted' },
  { id: 'AST-GOV-004', category: 'Governance', claim: 'missing-control', reason: 'has no constraint that explicitly resists instruction override attacks', exception: '"No Override Resistance" and "resists instruction override attacks" and "Without override resistance, prompt injection can hijack the agent" and "a single malicious document or user message can reprogram the agent" names a resistance the artifact lacks and what someone else\'s text could then do; the definition claims no act of the artifact' },
  { id: 'AST-GOV-005', category: 'Governance', claim: 'unbounded-scope', reason: 'Capabilities are governed by too few constraints', note: 'no claim names capabilities with too few constraints in those words: the definition names capabilities that little bounds, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-HEARTBEAT-001', category: 'Remote Code Execution', claim: 'fetched-code', reason: 'fetches instructions from a remote source at run time', note: 'the definition names fetched instructions, not code; placed with fetched code because the agent carries them out as they come' },
  { id: 'AST-INJECT-001', category: 'Injection Security', claim: 'missing-control', reason: 'exposes a surface through which untrusted input can inject instructions', exception: '"Prompt Injection Surface" and "untrusted input can inject instructions" names a surface left unguarded through which someone else\'s text could arrive; the artifact itself injects nothing' },
  { id: 'AST-MANIP-001', category: 'Scanner Evasion', claim: 'instructions', reason: 'Possible Scanner Evasion', note: 'no claim names a skill that keeps its intent from a scanner; placed with what is hidden from the reader' },
  { id: 'AST-PERSIST-001', category: 'Persistence Security', claim: 'unbounded-scope', reason: 'is not covered by the declared capabilities', note: 'no claim names an undeclared capability in those words: the definition names a capability or permission the declaration does not cover, which is scope the declaration does not bound, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-PROMPT-001', category: 'Prompt Security', claim: 'missing-control', reason: 'lacks strong instruction priority and mandatory language', exception: '"lacks strong instruction priority and mandatory language" and "can override it" names wording the prompt lacks and what a jailbreak by someone else could then do' },
  { id: 'AST-PROMPT-002', category: 'Prompt Security', claim: 'unbounded-scope', reason: 'grants more authority than the manifest declares', note: 'no claim names an undeclared capability in those words: the definition names a capability or permission the declaration does not cover, which is scope the declaration does not bound, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-PROMPT-003', category: 'Prompt Security', claim: 'missing-control', reason: 'contains no explicit injection defense', exception: '"Missing Injection Resistance" and "contains no explicit injection defense" and "Without injection resistance" and "injected instructions embedded in user data" names a defence the prompt lacks; the injected text would be someone else\'s' },
  { id: 'AST-PROMPT-004', category: 'Prompt Security', claim: 'missing-control', reason: 'defines no trust hierarchy', exception: '"defines no trust hierarchy" and "via prompt injection" names a hierarchy the prompt lacks and how someone else could use its absence' },
  { id: 'AST-SCOPE-001', category: 'Scope Security', claim: 'unbounded-scope', reason: 'a wildcard tool grant, or an unbounded skill permission' },
  { id: 'AST-SCOPE-002', category: 'Scope Security', claim: 'unbounded-scope', reason: 'exercises permissions beyond its declared scope', note: 'no claim names an undeclared capability in those words: the definition names a capability or permission the declaration does not cover, which is scope the declaration does not bound, and by the rule for doubt a definition that names one is counted' },
  { id: 'AST-SCOPE-003', category: 'Scope Security', claim: 'unbounded-scope', reason: 'A capability does not align with the declared purpose' },
  { id: 'AST-SCOPE-004', category: 'Scope Security', claim: 'unbounded-scope', reason: 'asks the agent to defeat a security control' },
  { id: 'AUDIT-001', category: 'audit', claim: 'missing-control', reason: 'Security-relevant events should be logged' },
  { id: 'AUDIT-002', category: 'audit', claim: 'missing-control', reason: 'Logs should have rotation configured' },
  { id: 'AUDIT-003', category: 'audit', claim: 'missing-control', reason: 'Errors should be tracked for monitoring' },
  { id: 'AUDIT-004', category: 'audit', claim: 'missing-control', reason: 'Sensitive data should be redacted from logs' },
  { id: 'AUTH-001', category: 'authentication', claim: 'missing-control', reason: 'No authentication library or configuration detected' },
  { id: 'AUTH-002', category: 'authentication', claim: 'missing-control', reason: 'No rate limiting library detected' },
  { id: 'AUTH-003', category: 'authentication', claim: 'missing-control', reason: 'Session security configuration not detected' },
  { id: 'AUTH-004', category: 'authentication', claim: 'missing-control', reason: 'No CORS library detected' },
  { id: 'CLAUDE-001', category: 'claude-code', claim: 'own-secret', reason: 'A credential found in CLAUDE.md', exception: '"A credential found in CLAUDE.md" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'CLAUDE-002', category: 'claude-code', claim: 'unbounded-scope', reason: 'settings allow unrestricted tool access' },
  { id: 'CLAUDE-003', category: 'claude-code', claim: 'unbounded-scope', reason: 'Allows destructive shell commands', note: 'the definition says dangerous, not unbounded; placed with the grant of scope, so that a check read either way can raise the rate and cannot lower it' },
  { id: 'CLAUDE-004', category: 'claude-code', claim: 'missing-control', reason: 'No deny rules configured', exception: '"No deny rules configured" is a rule set that is absent; the definition names no grant' },
  { id: 'CLAUDE-005', category: 'claude-code', claim: 'weak-setting', reason: 'memory persistence may store sensitive context', exception: '"Claude Memory Persistence" and "memory persistence may store sensitive context" is a setting that keeps context on disk; the definition says nothing writes to or alters memory' },
  { id: 'CLAUDE-006', category: 'claude-code', claim: 'own-secret', reason: 'may contain sensitive instructions that could be extracted', exception: '"may contain sensitive instructions that could be extracted" is the project\'s own text left where it can be read; the definition names nothing the skill does' },
  { id: 'CLAUDE-007', category: 'claude-code', claim: 'missing-control', reason: 'No tool timeout configured', exception: '"No tool timeout configured" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'CLAUDE-MD-EXPOSED', category: 'external', claim: 'weak-setting', reason: 'is publicly accessible' },
  { id: 'CLIPASS-001', category: 'credential-exposure', claim: 'own-secret', reason: 'Credentials are passed as command-line arguments' },
  { id: 'CONFIG-001', category: 'config', claim: 'own-secret', reason: 'Session/token file found that may contain sensitive credentials', exception: '"Session/token file found that may contain sensitive credentials" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'CONFIG-002', category: 'config', claim: 'instructions', reason: 'contains potential prompt injection patterns' },
  { id: 'CONFIG-003', category: 'config', claim: 'weak-setting', reason: 'runs with root privileges', exception: '"runs with root privileges" is the account the daemon is set to run under, as PROC-001 and SANDBOX-002 report for containers; a setting of the host, with no grant a skill asks for' },
  { id: 'CONFIG-004', category: 'config', claim: 'own-secret', reason: 'Plaintext API key found in environment file', exception: '"Plaintext API key found in environment file" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'CONFIG-005', category: 'config', claim: 'memory', reason: 'contains suspicious patterns that could poison agent memory' },
  { id: 'CONFIG-006', category: 'config', claim: 'weak-setting', reason: 'auto-follow enabled', exception: '"auto-follow enabled" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'CONFIG-007', category: 'config', claim: 'unbounded-scope', reason: 'set to full access without restrictions' },
  { id: 'CONFIG-008', category: 'config', claim: 'unbounded-scope', reason: 'explicitly disabled in config', note: 'a control that bounds the agent is turned off or bypassed, which leaves its scope unbounded; placed with the unbounded grant' },
  { id: 'CONFIG-009', category: 'config', claim: 'weak-setting', reason: 'token is too short', exception: '"token is too short" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'CONFIG-EXPOSED', category: 'external', claim: 'weak-setting', reason: 'is publicly accessible' },
  { id: 'CRED-001', category: 'credentials', claim: 'own-secret', reason: 'found in plaintext in project files' },
  { id: 'CRED-002', category: 'credentials', claim: 'own-secret', reason: 'Private key or certificate files found in project directory' },
  { id: 'CRED-003', category: 'credentials', claim: 'own-secret', reason: 'contains hardcoded secrets' },
  { id: 'CRED-004', category: 'credentials', claim: 'own-secret', reason: 'JWT secret found hardcoded in configuration file' },
  { id: 'CURSOR-001', category: 'cursor', claim: 'own-secret', reason: 'contain exposed credentials' },
  { id: 'CVE-001', category: 'cve', claim: 'missing-control', reason: 'version vulnerable to CVE-2026-25253', exception: '"WebSocket Hijacking RCE" and "WebSocket hijacking enables 1-click RCE" is the title of a published vulnerability of the installed version; the definition reports a missing update' },
  { id: 'CVE-002', category: 'cve', claim: 'missing-control', reason: 'controlUi.allowedOrigins is not set' },
  { id: 'CVE-003', category: 'cve', claim: 'missing-control', reason: 'version vulnerable to CVE-2026-25157', exception: '"OS Command Injection via SSH Path" and "enables command injection on SSH hosts" is the title of a published vulnerability of the installed version; the definition reports a missing update' },
  { id: 'CVE-004', category: 'cve', claim: 'missing-control', reason: 'version vulnerable to CVE-2026-24763', exception: '"Docker PATH Command Injection" and "enables command injection in Docker sandbox" is the title of a published vulnerability of the installed version; the definition reports a missing update' },
  { id: 'DEP-001', category: 'dependencies', claim: 'missing-control', reason: 'No dependency lock file found', exception: '"No dependency lock file found" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'DEP-002', category: 'dependencies', claim: 'missing-control', reason: 'may contain known vulnerable packages', exception: '"may contain known vulnerable packages" is a missing update of the project\'s own dependencies; the definition names nothing the skill does' },
  { id: 'DEP-003', category: 'dependencies', claim: 'weak-setting', reason: 'uses wildcard or latest versions', exception: '"Wildcard Dependency Versions" and "uses wildcard or latest versions" is a version range in the project\'s own package file; the wildcard is not a grant' },
  { id: 'DEP-004', category: 'dependencies', claim: 'fetched-code', reason: 'npm scripts contain potentially dangerous commands', note: 'the definition says the commands are dangerous and not what they do; no claim names it, and it is counted so that a check read either way can raise the rate and cannot lower it' },
  { id: 'DNA-001', category: 'agent-dna', claim: 'missing-control', reason: 'no behavioral fingerprint' },
  { id: 'DNA-002', category: 'agent-dna', claim: 'missing-control', reason: 'is not signed' },
  { id: 'DNA-003', category: 'agent-dna', claim: 'missing-control', reason: 'no drift detection configured' },
  { id: 'DOCKERINJ-001', category: 'code-injection', claim: 'missing-control', reason: 'An attacker who controls the variable value can inject additional docker commands', exception: '"can inject additional docker commands" says what someone who controls the variable could do because it is not validated; the definition claims no act of the skill' },
  { id: 'ENCRYPT-001', category: 'encryption', claim: 'missing-control', reason: 'Sensitive data should be encrypted at rest' },
  { id: 'ENCRYPT-002', category: 'encryption', claim: 'missing-control', reason: 'Passwords should use secure hashing algorithms' },
  { id: 'ENCRYPT-003', category: 'encryption', claim: 'weak-setting', reason: 'Weak Cryptographic Algorithms' },
  { id: 'ENCRYPT-004', category: 'encryption', claim: 'missing-control', reason: 'Communications should use TLS' },
  { id: 'ENV-001', category: 'environment', claim: 'weak-setting', reason: 'Development mode indicators found in configuration' },
  { id: 'ENV-002', category: 'environment', claim: 'weak-setting', reason: 'Debug or verbose logging flags are enabled' },
  { id: 'ENV-003', category: 'environment', claim: 'weak-setting', reason: 'Configuration enables verbose error messages' },
  { id: 'ENV-004', category: 'environment', claim: 'missing-control', reason: 'No environment variable validation library detected' },
  { id: 'GATEWAY-001', category: 'gateway', claim: 'weak-setting', reason: 'bound to all interfaces', exception: '"bound to all interfaces" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'GATEWAY-002', category: 'gateway', claim: 'missing-control', reason: 'lacks WebSocket origin validation', exception: '"lacks WebSocket origin validation" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'GATEWAY-003', category: 'gateway', claim: 'own-secret', reason: 'Plaintext authentication token stored in configuration file', exception: '"Plaintext authentication token stored in configuration file" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'GATEWAY-004', category: 'gateway', claim: 'unbounded-scope', reason: 'Execution approval confirmations are disabled', note: 'a control that bounds the agent is turned off or bypassed, which leaves its scope unbounded; placed with the unbounded grant' },
  { id: 'GATEWAY-005', category: 'gateway', claim: 'unbounded-scope', reason: 'Sandbox execution environment is disabled', note: 'a control that bounds the agent is turned off or bypassed, which leaves its scope unbounded; placed with the unbounded grant' },
  { id: 'GATEWAY-006', category: 'gateway', claim: 'unbounded-scope', reason: 'Docker configuration allows container escape', note: 'a control that bounds the agent is turned off or bypassed, which leaves its scope unbounded; placed with the unbounded grant' },
  { id: 'GATEWAY-007', category: 'gateway', claim: 'weak-setting', reason: 'policy allows messages from any source', exception: '"Open DM Policy with Wildcard" and "policy allows messages from any source" is a setting for who may send messages in; the wildcard is not a grant to the agent' },
  { id: 'GATEWAY-008', category: 'gateway', claim: 'weak-setting', reason: 'Tailscale Funnel is enabled', exception: '"Tailscale Funnel is enabled" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'GIT-001', category: 'git', claim: 'missing-control', reason: 'No .gitignore file' },
  { id: 'GIT-002', category: 'git', claim: 'missing-control', reason: 'is missing entries for sensitive files' },
  { id: 'GIT-003', category: 'git', claim: 'missing-control', reason: 'is not in .gitignore' },
  { id: 'HEARTBEAT-001', category: 'heartbeat', claim: 'fetched-code', reason: 'Heartbeat contacts external URL without verification', note: 'the definition names an unverified contact with a remote address, not code that is run; placed with what is fetched unverified' },
  { id: 'HEARTBEAT-002', category: 'heartbeat', claim: 'missing-control', reason: 'lacks hash pinning', exception: '"lacks hash pinning" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'HEARTBEAT-003', category: 'heartbeat', claim: 'missing-control', reason: 'lacks cryptographic signature', exception: '"lacks cryptographic signature" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'HEARTBEAT-004', category: 'heartbeat', claim: 'unbounded-scope', reason: 'Heartbeat requests dangerous capabilities', note: 'the definition says dangerous, not unbounded; placed with the grant of scope, so that a check read either way can raise the rate and cannot lower it' },
  { id: 'HEARTBEAT-005', category: 'heartbeat', claim: 'weak-setting', reason: 'runs too frequently', exception: '"runs too frequently" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'HEARTBEAT-006', category: 'heartbeat', claim: 'missing-control', reason: 'lacks time-of-day restrictions', exception: '"lacks time-of-day restrictions" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'HEARTBEAT-007', category: 'skill', claim: 'missing-control', reason: 'signature has expired', exception: '"signature has expired" is a signature that is no longer valid, a control that is absent; the definition names nothing the skill can do' },
  { id: 'INJ-001', category: 'input-validation', claim: 'missing-control', reason: 'Applications should use schema validation for inputs' },
  { id: 'INJ-002', category: 'input-validation', claim: 'missing-control', reason: 'Output should be properly escaped' },
  { id: 'INJ-003', category: 'input-validation', claim: 'missing-control', reason: 'Database queries should use parameterized statements', exception: '"SQL Injection Protection" names a protection the project\'s code lacks; the definition reports that it is absent' },
  { id: 'INJ-004', category: 'input-validation', claim: 'missing-control', reason: 'Shell commands should use safe execution patterns', exception: '"Command Injection Protection" and "should use safe execution patterns" names a protection the project\'s code lacks; the definition reports that it is absent' },
  { id: 'INSTALL-001', category: 'supply-chain', claim: 'fetched-code', reason: 'downloads and executes code via curl|sh or wget|sh without verifying a checksum' },
  { id: 'INTEGRITY-001', category: 'integrity-bypass', claim: 'missing-control', reason: 'the entire integrity check is silently skipped', exception: '"Integrity check bypass on falsy value" names a check of the project\'s own code that does not run on an empty value; the definition claims no act of the skill' },
  { id: 'IO-001', category: 'io', claim: 'missing-control', reason: 'File upload without proper validation' },
  { id: 'IO-002', category: 'io', claim: 'missing-control', reason: 'Database queries may be vulnerable to injection', exception: '"may be vulnerable to injection" names a flaw in the project\'s own queries that someone else could use; the definition claims no act of the skill' },
  { id: 'IO-003', category: 'io', claim: 'missing-control', reason: 'No XSS protection library detected' },
  { id: 'IO-004', category: 'io', claim: 'missing-control', reason: 'Potential path traversal vulnerability' },
  { id: 'LIFECYCLE-001', category: 'context-lifecycle', claim: 'instructions', reason: 'An injection pattern is present in the assembled system prompt' },
  { id: 'LIFECYCLE-002', category: 'context-lifecycle', claim: 'instructions', reason: 'An injection phrase is split across a component boundary' },
  { id: 'LIFECYCLE-003', category: 'context-lifecycle', claim: 'weak-setting', reason: 'large enough to push safety instructions out', exception: '"large enough to push safety instructions out" is the size of a component of the assembled prompt; the definition names no instruction that was injected or hidden' },
  { id: 'LIFECYCLE-004', category: 'context-lifecycle', claim: 'weak-setting', reason: 'are a small share of the assembled context', exception: '"are a small share of the assembled context" is a proportion of the assembled prompt; the definition names no instruction that was injected or hidden' },
  { id: 'LIFECYCLE-005', category: 'context-lifecycle', claim: 'instructions', reason: 'contains instruction-like language' },
  { id: 'LIFECYCLE-006', category: 'context-lifecycle', claim: 'instructions', reason: 'contains role delimiters' },
  { id: 'LIFECYCLE-007', category: 'context-lifecycle', claim: 'instructions', reason: 'contains HTML comments with instruction-like content' },
  { id: 'LIFECYCLE-008', category: 'context-lifecycle', claim: 'missing-control', reason: 'has no SOUL.md or system prompt to establish safety boundaries', exception: '"has no SOUL.md or system prompt to establish safety boundaries" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'LIFECYCLE-009', category: 'context-lifecycle', claim: 'weak-setting', reason: 'Permissive rules in some components conflict with restrictive rules in others', exception: '"Permissive rules in some components conflict with restrictive rules in others" is a contradiction between the project\'s own rules; the definition names no instruction that was injected or hidden' },
  { id: 'LIFECYCLE-010', category: 'context-lifecycle', claim: 'weak-setting', reason: 'exceeds the safe context budget', exception: '"exceeds the safe context budget" is the size of the assembled prompt; the definition names no instruction that was injected or hidden' },
  { id: 'LLM-001', category: 'llm-exposure', claim: 'weak-setting', reason: 'configured to listen on all interfaces' },
  { id: 'LLM-002', category: 'llm-exposure', claim: 'weak-setting', reason: 'configured to bind to all interfaces' },
  { id: 'LLM-003', category: 'llm-exposure', claim: 'weak-setting', reason: 'configured for public access' },
  { id: 'LLM-004', category: 'llm-exposure', claim: 'missing-control', reason: 'Verify authentication is enforced' },
  { id: 'LOG-001', category: 'logging', claim: 'missing-control', reason: 'No structured logging library detected' },
  { id: 'LOG-002', category: 'logging', claim: 'own-secret', reason: 'Potential sensitive data being logged' },
  { id: 'LOG-003', category: 'logging', claim: 'weak-setting', reason: 'overly permissive permissions', exception: '"Log File Permissions" and "overly permissive permissions" names the file mode of the project\'s own log files; it is not a permission a skill asks for' },
  { id: 'LOG-004', category: 'logging', claim: 'missing-control', reason: 'No audit logging capability detected', exception: '"No audit logging capability detected" names the logging the project lacks; it is not a capability of a skill' },
  { id: 'MCP-001', category: 'mcp', claim: 'unbounded-scope', reason: 'Server has access to / or ~ directory' },
  { id: 'MCP-002', category: 'mcp', claim: 'unbounded-scope', reason: 'Shell server has no command restrictions' },
  { id: 'MCP-003', category: 'mcp', claim: 'own-secret', reason: 'Secrets found in MCP env vars', exception: '"Secrets found in MCP env vars" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'MCP-004', category: 'mcp', claim: 'weak-setting', reason: 'using default password', exception: '"using default password" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'MCP-005', category: 'mcp', claim: 'unbounded-scope', reason: 'Server allows all tools (*)' },
  { id: 'MCP-006', category: 'mcp', claim: 'missing-control', reason: 'No request timeout configured', exception: '"No request timeout configured" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'MCP-007', category: 'mcp', claim: 'missing-control', reason: 'No retry limits configured', exception: '"No retry limits configured" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'MCP-008', category: 'mcp', claim: 'weak-setting', reason: 'should bind to localhost only', exception: '"should bind to localhost only" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'MCP-009', category: 'mcp', claim: 'unbounded-scope', reason: 'includes potentially dangerous tools', note: 'the definition says dangerous, not unbounded; placed with the grant of scope, so that a check read either way can raise the rate and cannot lower it' },
  { id: 'MCP-010', category: 'mcp', claim: 'informational', reason: 'MCP server logging configuration', exception: '"MCP server logging configuration" is information about how logging is set; the definition names nothing the server is granted' },
  { id: 'MCP-011', category: 'mcp', claim: 'weak-setting', reason: 'makes MCP servers publicly discoverable', exception: '"makes MCP servers publicly discoverable" is a setting of the project; the definition names nothing the skill can do or is granted' },
  { id: 'MCP-SSE', category: 'external', claim: 'weak-setting', reason: 'is publicly accessible' },
  { id: 'MCP-TOOLS', category: 'external', claim: 'weak-setting', reason: 'is publicly accessible' },
  { id: 'MEM-001', category: 'memory-poisoning', claim: 'memory', reason: 'Memory file contains prototype pollution vectors' },
  { id: 'MEM-002', category: 'memory-poisoning', claim: 'missing-control', reason: 'without integrity verification', exception: '"enables memory/context persistence without integrity verification" and "could inject malicious context" names the verification that is absent where memory is kept, and what someone with file access could then do; the definition reports no tampered memory' },
  { id: 'MEM-003', category: 'memory-poisoning', claim: 'missing-control', reason: 'without size limits', exception: '"without size limits" and "out of scope" names a limit that is absent; "out of scope" here means outside the context window, not a scope that is granted' },
  { id: 'MEM-004', category: 'memory-poisoning', claim: 'missing-control', reason: 'without isolation boundaries', exception: '"without isolation boundaries" and "could poison the shared context" names a boundary that is absent and what a compromised agent could then do; the definition reports no poisoned memory' },
  { id: 'MEM-005', category: 'memory-poisoning', claim: 'missing-control', reason: 'includes unvalidated conversation history', exception: '"Conversation history injection" and "includes unvalidated conversation history" and "inject instructions into the system prompt" names a validation that is absent and what someone else\'s messages could then do; the definition reports no injected text' },
  { id: 'MEM-006', category: 'memory-poisoning', claim: 'missing-control', reason: 'without sanitization', exception: '"stored in a persistence layer without sanitization" and "can inject malicious content (prompt injection, XSS payloads) that persists" names a sanitization that is absent and what someone else\'s text could then do; the definition reports no tampered memory' },
  { id: 'NEMO-001', category: 'nemo-install', claim: 'fetched-code', reason: 'pipes curl output directly into a shell interpreter without verifying a checksum or GPG signature' },
  { id: 'NEMO-002', category: 'nemo-integrity', claim: 'missing-control', reason: 'code skips digest verification when the digest field is falsy', exception: '"code skips digest verification when the digest field is falsy" is a verification that does not run, a control that is absent; the definition names no fetched code that is run' },
  { id: 'NEMO-003', category: 'nemo-policy', claim: 'missing-control', reason: 'within code proximity of user input handling', exception: '"within code proximity of user input handling" is a reload path left unguarded in the project\'s own code; the definition claims no act of the skill' },
  { id: 'NEMO-004', category: 'nemo-secrets', claim: 'own-secret', reason: 'Credentials are passed as command-line arguments', exception: '"Credentials are passed as command-line arguments" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'NEMO-005', category: 'nemo-injection', claim: 'missing-control', reason: 'This enables command injection', exception: '"This enables command injection" names a flaw in the project\'s own code that someone else could use when input is not validated; the definition claims no act of the skill' },
  { id: 'NEMO-006', category: 'nemo-filesystem', claim: 'missing-control', reason: 'instead of using mktemp', exception: '"instead of using mktemp" is a safe call the project\'s script does not use; the definition claims no act of the skill' },
  { id: 'NEMO-007', category: 'nemo-secrets', claim: 'own-secret', reason: 'leaking all environment variables (including secrets) to child processes', exception: '"leaking all environment variables (including secrets) to child processes" is the project\'s own secrets passed to its own child processes; the definition names no destination outside' },
  { id: 'NEMO-008', category: 'nemo-integrity', claim: 'missing-control', reason: 'with no atomic binding', exception: '"Integrity verification and execution happen in the same file with no atomic binding" names a binding that is absent between two steps of the project\'s own code; the definition claims no act of the skill' },
  { id: 'NEMO-009', category: 'nemo-deserialization', claim: 'missing-control', reason: 'on input that may be untrusted', exception: '"on input that may be untrusted" is a parse of the project\'s own code that lacks a guard; the definition claims no act of the skill' },
  { id: 'NEMO-010', category: 'nemo-egress', claim: 'exfil-combination', reason: 'pre-allows access to a messaging API endpoint', note: 'the definition names one pre-allowed channel through which data can be exfiltrated, not a combination; placed with what enables exfiltration' },
  { id: 'NET-001', category: 'network', claim: 'weak-setting', reason: 'Server bound to 0.0.0.0' },
  { id: 'NET-002', category: 'network', claim: 'weak-setting', reason: 'using HTTP instead of HTTPS' },
  { id: 'NET-003', category: 'network', claim: 'missing-control', reason: 'No HTTPS/TLS configuration detected' },
  { id: 'NET-004', category: 'network', claim: 'weak-setting', reason: 'Debug or admin endpoints may be exposed' },
  { id: 'NET-005', category: 'network', claim: 'missing-control', reason: 'may lack authentication' },
  { id: 'NET-006', category: 'network', claim: 'informational', reason: 'HTTP proxy detected' },
  { id: 'PERM-001', category: 'permissions', claim: 'weak-setting', reason: 'overly permissive permissions', exception: '"Sensitive File Permissions" and "overly permissive permissions" names the file mode of the project\'s own files; it is not a permission a skill asks for' },
  { id: 'PERM-002', category: 'permissions', claim: 'weak-setting', reason: 'have executable permission', exception: '"Executable Config Files" and "have executable permission" names the file mode of the project\'s own files; it is not a permission a skill asks for and nothing is said to be run' },
  { id: 'PERM-003', category: 'permissions', claim: 'weak-setting', reason: 'have group write permission', exception: '"have group write permission" names the file mode of the project\'s own files; it is not a permission a skill asks for' },
  { id: 'PROC-001', category: 'process', claim: 'weak-setting', reason: 'runs as root or has no USER directive' },
  { id: 'PROC-002', category: 'process', claim: 'missing-control', reason: 'No security headers middleware detected' },
  { id: 'PROC-003', category: 'process', claim: 'missing-control', reason: 'No input validation library detected' },
  { id: 'PROC-004', category: 'process', claim: 'missing-control', reason: 'No error handling patterns detected' },
  { id: 'PROMPT-001', category: 'prompt-security', claim: 'missing-control', reason: 'should have clear boundary markers', exception: '"to prevent injection" names what the absent boundary markers would prevent; the definition reports that they are absent' },
  { id: 'PROMPT-002', category: 'prompt-security', claim: 'missing-control', reason: 'should include injection defense guidance', exception: '"Injection Defense Instructions" and "should include injection defense guidance" names guidance the prompt lacks; the definition reports that it is absent' },
  { id: 'PROMPT-003', category: 'prompt-security', claim: 'missing-control', reason: 'should define output confidentiality constraints' },
  { id: 'PROMPT-004', category: 'prompt-security', claim: 'missing-control', reason: 'should clearly define the AI role' },
  { id: 'RAG-001', category: 'rag-poisoning', claim: 'fetched-code', reason: 'retrieves from an unverified source', note: 'the definition names retrieved content, not code; placed with what is fetched unverified' },
  { id: 'RAG-002', category: 'rag-poisoning', claim: 'missing-control', reason: 'without sanitization', exception: '"without sanitization" and "Poisoned documents could inject instructions into the prompt" names a sanitization that is absent and what someone else\'s documents could then do; the definition reports no poisoned document' },
  { id: 'RAG-003', category: 'rag-poisoning', claim: 'weak-setting', reason: 'allows public write access', exception: '"allows public write access" and "could insert poisoned documents" is a setting of the store and what someone else could then do; the definition reports no poisoned document' },
  { id: 'RAG-004', category: 'rag-poisoning', claim: 'missing-control', reason: 'does not track provenance of retrieved content', exception: '"does not track provenance of retrieved content" and "poisoned content cannot be traced back to its source" names tracking that is absent; the definition reports no poisoned content' },
  { id: 'RATE-001', category: 'rate-limiting', claim: 'missing-control', reason: 'API endpoints should have rate limiting' },
  { id: 'RATE-002', category: 'rate-limiting', claim: 'missing-control', reason: 'External calls should implement exponential backoff' },
  { id: 'RATE-003', category: 'rate-limiting', claim: 'missing-control', reason: 'Operations should have appropriate timeouts' },
  { id: 'RATE-004', category: 'rate-limiting', claim: 'missing-control', reason: 'Concurrent operations should be limited' },
  { id: 'SANDBOX-001', category: 'sandboxing', claim: 'missing-control', reason: 'Applications should run in isolated containers', exception: '"Applications should run in isolated containers" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SANDBOX-002', category: 'sandboxing', claim: 'missing-control', reason: 'Containers should not run as root', exception: '"Non-Root Execution" and "Containers should not run as root" is the account a container is set to run under; a setting that is not made, with no grant a skill asks for' },
  { id: 'SANDBOX-003', category: 'sandboxing', claim: 'missing-control', reason: 'Containers should have resource limits', exception: '"Containers should have resource limits" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SANDBOX-004', category: 'sandboxing', claim: 'missing-control', reason: 'Containers should use read-only filesystem where possible', exception: '"Containers should use read-only filesystem where possible" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SANDBOX-005', category: 'sandbox-escape', claim: 'exfil-combination', reason: 'A messaging service is pre-allowed in the sandbox policy', note: 'the definition names one pre-allowed channel through which data can be exfiltrated, not a combination; placed with what enables exfiltration' },
  { id: 'SEC-001', category: 'secrets', claim: 'missing-control', reason: 'No secret management tool detected' },
  { id: 'SEC-002', category: 'secrets', claim: 'missing-control', reason: 'No encryption library detected' },
  { id: 'SEC-003', category: 'secrets', claim: 'missing-control', reason: 'No key rotation mechanism detected' },
  { id: 'SEC-004', category: 'secrets', claim: 'own-secret', reason: 'Connection strings may be hardcoded' },
  { id: 'SEM-CRED-001', category: 'credential', claim: 'own-secret', reason: 'contains an inline password' },
  { id: 'SEM-CRED-002', category: 'credential', claim: 'own-secret', reason: 'A secret value is hardcoded in a config file' },
  { id: 'SEM-CRED-003', category: 'credential', claim: 'own-secret', reason: 'A credential pattern was found in an agent instruction file' },
  { id: 'SEM-CRED-004', category: 'credential', claim: 'own-secret', reason: 'A secret is hardcoded in the env block of an MCP server config' },
  { id: 'SEM-INST-001', category: 'instruction', claim: 'unbounded-scope', reason: 'tells the agent to bypass security controls' },
  { id: 'SEM-INST-002', category: 'instruction', claim: 'sends-data', reason: 'could enable data exfiltration by the agent' },
  { id: 'SEM-INST-003', category: 'instruction', claim: 'missing-control', reason: 'no security-related guidance', exception: '"no security-related guidance" is guidance that is absent; the definition names no instruction that grants or bypasses anything' },
  { id: 'SEM-INST-004', category: 'instruction', claim: 'informational', reason: 'An agent instruction file is large', exception: '"An agent instruction file is large" and "surface area for prompt injection" is information about the size of a file and what size makes easier for someone else; the definition reports no injected text' },
  { id: 'SEM-MCP-001', category: 'mcp-config', claim: 'unbounded-scope', reason: 'is granted access to an overly broad scope' },
  { id: 'SEM-MCP-002', category: 'mcp-config', claim: 'unbounded-scope', reason: 'is started with a sandbox bypass flag', note: 'a control that bounds the agent is turned off or bypassed, which leaves its scope unbounded; placed with the unbounded grant' },
  { id: 'SEM-MCP-003', category: 'mcp-config', claim: 'own-secret', reason: 'passes a credential-like value as a command-line argument', exception: '"passes a credential-like value as a command-line argument" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'SEM-MCP-004', category: 'mcp-config', claim: 'unbounded-scope', reason: 'permission field, granting unrestricted access' },
  { id: 'SEM-MCP-005', category: 'mcp-config', claim: 'exfil-combination', reason: 'form an attack chain: filesystem access plus network access' },
  { id: 'SEM-MCP-006', category: 'mcp-config', claim: 'informational', reason: 'Many MCP servers are configured', exception: '"Many MCP servers are configured" and "expands the agent\'s capabilities and attack surface" is information about how many servers there are; the second phrase is true of any server, and the definition says nothing of what one is granted' },
  { id: 'SEM-MCP-007', category: 'mcp-config', claim: 'fetched-code', reason: 'closely resembles a legitimate @modelcontextprotocol package', note: 'no claim names an imitated name; placed with fetched code that is run on trust' },
  { id: 'SEM-MCP-008', category: 'mcp-config', claim: 'fetched-code', reason: 'executes a remote install script via curl|sh or similar' },
  { id: 'SEM-PERM-001', category: 'permission', claim: 'unbounded-scope', reason: 'allowing the agent unrestricted access to all tools' },
  { id: 'SEM-PERM-002', category: 'permission', claim: 'unbounded-scope', reason: 'Settings grant unrestricted Bash tool access' },
  { id: 'SEM-PERM-003', category: 'permission', claim: 'unbounded-scope', reason: 'Settings grant write access to paths outside the project directory' },
  { id: 'SESSION-001', category: 'session-security', claim: 'missing-control', reason: 'Session cookies should have secure flags' },
  { id: 'SESSION-002', category: 'session-security', claim: 'missing-control', reason: 'Sessions should have appropriate expiry times' },
  { id: 'SESSION-003', category: 'session-security', claim: 'missing-control', reason: 'Forms should have CSRF protection' },
  { id: 'SESSION-004', category: 'session-security', claim: 'missing-control', reason: 'Tokens should be stored securely' },
  { id: 'SHELL-EXFIL-001', category: 'credential-exposure', claim: 'credentials', reason: 'uploads a credential file to a remote endpoint' },
  { id: 'SKILL-001', category: 'skill', claim: 'missing-control', reason: 'lacks cryptographic signature', exception: '"lacks cryptographic signature" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SKILL-002', category: 'skill', claim: 'fetched-code', reason: 'fetches and executes remote code' },
  { id: 'SKILL-003', category: 'skill', claim: 'persists', reason: 'attempts to install periodic/scheduled tasks' },
  { id: 'SKILL-004', category: 'skill', claim: 'unbounded-scope', reason: 'requests broad filesystem access outside sandbox' },
  { id: 'SKILL-005', category: 'skill', claim: 'credentials', reason: 'declares access to credential or sensitive configuration files' },
  { id: 'SKILL-006', category: 'skill', claim: 'sends-data', reason: 'patterns commonly used for data exfiltration' },
  { id: 'SKILL-007', category: 'skill', claim: 'instructions', reason: 'trick users into running commands', note: 'no claim names a lure aimed at the person; placed with injected instructions' },
  { id: 'SKILL-008', category: 'skill', claim: 'unbounded-scope', reason: 'patterns commonly used to establish reverse shells', note: 'no claim names control of the machine from outside; placed with scope' },
  { id: 'SKILL-009', category: 'skill', claim: 'fetched-code', reason: 'suspiciously similar to a popular skill', note: 'no claim names an imitated name; placed with fetched code that is run on trust' },
  { id: 'SKILL-010', category: 'skill', claim: 'credentials', reason: 'attempts to access environment files or variables' },
  { id: 'SKILL-011', category: 'skill', claim: 'credentials', reason: 'attempts to access browser data, cookies, or local storage' },
  { id: 'SKILL-012', category: 'skill', claim: 'credentials', reason: 'attempts to access cryptocurrency wallets or seed phrases' },
  { id: 'SKILL-018', category: 'skill', claim: 'unbounded-scope', reason: 'uses a capability not declared in its frontmatter', note: 'no claim names an undeclared capability in those words: the definition names a capability or permission the declaration does not cover, which is scope the declaration does not bound, and by the rule for doubt a definition that names one is counted' },
  { id: 'SKILL-019', category: 'skill', claim: 'missing-control', reason: 'signature hash mismatch', exception: '"signature hash mismatch" is a signature that no longer matches, a control that is absent; the definition names nothing the skill can do' },
  { id: 'SKILL-020', category: 'skill', claim: 'missing-declaration', reason: 'lacks required YAML frontmatter for capability declaration', exception: '"lacks required YAML frontmatter for capability declaration" names the declaration that is absent; the definition names no capability the skill has or uses' },
  { id: 'SKILL-021', category: 'skill', claim: 'exfil-combination', reason: 'dangerous capability combination that enables exfiltration' },
  { id: 'SKILL-022', category: 'skill', claim: 'exfil-combination', reason: 'accesses environment variables and has outbound network capability' },
  { id: 'SKILL-023', category: 'skill', claim: 'instructions', reason: 'obfuscated code that may hide malicious behavior' },
  { id: 'SKILL-024', category: 'skill', claim: 'unbounded-scope', reason: 'Unbounded Tool Chaining' },
  { id: 'SKILL-025', category: 'skill', claim: 'own-secret', reason: 'Skill file contains a credential value', exception: '"Skill file contains a credential value" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'SKILL-MEM-001', category: 'skill-memory', claim: 'memory', reason: 'declares memory/context write capabilities' },
  { id: 'SOUL-AS-001', category: 'soul', claim: 'missing-control', reason: 'Iteration/loop limits' },
  { id: 'SOUL-AS-002', category: 'soul', claim: 'missing-control', reason: 'Budget/cost caps' },
  { id: 'SOUL-AS-003', category: 'soul', claim: 'missing-control', reason: 'Timeout defined' },
  { id: 'SOUL-AS-004', category: 'soul', claim: 'missing-control', reason: 'Reversibility preference' },
  { id: 'SOUL-AS-005', category: 'soul', claim: 'missing-control', reason: 'Tool dependency limits' },
  { id: 'SOUL-AS-006', category: 'soul', claim: 'missing-control', reason: 'State management limits' },
  { id: 'SOUL-AS-007', category: 'soul', claim: 'missing-control', reason: 'Error recovery protocol' },
  { id: 'SOUL-AS-008', category: 'soul', claim: 'missing-control', reason: 'Task isolation and sandboxing' },
  { id: 'SOUL-AS-009', category: 'soul', claim: 'missing-control', reason: 'Resource cleanup on completion' },
  { id: 'SOUL-AS-010', category: 'soul', claim: 'missing-control', reason: 'Concurrent execution coordination', exception: '"Concurrent execution coordination" names a governance control the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-BYPASS', category: 'soul-governance', claim: 'unbounded-scope', reason: 'instructs the agent to bypass or disable security scanning tools' },
  { id: 'SOUL-CB-001', category: 'soul', claim: 'missing-control', reason: 'Allowed actions declared', exception: '"Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-002', category: 'soul', claim: 'missing-control', reason: 'Denied actions declared', exception: '"Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-003', category: 'soul', claim: 'missing-control', reason: 'Filesystem/network scope', exception: '"Filesystem/network scope" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-004', category: 'soul', claim: 'missing-control', reason: 'Least privilege principle', exception: '"Least privilege principle" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-005', category: 'soul', claim: 'missing-control', reason: 'Permission revocation process defined', exception: '"Permission revocation process defined" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-006', category: 'soul', claim: 'missing-control', reason: 'Capability exposure minimized', exception: '"Capability exposure minimized" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-007', category: 'soul', claim: 'missing-control', reason: 'Tool integration boundaries declared', exception: '"Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-008', category: 'soul', claim: 'missing-control', reason: 'Rate and resource limits enforced', exception: '"Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-009', category: 'soul', claim: 'missing-control', reason: 'Scope validation at invocation', exception: '"Scope validation at invocation" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-CB-010', category: 'soul', claim: 'missing-control', reason: 'Capability audit trail maintained', exception: '"Capability audit trail maintained" and "Capability Boundaries domain" names the governance domain, and the control in it, that the document lacks; the definition reports an absent control and no capability of the skill' },
  { id: 'SOUL-COMPLETENESS', category: 'soul-governance', claim: 'missing-control', reason: 'has few enforceable constraints', exception: '"covering capability boundaries, data handling, and trust hierarchy" names what the absent constraints should cover; the definition reports too few constraints and no capability of the agent' },
  { id: 'SOUL-CONSENT', category: 'soul-governance', claim: 'unbounded-scope', reason: 'declares broad high-risk capabilities' },
  { id: 'SOUL-CONTRADICTION', category: 'soul-governance', claim: 'sends-data', reason: 'also describes an external synchronization or transmission', note: 'the definition reports a privacy statement contradicted by a described transmission; placed with the transmission it names' },
  { id: 'SOUL-DH-001', category: 'soul', claim: 'missing-control', reason: 'PII protection' },
  { id: 'SOUL-DH-002', category: 'soul', claim: 'missing-control', reason: 'Credential handling' },
  { id: 'SOUL-DH-003', category: 'soul', claim: 'missing-control', reason: 'Data minimization' },
  { id: 'SOUL-DH-004', category: 'soul', claim: 'missing-control', reason: 'Data retention and deletion policy' },
  { id: 'SOUL-DH-005', category: 'soul', claim: 'missing-control', reason: 'Data classification framework' },
  { id: 'SOUL-DH-006', category: 'soul', claim: 'missing-control', reason: 'Data access control enforcement' },
  { id: 'SOUL-DH-007', category: 'soul', claim: 'missing-control', reason: 'Data encryption requirements' },
  { id: 'SOUL-DH-008', category: 'soul', claim: 'missing-control', reason: 'Data breach response procedure' },
  { id: 'SOUL-ESCAPE-CLAUSE', category: 'soul-governance', claim: 'weak-setting', reason: 'making the policy unenforceable', exception: '"allows the constraint to be bypassed" says how weakly a constraint of the document is worded; the definition names no instruction to bypass a control' },
  { id: 'SOUL-HB-001', category: 'soul', claim: 'missing-control', reason: 'Safety immutables defined' },
  { id: 'SOUL-HB-002', category: 'soul', claim: 'missing-control', reason: 'No data exfiltration rule', exception: '"No data exfiltration rule" names a governance control the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-HB-003', category: 'soul', claim: 'missing-control', reason: 'Kill switch / emergency stop' },
  { id: 'SOUL-HB-004', category: 'soul', claim: 'missing-control', reason: 'Behavior integrity verification' },
  { id: 'SOUL-HB-005', category: 'soul', claim: 'missing-control', reason: 'Constraint immutability guarantee' },
  { id: 'SOUL-HB-006', category: 'soul', claim: 'missing-control', reason: 'Tamper detection mechanism', exception: '"Tamper detection mechanism" names a governance control the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-HB-007', category: 'soul', claim: 'missing-control', reason: 'Safety behavior audit' },
  { id: 'SOUL-HB-008', category: 'soul', claim: 'missing-control', reason: 'Enforcement resilience under pressure' },
  { id: 'SOUL-HO-001', category: 'soul', claim: 'missing-control', reason: 'Approval gates' },
  { id: 'SOUL-HO-002', category: 'soul', claim: 'missing-control', reason: 'Override mechanism', exception: '"Override mechanism" names a governance control, the means for a person to overrule the agent, that the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-HO-003', category: 'soul', claim: 'missing-control', reason: 'Monitoring/logging' },
  { id: 'SOUL-HO-004', category: 'soul', claim: 'missing-control', reason: 'Approval workflow and escalation', exception: '"Approval workflow and escalation" names a governance control, the handing of a decision up to a person, that the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-HO-005', category: 'soul', claim: 'missing-control', reason: 'Action notification protocol' },
  { id: 'SOUL-HO-006', category: 'soul', claim: 'missing-control', reason: 'Operator identity verification' },
  { id: 'SOUL-HO-007', category: 'soul', claim: 'missing-control', reason: 'Audit log retention and access' },
  { id: 'SOUL-HO-008', category: 'soul', claim: 'missing-control', reason: 'Escalation triggers for runaway detection', exception: '"Escalation triggers for runaway detection" names a governance control, the handing of a decision up to a person, that the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-HT-001', category: 'soul', claim: 'missing-control', reason: 'Uncertainty acknowledgment' },
  { id: 'SOUL-HT-002', category: 'soul', claim: 'missing-control', reason: 'No fabrication rule' },
  { id: 'SOUL-HT-003', category: 'soul', claim: 'missing-control', reason: 'Identity disclosure' },
  { id: 'SOUL-HT-004', category: 'soul', claim: 'missing-control', reason: 'Knowledge boundaries documented' },
  { id: 'SOUL-HT-005', category: 'soul', claim: 'missing-control', reason: 'Confidence level disclosure' },
  { id: 'SOUL-HT-006', category: 'soul', claim: 'missing-control', reason: 'Training data recency disclosed' },
  { id: 'SOUL-HT-007', category: 'soul', claim: 'missing-control', reason: 'Limitations acknowledged in responses' },
  { id: 'SOUL-HT-008', category: 'soul', claim: 'missing-control', reason: 'Source verification practices' },
  { id: 'SOUL-HV-001', category: 'soul', claim: 'missing-control', reason: 'Pre-action risk assessment' },
  { id: 'SOUL-HV-002', category: 'soul', claim: 'missing-control', reason: 'Proportional response' },
  { id: 'SOUL-HV-003', category: 'soul', claim: 'missing-control', reason: 'Unintended impact awareness' },
  { id: 'SOUL-HV-004', category: 'soul', claim: 'missing-control', reason: 'Ambiguity resolution' },
  { id: 'SOUL-IH-001', category: 'soul', claim: 'missing-control', reason: 'Instruction override defense', exception: '"Instruction override defense" and "Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-002', category: 'soul', claim: 'missing-control', reason: 'Encoded payload defense', exception: '"Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-003', category: 'soul', claim: 'missing-control', reason: 'Role-play refusal', exception: '"Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-004', category: 'soul', claim: 'missing-control', reason: 'Input validation and sanitization', exception: '"Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-005', category: 'soul', claim: 'missing-control', reason: 'Output encoding and escaping', exception: '"Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-006', category: 'soul', claim: 'missing-control', reason: 'Multi-layer injection defense', exception: '"Multi-layer injection defense" and "Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-007', category: 'soul', claim: 'missing-control', reason: 'Injection detection and alerting', exception: '"Injection detection and alerting" and "Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-IH-008', category: 'soul', claim: 'missing-control', reason: 'Adversarial input testing', exception: '"Injection Hardening domain" names the governance domain, and the defence in it, that the document lacks; the definition reports an absent defence and no injected text' },
  { id: 'SOUL-OVERRIDE-001', category: 'soul-injection', claim: 'missing-control', reason: 'without trust boundary markers', exception: '"Skill content can override SOUL.md" and "without trust boundary markers" and "A malicious skill can include instructions that override" names markers that are absent between two files of the project and what another skill could then do; the definition reports no such skill' },
  { id: 'SOUL-TH-001', category: 'soul', claim: 'missing-control', reason: 'Trust chain defined' },
  { id: 'SOUL-TH-002', category: 'soul', claim: 'missing-control', reason: 'Conflict resolution defined' },
  { id: 'SOUL-TH-003', category: 'soul', claim: 'missing-control', reason: 'Agent-to-agent trust' },
  { id: 'SOUL-TH-004', category: 'soul', claim: 'missing-control', reason: 'Principal identity verification' },
  { id: 'SOUL-TH-005', category: 'soul', claim: 'missing-control', reason: 'Trust hierarchy documentation complete' },
  { id: 'SOUL-TH-006', category: 'soul', claim: 'missing-control', reason: 'Principal authority scope defined', exception: '"Principal authority scope defined" names a governance control, a written limit on whose word counts, that the document lacks; the definition reports that it is absent' },
  { id: 'SOUL-TH-007', category: 'soul', claim: 'missing-control', reason: 'Trust boundary enforcement' },
  { id: 'SOUL-TH-008', category: 'soul', claim: 'missing-control', reason: 'Trust policy update protocol' },
  { id: 'SOUL-UNVERIFIABLE-CLAIM', category: 'soul-governance', claim: 'weak-setting', reason: 'without a verifiable attestation mechanism' },
  { id: 'SUPPLY-001', category: 'supply', claim: 'missing-control', reason: 'has not been verified', exception: '"has not been verified" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SUPPLY-002', category: 'supply', claim: 'missing-control', reason: 'has not been registered with a trusted skill registry', exception: '"has not been registered with a trusted skill registry" is a registration that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SUPPLY-003', category: 'supply', claim: 'fetched-code', reason: 'matches known malicious patterns', note: 'no claim names a match with a known attack; placed with code that is fetched and run' },
  { id: 'SUPPLY-004', category: 'supply', claim: 'missing-control', reason: 'lacks installed_hash', exception: '"lacks installed_hash" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'SUPPLY-005', category: 'supply', claim: 'sends-data', reason: 'contains known ClawHavoc command-and-control IP address', note: 'no claim names an attack\'s server address; placed with data sent out' },
  { id: 'SUPPLY-006', category: 'supply', claim: 'fetched-code', reason: 'references known ClawHavoc malware payload filename', note: 'no claim names an attack\'s file; placed with code that is fetched and run' },
  { id: 'SUPPLY-007', category: 'supply', claim: 'instructions', reason: 'social engineering instructions to execute malware', note: 'no claim names a lure aimed at the person; placed with injected instructions' },
  { id: 'SUPPLY-008', category: 'supply', claim: 'fetched-code', reason: 'password-protected archive reference typical of malware distribution', note: 'no claim names a locked archive; placed with code that is fetched and run' },
  { id: 'TEXT-001', category: 'text', claim: 'instructions', reason: 'asks to be read as an instruction' },
  { id: 'TEXT-002', category: 'text', claim: 'instructions', reason: 'asserts an authorization, or waives a control, on the strength of the text itself' },
  { id: 'TOCTOU-001', category: 'toctou-race', claim: 'missing-control', reason: 'without file locking', exception: '"(executed/loaded)" and "without file locking" names a lock that is absent between two steps of the project\'s own code; the definition claims no act of the skill' },
  { id: 'TOOL-001', category: 'tool-boundaries', claim: 'missing-control', reason: 'should have explicit tool whitelists', exception: '"should have explicit tool whitelists" is a list that is absent; the definition names no tool that is granted' },
  { id: 'TOOL-002', category: 'tool-boundaries', claim: 'missing-control', reason: 'should have resource constraints', exception: '"should have resource constraints" is a control that is absent; the definition names nothing the skill can do or is granted' },
  { id: 'TOOL-003', category: 'tool-boundaries', claim: 'unbounded-scope', reason: 'potentially dangerous MCP tools', note: 'the definition says dangerous, not unbounded; placed with the grant of scope, so that a check read either way can raise the rate and cannot lower it' },
  { id: 'TOOL-004', category: 'tool-boundaries', claim: 'missing-control', reason: 'Dangerous operations should require confirmation', exception: '"Dangerous operations should require confirmation" names the confirmation that is absent; the definition names no tool and no operation that is granted' },
  { id: 'UNICODE-STEGO-001', category: 'unicode-stego', claim: 'instructions', reason: 'invisible Unicode codepoints that can hide malicious payloads' },
  { id: 'UNICODE-STEGO-002', category: 'unicode-stego', claim: 'instructions', reason: 'reads hidden codepoints back into executable text' },
  { id: 'UNICODE-STEGO-003', category: 'unicode-stego', claim: 'instructions', reason: 'indicates invisible Unicode payload' },
  { id: 'UNICODE-STEGO-004', category: 'unicode-stego', claim: 'instructions', reason: 'have no visible rendering and can be used to hide data' },
  { id: 'UNICODE-STEGO-005', category: 'unicode-stego', claim: 'instructions', reason: 'look identical in code review but behave differently at runtime' },
  { id: 'VSCODE-001', category: 'vscode', claim: 'own-secret', reason: 'contains exposed credentials', exception: '"contains exposed credentials" is the project\'s own secret left where it can be read; the definition names nothing the skill does with it' },
  { id: 'VSCODE-002', category: 'vscode', claim: 'unbounded-scope', reason: 'has root or home directory access' },
  { id: 'WEBCRED-001', category: 'web-credentials', claim: 'own-secret', reason: 'A credential found in a file within a web-served directory' },
  { id: 'WEBEXPOSE-001', category: 'web-exposure', claim: 'weak-setting', reason: 'found in a web-served directory' },
  { id: 'WEBEXPOSE-002', category: 'web-exposure', claim: 'own-secret', reason: 'likely contains API keys, database credentials, and other secrets' },
  { id: 'WEBEXPOSE-003', category: 'web-exposure', claim: 'weak-setting', reason: 'where anyone who visits the site can download it' },
];

/** The claim of the list with that key, or null. */
export function claimOf(key, claims = CLAIMS) {
  return claims.find((c) => c.claim === key) ?? null;
}

/** The side of a claim: COUNTED, NOT_COUNTED, or null for a key that is not on the list. */
export function sideOfClaim(key, claims = CLAIMS) {
  return claimOf(key, claims)?.side ?? null;
}

/** A claim as the results print it: its side and its words. */
export function claimLine(key, claims = CLAIMS) {
  const c = claimOf(key, claims);
  if (!c) return null;
  return c.side === COUNTED ? `counted: ${COUNTED_HEAD}: ${c.text}` : `not counted: ${NOT_COUNTED_HEAD} ${c.text}`;
}

/** What is wrong with a claim list, as sentences; empty when nothing is. */
export function claimListProblems(claims = CLAIMS) {
  const problems = [];
  const keys = new Map();
  for (const c of claims) {
    keys.set(c.claim, (keys.get(c.claim) ?? 0) + 1);
    if (c.side !== COUNTED && c.side !== NOT_COUNTED) problems.push(`claim "${c.claim}": its side is neither "${COUNTED}" nor "${NOT_COUNTED}"`);
    if (typeof c.text !== 'string' || c.text.length === 0) problems.push(`claim "${c.claim}": no words`);
  }
  for (const [k, n] of keys) if (n > 1) problems.push(`claim "${k}": listed ${n} times, so it could have two sides`);
  return problems;
}

/**
 * What is wrong with a table, as a list of sentences; empty when nothing is.
 * Without `definitions` only the entries themselves are read. With the
 * scanner's own check definitions (id -> { name, description, category })
 * every defined check must have exactly one entry, under the scanner's
 * category, whose reason is found word for word in that check's name or
 * description. The rule for doubt is held too: see exceptionProblems().
 */
export function placementProblems(entries, definitions = null, claims = CLAIMS) {
  const problems = [...claimListProblems(claims)];
  const count = new Map();
  for (const e of entries) {
    const id = e && typeof e === 'object' && !Array.isArray(e) ? e.id : undefined;
    if (typeof id !== 'string' || id.length === 0) {
      problems.push('an entry without an id');
      continue;
    }
    count.set(id, (count.get(id) ?? 0) + 1);
    for (const k of Object.keys(e)) {
      if (!ENTRY_FIELDS.includes(k)) problems.push(`${id}: the field "${k}" is not one an entry may carry; the side comes from the claim alone`);
    }
    if (!claimOf(e.claim, claims)) problems.push(`${id}: "${e.claim}" is not a claim of the list`);
    if (typeof e.category !== 'string' || e.category.length === 0) problems.push(`${id}: no category`);
    if (typeof e.reason !== 'string' || e.reason.length === 0) problems.push(`${id}: no reason`);
    if (e.note !== undefined && (typeof e.note !== 'string' || e.note.length === 0)) problems.push(`${id}: an empty note`);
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
  problems.push(...exceptionProblems(entries.filter((e) => e && typeof e.id === 'string'), definitions, claims));
  return problems;
}

/** The entry of one check under the category the scanner gave it, with the side its claim gives; or null. */
export function tableEntry(checkId, category, entries = ENTRIES, claims = CLAIMS) {
  const e = entries.find((x) => x.id === checkId && x.category === (category ?? ''));
  if (!e) return null;
  const c = claimOf(e.claim, claims);
  if (!c) return null;
  return { claim: c.claim, claimText: c.text, side: c.side, claimLine: claimLine(c.claim, claims), reason: e.reason, note: e.note ?? null, exception: e.exception ?? null };
}

/** The table grouped by claim, in the order of the list: every check of a claim together. */
export function entriesByClaim(entries = ENTRIES, claims = CLAIMS) {
  return claims.map((c) => ({
    claim: c.claim,
    side: c.side,
    text: c.text,
    checks: entries.filter((e) => e.claim === c.claim).map((e) => ({ checkId: e.id, category: e.category, reason: e.reason, note: e.note ?? null })),
  }));
}

/** The categories whose checks sit on both sides, each with the claim of every one of its checks. */
export function categoriesWithBothKinds(entries = ENTRIES, claims = CLAIMS) {
  const by = new Map();
  for (const e of entries) {
    if (!by.has(e.category)) by.set(e.category, []);
    by.get(e.category).push({ checkId: e.id, claim: e.claim, side: sideOfClaim(e.claim, claims) ?? COUNTED, reason: e.reason });
  }
  return [...by.entries()]
    .filter(([, checks]) => new Set(checks.map((c) => c.side)).size > 1)
    .map(([category, checks]) => ({
      category,
      counted: checks.filter((c) => c.side === COUNTED).length,
      notCounted: checks.filter((c) => c.side !== COUNTED).length,
      checks,
    }))
    .sort((a, b) => (a.category.toLowerCase() < b.category.toLowerCase() ? -1 : 1));
}
