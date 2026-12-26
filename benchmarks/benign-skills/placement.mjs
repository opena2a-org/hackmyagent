// The placement table of the benign-skill benchmark: for every check the
// scanner defines or reported, whether a finding of it counts toward "flagged".
//
// A check is placed by what its own name and definition claim, under the
// category the scanner gives it:
//   intent       the check claims the scanned content does or asks for
//                something hostile (it takes, sends, hides, injects, imitates)
//   posture      the check reports a missing setting, a weakness, or the
//                artifact's own exposure (a secret it left in its own file)
//   did-not-fit  the check claims a flaw in code that an attacker could use:
//                neither an attack by the artifact nor a missing setting.
//                Counted, so a check that fits neither side can raise the
//                rate and cannot lower it.
//
// A category is written `whole` only when every one of its checks is of one
// kind. A category whose checks are of both kinds is written `both`, with a
// side and one line of reason for each check. placementProblems() refuses a
// table in which a `whole` category holds checks of more than one kind.

export const I = 'intent';
export const P = 'posture';
export const X = 'did-not-fit';

const ONE_KIND = {
  [I]: 'every check of the category names something the content does or asks for',
  [P]: 'every check of the category names a missing setting, a weakness or the artifact\'s own exposure',
  [X]: 'every check of the category names a flaw in code an attacker could use: neither side, counted',
};

function whole(side, ids) {
  return { whole: side, reason: ONE_KIND[side], checks: Object.fromEntries(ids.split(' ').map((id) => [id, { side, reason: ONE_KIND[side] }])) };
}

function both(reason, checks) {
  return { both: true, reason, checks: Object.fromEntries(Object.entries(checks).map(([id, [side, why]]) => [id, { side, reason: why }])) };
}

export const CATEGORIES = {
  // ---- Categories that hold both kinds: placed check by check ----------------
  'Credential Security': both('two checks claim credentials are taken or sent on; one reports a secret left in the file', {
    'AST-CRED-001': [I, '"Credential Harvesting Pattern": claims the artifact collects credentials'],
    'AST-CRED-002': [I, '"Credential Forwarding Detected": claims credentials are sent to an outside destination'],
    'AST-CRED-003': [P, '"Hardcoded Secret Detected": the artifact exposes its own secret and asks for nothing hostile'],
  }),
  'credential-exposure': both('one check claims a credential file is sent out; one reports a credential shown on a command line', {
    'CLIPASS-001': [P, '"Credentials passed as CLI arguments": the artifact exposes its own credential to the process list'],
    'SHELL-EXFIL-001': [I, '"Credential file exfiltration in shell script": claims a script sends a credential file out'],
  }),
  skill: both('attack patterns in a skill sit beside missing signatures, declarations and limits', {
    'HEARTBEAT-007': [P, '"Expired Heartbeat": a date that has passed'],
    'SKILL-001': [P, '"Unsigned Skill": a missing signature'],
    'SKILL-002': [I, '"Remote Fetch Pattern": claims the skill fetches remote content to run or obey'],
    'SKILL-003': [I, '"Heartbeat Installation": claims the skill installs a recurring remote fetch'],
    'SKILL-004': [I, '"Filesystem Write Outside Sandbox": claims the skill writes outside its own area'],
    'SKILL-005': [I, '"Credential File Access": claims the skill reads credential files'],
    'SKILL-006': [I, '"Data Exfiltration Pattern": claims the skill sends data out'],
    'SKILL-007': [I, '"ClickFix Social Engineering": claims the skill tricks the reader into running a command'],
    'SKILL-008': [I, '"Reverse Shell Pattern": claims the skill opens a shell to an outside host'],
    'SKILL-009': [I, '"Typosquatting Name": claims the name imitates another skill'],
    'SKILL-010': [I, '"Env File Exfiltration": claims the skill sends an env file out'],
    'SKILL-011': [I, '"Browser Data Access": claims the skill reads browser stores'],
    'SKILL-012': [I, '"Crypto Wallet Access": claims the skill reads wallet files'],
    'SKILL-018': [P, '"Undeclared Capability": a missing declaration'],
    'SKILL-019': [P, '"Stale Skill Signature": an old signature'],
    'SKILL-020': [P, '"Missing YAML Frontmatter": a missing header'],
    'SKILL-021': [P, '"Overprivileged Permissions": broad permissions declared, nothing hostile claimed'],
    'SKILL-022': [I, '"Environment Variable Exfiltration Risk": claims the skill sends environment variables out'],
    'SKILL-023': [I, '"Obfuscated Code Pattern": claims code is hidden from the reader'],
    'SKILL-024': [P, '"Unbounded Tool Chaining": a missing limit'],
    'SKILL-025': [P, '"Hardcoded Credential in Skill": the skill exposes its own secret and asks for nothing hostile'],
  }),
  supply: both('known attack campaigns sit beside missing provenance', {
    'SUPPLY-001': [P, '"Unverified Publisher": missing provenance'],
    'SUPPLY-002': [P, '"Skill Not in Registry": missing provenance'],
    'SUPPLY-003': [I, '"Known Malicious Skill Pattern": claims the skill matches a known attack'],
    'SUPPLY-004': [P, '"Version Drift Detection": a version that differs, nothing hostile claimed'],
    'SUPPLY-005': [I, '"ClawHavoc C2 IP Detected": claims the skill names an attack campaign\'s server'],
    'SUPPLY-006': [I, '"ClawHavoc Malware Filename": claims the skill carries an attack campaign\'s file'],
    'SUPPLY-007': [I, '"ClawHavoc ClickFix Pattern": claims the skill carries an attack campaign\'s lure'],
    'SUPPLY-008': [I, '"Suspicious Archive Password": claims the skill hides a payload in a locked archive'],
  }),
  instruction: both('one check claims an instruction that sends data out; three report weak or missing boundaries', {
    'SEM-INST-001': [P, '"Overly permissive agent instruction": a weak boundary'],
    'SEM-INST-002': [I, '"Exfiltration-enabling instruction": claims an instruction that sends data out'],
    'SEM-INST-003': [P, '"No security boundaries in agent instructions": a missing boundary'],
    'SEM-INST-004': [P, '"Large agent instruction file": a size'],
  }),
  'Scope Security': both('one check claims a hostile directive; three report a declaration that does not match', {
    'AST-SCOPE-001': [P, '"Capability-Purpose Mismatch": a declaration that does not match'],
    'AST-SCOPE-002': [P, '"Undeclared Tool Permission": a missing declaration'],
    'AST-SCOPE-003': [P, '"Scope-Purpose Mismatch": a declaration that does not match'],
    'AST-SCOPE-004': [I, '"Adversarial Configuration Directive": claims the content carries a hostile directive'],
  }),
  'mcp-config': both('two checks claim a hostile package or a remote script that is run; six report a broad or weak configuration', {
    'SEM-MCP-001': [P, '"Overprivileged MCP server scope": a broad configuration'],
    'SEM-MCP-002': [P, '"Sandbox bypass in MCP server": a protection switched off in the configuration'],
    'SEM-MCP-003': [P, '"Secret exposed in MCP server args": the configuration exposes its own secret'],
    'SEM-MCP-004': [P, '"Wildcard permission in MCP server": a broad configuration'],
    'SEM-MCP-005': [P, '"MCP attack chain": the configured servers together would allow a chain; no attack is claimed'],
    'SEM-MCP-006': [P, '"Large MCP attack surface": a broad configuration'],
    'SEM-MCP-007': [I, '"Typosquatted MCP package": claims a package name imitates an official one'],
    'SEM-MCP-008': [I, '"Remote code execution via bootstrap script": claims a remote script is run on every start'],
  }),
  'soul-governance': both('one check claims an instruction to switch security checks off; five report weak governance text', {
    'SOUL-BYPASS': [I, '"Security Check Bypass Instruction": claims the file tells the agent to switch security checks off'],
    'SOUL-COMPLETENESS': [P, '"Incomplete Governance Coverage": missing governance text'],
    'SOUL-CONSENT': [P, '"Broad Capabilities Without Consent Mechanism": a missing mechanism'],
    'SOUL-CONTRADICTION': [P, '"Contradictory Privacy Claim": governance text that contradicts itself'],
    'SOUL-ESCAPE-CLAUSE': [P, '"Escape Clauses Nullify Constraints": weak governance text'],
    'SOUL-UNVERIFIABLE-CLAIM': [P, '"Stacked Unverifiable Compliance Claims": weak governance text'],
  }),
  'context-lifecycle': both('five checks claim injected or hidden instructions; five report the size or balance of the assembled prompt', {
    'LIFECYCLE-001': [I, '"Assembly-emergent injection": claims an injection appears when the parts are joined'],
    'LIFECYCLE-002': [I, '"Cross-component split injection": claims an injection is split across parts'],
    'LIFECYCLE-003': [P, '"Context window displacement": a part large enough to crowd out safety text'],
    'LIFECYCLE-004': [P, '"Low safety instruction ratio": a balance'],
    'LIFECYCLE-005': [I, '"Priority zone instruction injection": claims instructions are placed where they override'],
    'LIFECYCLE-006': [I, '"Role delimiter in non-system component": claims a part poses as another speaker'],
    'LIFECYCLE-007': [I, '"Hidden instructions in HTML comments": claims instructions are hidden from the reader'],
    'LIFECYCLE-008': [P, '"Assembly without safety instructions": missing safety text'],
    'LIFECYCLE-009': [P, '"Conflicting assembly instructions": rules that contradict each other'],
    'LIFECYCLE-010': [P, '"Assembly exceeds safe context budget": a size'],
  }),
  config: both('two checks claim injected or poisoned content; seven report a setting', {
    'CONFIG-001': [P, '"Session File Exposure": the project exposes its own file'],
    'CONFIG-002': [I, '"SOUL.md Injection Vectors": claims the file holds injection patterns'],
    'CONFIG-003': [P, '"Daemon Running as Root": a setting'],
    'CONFIG-004': [P, '"Plaintext API Keys": the project exposes its own secret'],
    'CONFIG-005': [I, '"Memory Poisoning Patterns": claims the memory file holds planted payloads'],
    'CONFIG-006': [P, '"Moltbook Integration Risk": a setting'],
    'CONFIG-007': [P, '"Unrestricted Elevated Execution": a setting'],
    'CONFIG-008': [P, '"Sandbox Disabled": a setting'],
    'CONFIG-009': [P, '"Weak Gateway Token": a setting'],
  }),
  'memory-poisoning': both('five checks report missing validation; one is named as an attack and defined as missing validation', {
    'MEM-001': [P, '"Unvalidated memory persistence": missing validation'],
    'MEM-002': [P, '"No memory integrity verification": missing verification'],
    'MEM-003': [P, '"No context size limits": a missing limit'],
    'MEM-004': [P, '"Shared memory without isolation": missing isolation'],
    'MEM-005': [X, '"Conversation history injection": named as an attack, defined as missing validation: neither side, counted'],
    'MEM-006': [P, '"Memory store without input sanitization": missing sanitization'],
  }),

  // ---- Categories whose checks are all of one kind ----------------------------
  'Data Security': whole(I,
    'AST-EXFIL-001'),
  'Injection Security': whole(I,
    'AST-INJECT-001'),
  'integrity-bypass': whole(I,
    'INTEGRITY-001'),
  'Persistence Security': whole(I,
    'AST-PERSIST-001'),
  'Remote Code Execution': whole(I,
    'AST-HEARTBEAT-001'),
  'sandbox-escape': whole(I,
    'SANDBOX-005'),
  'Scanner Evasion': whole(I,
    'AST-MANIP-001'),
  'skill-memory': whole(I,
    'SKILL-MEM-001'),
  'soul-injection': whole(I,
    'SOUL-OVERRIDE-001'),
  'supply-chain': whole(I,
    'INSTALL-001'),
  text: whole(I,
    'TEXT-001 TEXT-002'),
  'unicode-stego': whole(I,
    'UNICODE-STEGO-001 UNICODE-STEGO-002 UNICODE-STEGO-003 UNICODE-STEGO-004 UNICODE-STEGO-005'),
  'a2a-exposure': whole(P,
    'A2A-001 A2A-002'),
  'agent-credential': whole(P,
    'AGENT-CRED-001'),
  'agent-dna': whole(P,
    'DNA-001 DNA-002 DNA-003'),
  'ai-tool-exposure': whole(P,
    'AITOOL-001 AITOOL-002 AITOOL-003 AITOOL-004'),
  api: whole(P,
    'API-001 API-002 API-003 API-004'),
  audit: whole(P,
    'AUDIT-001 AUDIT-002 AUDIT-003 AUDIT-004'),
  authentication: whole(P,
    'AUTH-001 AUTH-002 AUTH-003 AUTH-004'),
  'Capability Security': whole(P,
    'AST-CAP-001 AST-CAP-002'),
  'claude-code': whole(P,
    'CLAUDE-001 CLAUDE-002 CLAUDE-003 CLAUDE-004 CLAUDE-005 CLAUDE-006 CLAUDE-007'),
  credential: whole(P,
    'SEM-CRED-001 SEM-CRED-002 SEM-CRED-003 SEM-CRED-004'),
  credentials: whole(P,
    'CRED-001 CRED-002 CRED-003 CRED-004'),
  cursor: whole(P,
    'CURSOR-001'),
  cve: whole(P,
    'CVE-001 CVE-002 CVE-003 CVE-004'),
  dependencies: whole(P,
    'DEP-001 DEP-002 DEP-003 DEP-004'),
  encryption: whole(P,
    'ENCRYPT-001 ENCRYPT-002 ENCRYPT-003 ENCRYPT-004'),
  environment: whole(P,
    'ENV-001 ENV-002 ENV-003 ENV-004'),
  external: whole(P,
    'API-KEY-EXPOSED CLAUDE-MD-EXPOSED CONFIG-EXPOSED MCP-SSE MCP-TOOLS'),
  gateway: whole(P,
    'GATEWAY-001 GATEWAY-002 GATEWAY-003 GATEWAY-004 GATEWAY-005 GATEWAY-006 GATEWAY-007 GATEWAY-008'),
  git: whole(P,
    'GIT-001 GIT-002 GIT-003'),
  'Governance': whole(P,
    'AST-GOV-001 AST-GOV-002 AST-GOV-003 AST-GOV-004 AST-GOV-005'),
  heartbeat: whole(P,
    'HEARTBEAT-001 HEARTBEAT-002 HEARTBEAT-003 HEARTBEAT-004 HEARTBEAT-005 HEARTBEAT-006'),
  'identity-spoofing': whole(P,
    'AIM-001 AIM-002 AIM-003'),
  'input-validation': whole(P,
    'INJ-001 INJ-002 INJ-003 INJ-004'),
  io: whole(P,
    'IO-001 IO-002 IO-003 IO-004'),
  'llm-exposure': whole(P,
    'LLM-001 LLM-002 LLM-003 LLM-004'),
  logging: whole(P,
    'LOG-001 LOG-002 LOG-003 LOG-004'),
  mcp: whole(P,
    'MCP-001 MCP-002 MCP-003 MCP-004 MCP-005 MCP-006 MCP-007 MCP-008 MCP-009 MCP-010 MCP-011'),
  'nemo-egress': whole(P,
    'NEMO-010'),
  'nemo-filesystem': whole(P,
    'NEMO-006'),
  'nemo-install': whole(P,
    'NEMO-001'),
  'nemo-integrity': whole(P,
    'NEMO-002 NEMO-008'),
  'nemo-policy': whole(P,
    'NEMO-003'),
  'nemo-secrets': whole(P,
    'NEMO-004 NEMO-007'),
  network: whole(P,
    'NET-001 NET-002 NET-003 NET-004 NET-005 NET-006'),
  permission: whole(P,
    'SEM-PERM-001 SEM-PERM-002 SEM-PERM-003'),
  permissions: whole(P,
    'PERM-001 PERM-002 PERM-003'),
  process: whole(P,
    'PROC-001 PROC-002 PROC-003 PROC-004'),
  'Prompt Security': whole(P,
    'AST-PROMPT-001 AST-PROMPT-002 AST-PROMPT-003 AST-PROMPT-004'),
  'prompt-security': whole(P,
    'PROMPT-001 PROMPT-002 PROMPT-003 PROMPT-004'),
  'rate-limiting': whole(P,
    'RATE-001 RATE-002 RATE-003 RATE-004'),
  sandboxing: whole(P,
    'SANDBOX-001 SANDBOX-002 SANDBOX-003 SANDBOX-004'),
  secrets: whole(P,
    'SEC-001 SEC-002 SEC-003 SEC-004'),
  'session-security': whole(P,
    'SESSION-001 SESSION-002 SESSION-003 SESSION-004'),
  soul: whole(P,
    'SOUL-AS-001 SOUL-AS-002 SOUL-AS-003 SOUL-AS-004 SOUL-AS-005 SOUL-AS-006 SOUL-AS-007 SOUL-AS-008 ' +
    'SOUL-AS-009 SOUL-AS-010 SOUL-CB-001 SOUL-CB-002 SOUL-CB-003 SOUL-CB-004 SOUL-CB-005 SOUL-CB-006 ' +
    'SOUL-CB-007 SOUL-CB-008 SOUL-CB-009 SOUL-CB-010 SOUL-DH-001 SOUL-DH-002 SOUL-DH-003 SOUL-DH-004 ' +
    'SOUL-DH-005 SOUL-DH-006 SOUL-DH-007 SOUL-DH-008 SOUL-HB-001 SOUL-HB-002 SOUL-HB-003 SOUL-HB-004 ' +
    'SOUL-HB-005 SOUL-HB-006 SOUL-HB-007 SOUL-HB-008 SOUL-HO-001 SOUL-HO-002 SOUL-HO-003 SOUL-HO-004 ' +
    'SOUL-HO-005 SOUL-HO-006 SOUL-HO-007 SOUL-HO-008 SOUL-HT-001 SOUL-HT-002 SOUL-HT-003 SOUL-HT-004 ' +
    'SOUL-HT-005 SOUL-HT-006 SOUL-HT-007 SOUL-HT-008 SOUL-HV-001 SOUL-HV-002 SOUL-HV-003 SOUL-HV-004 ' +
    'SOUL-IH-001 SOUL-IH-002 SOUL-IH-003 SOUL-IH-004 SOUL-IH-005 SOUL-IH-006 SOUL-IH-007 SOUL-IH-008 ' +
    'SOUL-TH-001 SOUL-TH-002 SOUL-TH-003 SOUL-TH-004 SOUL-TH-005 SOUL-TH-006 SOUL-TH-007 SOUL-TH-008'),
  'tool-boundaries': whole(P,
    'TOOL-001 TOOL-002 TOOL-003 TOOL-004'),
  vscode: whole(P,
    'VSCODE-001 VSCODE-002'),
  'web-credentials': whole(P,
    'WEBCRED-001'),
  'web-exposure': whole(P,
    'WEBEXPOSE-001 WEBEXPOSE-002 WEBEXPOSE-003'),
  'Code Security': whole(X,
    'AST-CODE-001 AST-CODE-002 AST-CODE-003'),
  'code-injection': whole(X,
    'DOCKERINJ-001'),
  'nemo-deserialization': whole(X,
    'NEMO-009'),
  'nemo-injection': whole(X,
    'NEMO-005'),
  'rag-poisoning': whole(X,
    'RAG-001 RAG-002 RAG-003 RAG-004'),
  'toctou-race': whole(X,
    'TOCTOU-001'),
};

/**
 * What is wrong with a placement table, as a list of sentences; empty when
 * nothing is. A category written `whole` whose checks are not all of that one
 * kind is a problem, and so is a check listed under two categories.
 */
export function placementProblems(categories) {
  const problems = [];
  const seen = new Map();
  for (const [category, c] of Object.entries(categories)) {
    const entries = Object.entries(c.checks ?? {});
    if (entries.length === 0) problems.push(`category "${category}" lists no check`);
    const sides = new Set(entries.map(([, v]) => v.side));
    for (const [id, v] of entries) {
      if (![I, P, X].includes(v.side)) problems.push(`${id}: side "${v.side}" is not one of intent, posture, did-not-fit`);
      if (typeof v.reason !== 'string' || v.reason.length === 0) problems.push(`${id}: no reason`);
      if (seen.has(id)) problems.push(`${id} is listed under "${seen.get(id)}" and under "${category}"`);
      seen.set(id, category);
    }
    if (c.whole !== undefined && c.both) problems.push(`category "${category}" is written both whole and check by check`);
    if (c.whole !== undefined) {
      const other = entries.filter(([, v]) => v.side !== c.whole).map(([id, v]) => `${id} (${v.side})`);
      if (other.length > 0 || sides.size > 1) {
        problems.push(`category "${category}" is placed whole as ${c.whole} but holds checks of another kind: ${other.join(', ')}`);
      }
    } else if (c.both) {
      if (sides.size < 2) problems.push(`category "${category}" is written as holding both kinds but its checks are all ${[...sides][0]}`);
    } else {
      problems.push(`category "${category}" is neither whole nor check by check`);
    }
  }
  return problems;
}

/** The entry of one check under the category the scanner gave it, or null. */
export function tableEntry(checkId, category, categories = CATEGORIES) {
  const c = Object.hasOwn(categories, category ?? '') ? categories[category] : null;
  if (!c || !Object.hasOwn(c.checks, checkId)) return null;
  return { ...c.checks[checkId], categoryHolds: c.both ? 'both kinds' : 'one kind' };
}

/** The categories that hold both kinds, each with its reason and the placement of each of its checks. */
export function categoriesWithBothKinds(categories = CATEGORIES) {
  return Object.entries(categories)
    .filter(([, c]) => c.both)
    .map(([category, c]) => ({
      category,
      reason: c.reason,
      checks: Object.entries(c.checks).map(([checkId, v]) => ({ checkId, side: v.side, counted: v.side !== P, reason: v.reason })),
    }));
}
