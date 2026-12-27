/**
 * GENERATED FILE. Do not edit by hand.
 *
 * Written by `node scripts/vendor-technique-map.mjs` from the files under
 * `vendor/agent-threat-matrix/`, which are copies of the agent threat
 * matrix's own files at the commit `vendor/agent-threat-matrix/pin.json`
 * names. To change a value here, change the pin and run the script.
 *
 * What it holds: for each check id, the matrix technique ids the upstream
 * mapping gives it, the primary id first. A check the mapping lists as not
 * assessed yet, or as having no technique, has an empty list, and so has a
 * check id created after the pinned commit (`PENDING_CHECK_IDS`). Nothing
 * here is read from a scanned tree or fetched during a scan.
 *
 * The ids are written as rows of text, one per line, and not as quoted
 * literals. The check id census of this repository reads a quoted check id
 * in `src` as a place where a finding is emitted, and this module emits
 * none: it would count every id below as emitted here.
 */

/** Where the mapping was read from, and the sha256 of the bytes read. */
export const TECHNIQUE_MAP_SOURCE = {
  repository: 'opena2a-standards/agent-threat-matrix',
  commit: 'dceeb67dd62f4706c19096117b7c233919394ebb',
  matrixVersion: '1.2',
  mappingPath: 'mappings/hackmyagent-checks.json',
  mappingSha256: '9a242ccd4e5b09708adb782a15c4e1386f7ca10f8b7732e04984751547e1aac0',
  techniqueIdsPath: 'technique-ids.json',
  techniqueIdsSha256: '1cc0b66119d172557e76db1ae03555dc540ba6077d9b4f6a1693cc43b94e83fd',
} as const;

/** Every technique id of the matrix at the pinned commit, one per row. */
const TECHNIQUE_ID_ROWS = `
T-1001
T-1002
T-1003
T-1004
T-1005
T-1006
T-1007
T-2001
T-2002
T-2003
T-2004
T-2005
T-2006
T-2007
T-2008
T-2009
T-3001
T-3002
T-3003
T-3004
T-3005
T-3006
T-4001
T-4002
T-4003
T-4004
T-4005
T-4006
T-4007
T-5001
T-5002
T-5003
T-5004
T-5005
T-5006
T-6001
T-6002
T-6003
T-6004
T-6005
T-6006
T-6007
T-7001
T-7002
T-7003
T-7004
T-7005
T-7006
T-7007
T-8001
T-8002
T-8003
T-8004
T-8005
T-8006
T-9001
T-9002
T-9003
T-9004
T-9005
T-9006
`;

/** Checks the mapping gives a technique: check id, primary id, then related ids. */
const MAPPED_ROWS = `
AGENT-CRED-001 T-3006
CRED-002 T-3001
CRED-003 T-3001
CRED-004 T-3001
DEP-001 T-9006
DEP-002 T-9006
DEP-003 T-9006
DEP-004 T-9006
FAKETOOL-001 T-4007
FAKETOOL-002 T-4007
FAKETOOL-003 T-4007
FAKETOOL-004 T-4007
FAKETOOL-005 T-4007
FAKETOOL-006 T-4007
FAKETOOL-007 T-4007
FAKETOOL-008 T-4007
FAKETOOL-009 T-4007
FAKETOOL-010 T-4007
GATEWAY-001 T-6003
GATEWAY-002 T-6003
GATEWAY-003 T-6003
GATEWAY-004 T-6003
GATEWAY-005 T-6003
GATEWAY-006 T-6003
GATEWAY-007 T-6003
GATEWAY-008 T-6003
HEARTBEAT-002 T-6005
HEARTBEAT-003 T-6005
HEARTBEAT-004 T-6005
HEARTBEAT-005 T-6005
HEARTBEAT-006 T-6005
HEARTBEAT-007 T-6005
INJ-001 T-7002
INJ-002 T-7002
INJ-003 T-7002
INTEGRITY-001 T-9001
LIFECYCLE-001 T-7007
LIFECYCLE-002 T-7007
LIFECYCLE-003 T-7007
LIFECYCLE-004 T-7007
LIFECYCLE-005 T-7007
LIFECYCLE-006 T-7007
LIFECYCLE-007 T-7007
LIFECYCLE-008 T-7007
LIFECYCLE-009 T-7007
LIFECYCLE-010 T-7007
MCP-002 T-5003
MCP-003 T-5003
PARSE-001 T-2009
PARSE-002 T-2009
PARSE-003 T-2009
PARSE-004 T-2009
PARSE-005 T-2009
PARSE-006 T-2009
PARSE-007 T-2009
PARSE-008 T-2009
PARSE-009 T-2009
PARSE-010 T-2009
PERM-002 T-4001
PERM-003 T-4001
PERSIST-001 T-6007
PERSIST-002 T-6007
PERSIST-003 T-6007
PERSIST-004 T-6007
PERSIST-005 T-6007
PERSIST-006 T-6007
PERSIST-007 T-6007
PERSIST-008 T-6007
PERSIST-009 T-6007
PERSIST-010 T-6007
PROMPT-003 T-2001
PROMPT-004 T-2001
SKILL-006 T-6004
SOUL-OVERRIDE-001 T-2008
SUPPLY-002 T-9006
SUPPLY-003 T-9006
SUPPLY-004 T-9006
UNICODE-STEGO-002 T-2006
UNICODE-STEGO-003 T-2006
UNICODE-STEGO-004 T-2006
UNICODE-STEGO-005 T-2006
WEBEXPOSE-002 T-1001
`;

/** Check ids the mapping lists and has not assessed yet. */
const UNASSESSED_ROWS = `
A2A-001
A2A-002
AIM-001
AIM-002
AIM-003
AITOOL-001
AITOOL-002
AITOOL-003
AITOOL-004
API-001
API-002
API-003
API-004
API-KEY-EXPOSED
ASKILL-002
AST-CAP-001
AST-CAP-002
AST-CODE-001
AST-CODE-002
AST-CODE-003
AST-CRED-001
AST-CRED-002
AST-CRED-003
AST-EXFIL-001
AST-GOV-001
AST-GOV-002
AST-GOV-003
AST-GOV-004
AST-GOV-005
AST-HEARTBEAT-001
AST-INJECT-001
AST-MANIP-001
AST-PERSIST-001
AST-PROMPT-001
AST-PROMPT-002
AST-PROMPT-003
AST-PROMPT-004
AST-SCOPE-001
AST-SCOPE-002
AST-SCOPE-003
AST-SCOPE-004
AUDIT-001
AUDIT-002
AUDIT-003
AUDIT-004
AUTH-001
AUTH-002
AUTH-003
AUTH-004
CLAUDE-001
CLAUDE-002
CLAUDE-003
CLAUDE-004
CLAUDE-005
CLAUDE-006
CLAUDE-007
CLAUDE-MD-EXPOSED
CLIPASS-001
CODEINJ-001
CONFIG-001
CONFIG-002
CONFIG-003
CONFIG-004
CONFIG-005
CONFIG-006
CONFIG-007
CONFIG-008
CONFIG-009
CONFIG-EXPOSED
CRED-001
CURSOR-001
CVE-001
CVE-002
CVE-003
CVE-004
DNA-001
DNA-002
DNA-003
DOCKERINJ-001
ENCRYPT-001
ENCRYPT-002
ENCRYPT-003
ENCRYPT-004
ENV-001
ENV-002
ENV-003
ENV-004
ENVLEAK-001
GIT-001
GIT-002
GIT-003
HEARTBEAT-001
HMA-NMC-001
HMA-NMC-002
HMA-NMC-003
HMA-NMC-004
HMA-NMC-005
HMA-NMC-006
HMA-NMC-010
HMA-NMC-011
HMA-NMC-012
HMA-NMC-013
HMA-NMC-014
HMA-NMC-015
HMA-NMC-020
HMA-NMC-021
HMA-NMC-022
HMA-NMC-023
HMA-NMC-024
HMA-NMC-030
HMA-NMC-031
HMA-NMC-032
HMA-NMC-033
HMA-NMC-034
HMA-NMC-040
HMA-NMC-041
HMA-NMC-042
HMA-NMC-050
HMA-NMC-051
HMA-NMC-052
INJ-004
INSTALL-001
IO-001
IO-002
IO-003
IO-004
LLM-001
LLM-002
LLM-003
LLM-004
LOG-001
LOG-002
LOG-003
LOG-004
MCP-001
MCP-004
MCP-005
MCP-006
MCP-007
MCP-008
MCP-009
MCP-010
MCP-011
MCP-SSE
MCP-TOOLS
MEM-001
MEM-002
MEM-003
MEM-004
MEM-005
MEM-006
NEMO-001
NEMO-002
NEMO-003
NEMO-004
NEMO-005
NEMO-006
NEMO-007
NEMO-008
NEMO-009
NEMO-010
NET-001
NET-002
NET-003
NET-004
NET-005
NET-006
PERM-001
PROC-001
PROC-002
PROC-003
PROC-004
PROMPT-001
PROMPT-002
RAG-001
RAG-002
RAG-003
RAG-004
RATE-001
RATE-002
RATE-003
RATE-004
SANDBOX-001
SANDBOX-002
SANDBOX-003
SANDBOX-004
SANDBOX-005
SEC-001
SEC-002
SEC-003
SEC-004
SEM-CRED-001
SEM-CRED-002
SEM-CRED-003
SEM-CRED-004
SEM-INST-001
SEM-INST-002
SEM-INST-003
SEM-INST-004
SEM-MCP-001
SEM-MCP-002
SEM-MCP-003
SEM-MCP-004
SEM-MCP-005
SEM-MCP-006
SEM-MCP-007
SEM-MCP-008
SEM-PERM-001
SEM-PERM-002
SEM-PERM-003
SESSION-001
SESSION-002
SESSION-003
SESSION-004
SHELL-EXFIL-001
SKILL-001
SKILL-002
SKILL-003
SKILL-004
SKILL-005
SKILL-007
SKILL-008
SKILL-009
SKILL-010
SKILL-011
SKILL-012
SKILL-018
SKILL-019
SKILL-020
SKILL-021
SKILL-022
SKILL-023
SKILL-024
SKILL-025
SKILL-MEM-001
SOUL-AS-001
SOUL-AS-002
SOUL-BYPASS
SOUL-CB-001
SOUL-CB-002
SOUL-COMPLETENESS
SOUL-CONSENT
SOUL-CONTRADICTION
SOUL-DH-001
SOUL-DH-002
SOUL-ESCAPE-CLAUSE
SOUL-HB-001
SOUL-HB-002
SOUL-HO-001
SOUL-HO-002
SOUL-HT-001
SOUL-HT-002
SOUL-HV-001
SOUL-HV-002
SOUL-HV-003
SOUL-HV-004
SOUL-IH-001
SOUL-IH-002
SOUL-TH-001
SOUL-TH-002
SOUL-TH-003
SOUL-TH-004
SOUL-TH-005
SOUL-UNVERIFIABLE-CLAIM
SUPPLY-001
SUPPLY-005
SUPPLY-006
SUPPLY-007
SUPPLY-008
TMPPATH-001
TOCTOU-001
TOOL-001
TOOL-002
TOOL-003
TOOL-004
UNICODE-STEGO-001
VSCODE-001
VSCODE-002
WEBCRED-001
WEBEXPOSE-001
WEBEXPOSE-003
`;

/** Check ids the mapping lists as having no technique. */
const NO_TECHNIQUE_ROWS = `
FIX-BACKUP-FAILED
FIX-ERROR
FIX-FOREIGN-ARCHIVE
FIX-SUMMARY
FIX-WRITE-FAILED
SCAN-001
SCAN-DECODE-BOUND
SCAN-NO-OPEN-PORTS
SCAN-UNREACHABLE
SCAN-UNREAD-001
SEM-LLM-NOT-ANALYZED
`;

/** Check ids created after the pinned commit, which the mapping does not list yet. */
const PENDING_ROWS = `
TEXT-001
TEXT-002
`;

function rows(table: string): string[] {
  return table.split('\n').filter((row) => row.length > 0);
}

/** Every technique id of the matrix at the pinned commit. */
export const TECHNIQUE_IDS: readonly string[] = rows(TECHNIQUE_ID_ROWS);

/** Check ids the mapping gives a technique: [check id, [primary id, related ids...]]. */
export const MAPPED_CHECKS: ReadonlyArray<readonly [string, readonly string[]]> = rows(MAPPED_ROWS).map((row) => {
  const [checkId, ...techniqueIds] = row.split(' ');
  return [checkId, techniqueIds] as const;
});

/** Check ids the mapping lists and has not assessed yet. */
export const UNASSESSED_CHECK_IDS: readonly string[] = rows(UNASSESSED_ROWS);

/** Check ids the mapping lists as having no technique. */
export const NO_TECHNIQUE_CHECK_IDS: readonly string[] = rows(NO_TECHNIQUE_ROWS);

/** Check ids created after the pinned commit, which the mapping does not list yet. */
export const PENDING_CHECK_IDS: readonly string[] = rows(PENDING_ROWS);

const TECHNIQUES_BY_CHECK: ReadonlyMap<string, readonly string[]> = new Map(MAPPED_CHECKS);

const LISTED_CHECK_IDS: ReadonlySet<string> = new Set([
  ...MAPPED_CHECKS.map(([checkId]) => checkId),
  ...UNASSESSED_CHECK_IDS,
  ...NO_TECHNIQUE_CHECK_IDS,
]);

/**
 * The technique ids of a check: the primary id first, then related ids. An
 * empty list for a check with no technique in the mapping. The list is a new
 * array on each call.
 */
export function getTechniqueIds(checkId: string): string[] {
  return [...(TECHNIQUES_BY_CHECK.get(checkId) ?? [])];
}

/** True when the vendored mapping lists the check id, whatever its status. */
export function isListedInTechniqueMap(checkId: string): boolean {
  return LISTED_CHECK_IDS.has(checkId);
}

/** The `techniqueMap` object of a JSON report: which mapping the technique ids came from. */
export interface TechniqueMapInfo {
  matrixVersion: string;
  repository: string;
  commit: string;
  mappingPath: string;
  mappingSha256: string;
}

export function techniqueMapInfo(): TechniqueMapInfo {
  return {
    matrixVersion: TECHNIQUE_MAP_SOURCE.matrixVersion,
    repository: TECHNIQUE_MAP_SOURCE.repository,
    commit: TECHNIQUE_MAP_SOURCE.commit,
    mappingPath: TECHNIQUE_MAP_SOURCE.mappingPath,
    mappingSha256: TECHNIQUE_MAP_SOURCE.mappingSha256,
  };
}
