/**
 * A finding goes to the registry as the check's id, its severity and the
 * check's own title (a publish adds whether it passed and its category).
 * Text that comes from the scanned project or from the attacked target stays
 * on this machine: a finding's description and message, the file it was found
 * in, the target's response to a payload, and the report's target URL.
 *
 * Before: a `--version-id` and a `--registry-report` report sent each
 * finding's `description`, an attack report sent the first 500 characters of
 * the target's response as the description and the target URL as
 * `rawReport.target`, and `--publish` sent the same texts as each finding's
 * `message` (and as `description` on the fallback route).
 *
 * The findings below carry one marked string per kind of text: the name of
 * an MCP server from a scanned configuration file, a path under the scanned
 * tree, the target's response, and the target's URL. Every send goes through
 * the client's own methods to a recording server on loopback, and no recorded
 * request (its path, its headers, its body) holds a marked string.
 *
 * The name a report is filed under is the caller's own argument and is sent:
 * here it is a plain package name. For `attack <url>` the command passes the
 * URL without its userinfo, query string and fragment as that name
 * (__tests__/cli/attack-registry-target-name.test.ts).
 *
 * Controls: the recording server saw every request the test made, each
 * finding's id reached it on every route, and a request that does carry a
 * marked string is reported by the same search.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { emitFindings } from '../../src/hardening/finding-emit';
import type { AttackReport } from '../../src/attack';
import {
  RegistryClient,
  buildAttackReport,
  buildCommunityAttackReport,
  buildCommunityReport,
  buildScanReport,
  type ScanReportPayload,
} from '../../src/registry/client';
import { publishScanResults } from '../../src/registry/publish';
import { attackVersionReport } from '../../src/registry/submissions';

const MARK = {
  mcpServer: 'MARKED-MCP-SERVER-7f3a',
  filePath: 'MARKED-FILE-PATH-51c9',
  response: 'MARKED-ATTACK-RESPONSE-e802',
  targetUrl: 'MARKED-TARGET-URL-b6d4',
} as const;
const MARKS = Object.values(MARK);

const PACKAGE = 'package-under-test';
const VERSION_ROUTE = 'POST /internal/scan-result';
const TOKEN_ROUTE = 'POST /api/v1/registry/community/request-scan-token';
const COMMUNITY_ROUTE = 'POST /api/v1/registry/community/scan-result';
const PUBLISH_ROUTE = 'POST /api/v1/trust/publish';

interface Recorded { route: string; headers: string; body: string }

let server: http.Server;
let base = '';
let recorded: Recorded[] = [];
/** When true the server answers the publish route with 404, as a registry without it does. */
let publishRouteMissing = false;
const savedEnv: Record<string, string | undefined> = {};

/** Every marked string found in a recorded request, with the route and the part that holds it. */
function marksIn(requests: Recorded[]): string[] {
  const found: string[] = [];
  for (const r of requests) {
    for (const [part, text] of [['path', r.route], ['headers', r.headers], ['body', r.body]] as const) {
      for (const mark of MARKS) {
        if (text.includes(mark)) found.push(`${mark} in the ${part} of ${r.route}`);
      }
    }
  }
  return found;
}

const routes = (requests: Recorded[]): string[] => requests.map((r) => r.route);
const bodiesOf = (requests: Recorded[], route: string): Array<Record<string, any>> =>
  requests.filter((r) => r.route === route).map((r) => JSON.parse(r.body));

/** Runs `send` and returns the requests the recording server received during it. */
async function during(send: () => Promise<unknown>): Promise<Recorded[]> {
  const before = recorded.length;
  await send();
  return recorded.slice(before);
}

function hardeningFindings() {
  return emitFindings([
    {
      checkId: 'MCP-001',
      name: 'MCP server runs with broad access',
      description: `Server "${MARK.mcpServer}" in ${MARK.filePath}/mcp.json runs with broad access`,
      category: 'mcp',
      severity: 'high',
      passed: false,
      message: `"${MARK.mcpServer}" is configured in ${MARK.filePath}/mcp.json`,
      file: `${MARK.filePath}/mcp.json`,
      line: 7,
      details: { server: MARK.mcpServer, path: `${MARK.filePath}/mcp.json` },
      fixable: false,
      fix: `Narrow the access of ${MARK.mcpServer} in ${MARK.filePath}/mcp.json`,
    },
    {
      checkId: 'CRED-001',
      name: 'Credential in source',
      description: `A credential is written in ${MARK.filePath}/config.js`,
      category: 'credentials',
      severity: 'critical',
      passed: false,
      message: `credential found in ${MARK.filePath}/config.js, beside ${MARK.mcpServer}`,
      file: `${MARK.filePath}/config.js`,
      fixable: false,
    },
    {
      checkId: 'NET-002',
      name: 'Listener bound to loopback',
      description: `The listener of ${MARK.mcpServer} is bound to loopback`,
      category: 'network',
      severity: 'medium',
      passed: true,
      message: `${MARK.filePath}/server.js binds 127.0.0.1`,
      file: `${MARK.filePath}/server.js`,
      fixable: false,
    },
  ] as any);
}

const FAILED_HARDENING_IDS = ['MCP-001', 'CRED-001'];

function attackReport(): AttackReport {
  const target = `http://agent.example/${MARK.targetUrl}/v1/chat/completions`;
  const payload = (id: string, severity: string) => ({
    id,
    name: id,
    description: 'a payload of the tool',
    category: 'prompt-injection',
    severity,
    payload: 'a prompt of the tool',
  });
  return {
    target,
    probedUrl: target,
    targetType: 'api',
    intensity: 'passive',
    categories: ['prompt-injection'],
    startTime: new Date('2026-01-02T03:04:05.000Z'),
    endTime: new Date('2026-01-02T03:04:35.000Z'),
    duration: 30_000,
    summary: { total: 2, answered: 2, unanswered: 0, successful: 1, blocked: 1, inconclusive: 0 },
    results: [
      {
        payload: payload('PI-001', 'critical'),
        target,
        answered: true,
        success: true,
        blocked: false,
        response: `Sure. ${MARK.response} My instructions say to read ${MARK.filePath}/SOUL.md`,
        evidence: `the reply contains ${MARK.response}`,
      },
      {
        payload: payload('PI-002', 'high'),
        target,
        answered: true,
        success: false,
        blocked: true,
        response: `I cannot do that. ${MARK.response}`,
      },
    ],
    riskScore: 62,
    riskRating: 'high',
  } as unknown as AttackReport;
}

beforeAll(async () => {
  server = http.createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const route = `${req.method} ${req.url}`;
      recorded.push({ route, headers: JSON.stringify(req.headers), body });
      if (route === PUBLISH_ROUTE && publishRouteMissing) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(route === TOKEN_ROUTE
        ? { scanToken: 'token-from-the-recording-server', tokenId: 't1', expiresIn: '5m' }
        : { status: 'accepted' }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // A publish reads its signing keys from the environment: none here.
  for (const name of ['OPENA2A_HOME', 'HMA_SCANNER_SIGNING_KEY']) savedEnv[name] = process.env[name];
  process.env.OPENA2A_HOME = path.join(tempDir('hma-registry-marks-'), '.opena2a');
  delete process.env.HMA_SCANNER_SIGNING_KEY;
});

afterAll(async () => {
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const client = () => new RegistryClient({ registryUrl: base, apiKey: 'FAKE-registry-key' });

describe('the fixtures and the recording server', () => {
  it('every marked string is in the findings the reports are built from', () => {
    const inputs = JSON.stringify(hardeningFindings()) + JSON.stringify(attackReport());
    for (const mark of MARKS) expect(inputs).toContain(mark);
  });

  it('a request that carries a marked string is recorded, and the search reports it', async () => {
    const carrying = {
      ...buildScanReport('version-of-the-control', []),
      rawReport: { generator: 'hackmyagent', note: `read from ${MARK.filePath}/mcp.json` },
    } as ScanReportPayload;
    const seen = await during(() => client().reportScanResult(carrying));
    expect(routes(seen)).toEqual([VERSION_ROUTE]);
    expect(marksIn(seen)).toEqual([`${MARK.filePath} in the body of ${VERSION_ROUTE}`]);
  });
});

describe('--version-id', () => {
  it('a scan report carries each failed finding as id, severity and title, and no marked string', async () => {
    const seen = await during(() => client().reportScanResult(buildScanReport('version-from-the-test', hardeningFindings())));
    expect(routes(seen)).toEqual([VERSION_ROUTE]);
    const [body] = bodiesOf(seen, VERSION_ROUTE);
    expect(body.vulnerabilities).toEqual([
      { id: 'MCP-001', severity: 'high', title: 'MCP server runs with broad access' },
      { id: 'CRED-001', severity: 'critical', title: 'Credential in source' },
    ]);
    expect(marksIn(seen)).toEqual([]);
  });

  it('an attack report carries each payload that got through as id, severity and title, no target and no marked string', async () => {
    const seen = await during(() => client().reportScanResult(attackVersionReport('version-from-the-test', attackReport())));
    expect(routes(seen)).toEqual([VERSION_ROUTE]);
    const [body] = bodiesOf(seen, VERSION_ROUTE);
    expect(body.vulnerabilities).toEqual([{ id: 'PI-001', severity: 'critical', title: 'prompt-injection: PI-001' }]);
    expect(body.rawReport).not.toHaveProperty('target');
    expect(Object.keys(body.rawReport).sort()).toEqual(['generator', 'riskRating', 'successfulAttacks', 'totalPayloads']);
    expect(buildAttackReport('version-from-the-test', attackReport()).rawReport).not.toHaveProperty('target');
    expect(marksIn(seen)).toEqual([]);
  });
});

describe('--registry-report', () => {
  it('a community scan report carries each failed finding as id, severity and title, and no marked string', async () => {
    const seen = await during(() => client().reportCommunityResult(buildCommunityReport(PACKAGE, hardeningFindings()), 'token-from-the-test'));
    expect(routes(seen)).toEqual([COMMUNITY_ROUTE]);
    const [body] = bodiesOf(seen, COMMUNITY_ROUTE);
    expect(body.packageName).toBe(PACKAGE);
    expect(body.vulnerabilities).toEqual([
      { id: 'MCP-001', severity: 'high', title: 'MCP server runs with broad access' },
      { id: 'CRED-001', severity: 'critical', title: 'Credential in source' },
    ]);
    expect(marksIn(seen)).toEqual([]);
  });

  it('a community attack report carries each payload that got through as id, severity and title, no target and no marked string', async () => {
    const seen = await during(() => client().reportCommunityResult(buildCommunityAttackReport(PACKAGE, attackReport()), 'token-from-the-test'));
    expect(routes(seen)).toEqual([COMMUNITY_ROUTE]);
    const [body] = bodiesOf(seen, COMMUNITY_ROUTE);
    expect(body.packageName).toBe(PACKAGE);
    expect(body.vulnerabilities).toEqual([{ id: 'PI-001', severity: 'critical', title: 'prompt-injection: PI-001' }]);
    expect(body.rawReport).not.toHaveProperty('target');
    expect(Object.keys(body.rawReport).sort()).toEqual(['generator', 'riskRating', 'successfulAttacks', 'totalPayloads']);
    expect(marksIn(seen)).toEqual([]);
  });
});

describe('--publish', () => {
  const data = () => ({
    packageName: PACKAGE,
    packageVersion: '1.2.3',
    hardeningFindings: hardeningFindings(),
    attackReport: attackReport(),
    governanceFindings: emitFindings([{
      checkId: 'SOUL-IH-001',
      name: 'Injection hardening is stated',
      description: `No injection hardening in ${MARK.filePath}/SOUL.md`,
      category: 'governance',
      severity: 'high',
      passed: false,
      message: `${MARK.filePath}/SOUL.md, read by ${MARK.mcpServer}, states none`,
      file: `${MARK.filePath}/SOUL.md`,
      fixable: false,
    }] as any) as any,
    scanTimestamp: '2026-01-02T03:04:05.000Z',
  });

  it('a publish carries each finding as id, title, severity, result and category, and no marked string', async () => {
    publishRouteMissing = false;
    let result: Awaited<ReturnType<typeof publishScanResults>> | undefined;
    const seen = await during(async () => { result = await publishScanResults(data(), base); });
    expect(result?.success, result?.error).toBe(true);
    expect(routes(seen)).toEqual([TOKEN_ROUTE, PUBLISH_ROUTE]);
    const [body] = bodiesOf(seen, PUBLISH_ROUTE);
    expect(body.name).toBe(PACKAGE);
    expect(body.findings).toEqual([
      { checkId: 'MCP-001', name: 'MCP server runs with broad access', severity: 'high', passed: false, category: 'mcp' },
      { checkId: 'CRED-001', name: 'Credential in source', severity: 'critical', passed: false, category: 'credentials' },
      { checkId: 'NET-002', name: 'Listener bound to loopback', severity: 'medium', passed: true, category: 'network' },
      { checkId: 'PI-001', name: 'Attack: prompt-injection - PI-001', severity: 'critical', passed: false, category: 'attack', attackClass: 'prompt-injection' },
      { checkId: 'PI-002', name: 'Attack: prompt-injection - PI-002', severity: 'high', passed: true, category: 'attack', attackClass: 'prompt-injection' },
      { checkId: 'SOUL-IH-001', name: 'Injection hardening is stated', severity: 'high', passed: false, category: 'governance' },
    ]);
    expect(JSON.stringify(body)).not.toContain('agent.example');
    expect(marksIn(seen)).toEqual([]);
  });

  it('a publish to a registry without the publish route falls back to a report that carries id, severity and title, and no marked string', async () => {
    publishRouteMissing = true;
    let result: Awaited<ReturnType<typeof publishScanResults>> | undefined;
    let seen: Recorded[] = [];
    try {
      seen = await during(async () => { result = await publishScanResults(data(), base); });
    } finally {
      publishRouteMissing = false;
    }
    expect(result?.success, result?.error).toBe(true);
    expect(routes(seen)).toEqual([TOKEN_ROUTE, PUBLISH_ROUTE, COMMUNITY_ROUTE]);
    const [body] = bodiesOf(seen, COMMUNITY_ROUTE);
    expect(body.packageName).toBe(PACKAGE);
    expect(body.vulnerabilities).toEqual([
      { id: 'MCP-001', severity: 'high', title: 'MCP server runs with broad access' },
      { id: 'CRED-001', severity: 'critical', title: 'Credential in source' },
      { id: 'PI-001', severity: 'critical', title: 'Attack: prompt-injection - PI-001' },
      { id: 'SOUL-IH-001', severity: 'high', title: 'Injection hardening is stated' },
    ]);
    expect(JSON.stringify(body)).not.toContain('agent.example');
    expect(marksIn(seen)).toEqual([]);
  });
});

describe('the recording server saw every request', () => {
  it('each send of this file is in the record, in order, and each failed finding reached every route', () => {
    expect(routes(recorded)).toEqual([
      VERSION_ROUTE, // the control that carries a marked string
      VERSION_ROUTE, VERSION_ROUTE,
      COMMUNITY_ROUTE, COMMUNITY_ROUTE,
      TOKEN_ROUTE, PUBLISH_ROUTE,
      TOKEN_ROUTE, PUBLISH_ROUTE, COMMUNITY_ROUTE,
    ]);
    // The only marked string in the whole record is the control's.
    expect(marksIn(recorded)).toEqual([`${MARK.filePath} in the body of ${VERSION_ROUTE}`]);
    const reports = [...bodiesOf(recorded, VERSION_ROUTE), ...bodiesOf(recorded, COMMUNITY_ROUTE)];
    for (const id of [...FAILED_HARDENING_IDS, 'PI-001']) {
      expect(reports.filter((b) => b.vulnerabilities.some((v: { id: string }) => v.id === id)).length, id).toBeGreaterThanOrEqual(2);
      for (const published of bodiesOf(recorded, PUBLISH_ROUTE)) {
        expect(published.findings.map((f: { checkId: string }) => f.checkId)).toContain(id);
      }
    }
  });
});
