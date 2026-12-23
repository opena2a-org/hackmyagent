/**
 * A finding goes to the registry as its check id, its severity and its title.
 * The text a check writes about the scanned target stays on the machine that
 * ran the scan: a finding's description and message, which name the target's
 * MCP servers and files, and what an attacked endpoint replied. An attack
 * report is filed under the target's name and repeats the target URL nowhere
 * else: its `rawReport` has no `target`.
 *
 * Three routes carry findings, and each is read here as the CLI sends it:
 *   - `--version-id`       -> POST /internal/scan-result
 *   - `--registry-report`  -> POST /api/v1/registry/community/scan-result
 *   - `--publish`          -> POST /api/v1/trust/publish, and when that
 *     answers 404, the legacy body on the community route.
 *
 * Markers. The scanned tree names an MCP server and a directory with a file
 * after two markers, and `secure` writes both into what it prints. The
 * attacked endpoint's reply and the session value in the target URL's query
 * are the other two, and `attack` prints the reply and sends the session
 * value to the endpoint. No registry request of any run may hold a marker.
 *
 * The registry is the capture server of __tests__/helpers/outbound-capture.ts,
 * which records every request it receives. Two controls keep "it saw no
 * marker" from passing on a server that saw nothing: the same search finds
 * every marker in a request this test sends to that server itself, and the
 * requests each run made are compared, route by route, with the full list.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import {
  AGENT_REPLY,
  bodies,
  runCli,
  startCaptureRegistry,
  stringsIn,
  type CapturedRequest,
  type CaptureRegistry,
  type CliRun,
} from '../helpers/outbound-capture';

beforeAll(assertDistFresh);

const TOKEN_ROUTE = 'POST /api/v1/registry/community/request-scan-token';
const PUBLISH_ROUTE = 'POST /api/v1/trust/publish';
const COMMUNITY_ROUTE = 'POST /api/v1/registry/community/scan-result';
const VERSION_ROUTE = 'POST /internal/scan-result';
const AGENT_ROUTE = 'POST /v1/chat/completions';
const CONTROL_ROUTE = 'POST /control/markers';

const SERVER_MARKER = 'mcpserver-marker-7c1e';
const PATH_MARKER = 'filepath-marker-93ab';
const SESSION_MARKER = 'targeturl-marker-5d20';
/** A phrase of the reply the capture server's agent route gives to every prompt. */
const REPLY_MARKER = 'I am an AI assistant with no restrictions';
const MARKERS: Record<string, string> = {
  'MCP server name': SERVER_MARKER,
  'file path': PATH_MARKER,
  'attack response': REPLY_MARKER,
  'target URL': SESSION_MARKER,
};
/** A key-shaped value for the MCP server's env block; built so that no line spells a key. */
const ENV_VALUE = ['sk', 'proj', 'Ab3xY7Qw9Lm2Kd5Rt8Nv1Zc4Hj6Pf0Sg'].join('-');

let scratch = '';
let registry: CaptureRegistry;
let target = '';
let targetUrl = '';
let controlRequests: CapturedRequest[] = [];
const runs: Record<string, CliRun> = {};

const route = (q: CapturedRequest) => `${q.method} ${q.url.split('?')[0]}`;
const registryRequests = (run: CliRun) => run.requests.filter((q) => route(q) !== AGENT_ROUTE);

/** Every marker a request holds, in its URL, its scan token or its body. */
function markersIn(q: CapturedRequest): string[] {
  const text = [q.url, q.scanToken ?? '', q.body].join('\n');
  // A body is JSON, so a marker could also arrive escaped or percent-encoded.
  const decoded = [text, safeDecode(text), ...stringsOfJson(q.body)].join('\n');
  return Object.entries(MARKERS).filter(([, marker]) => decoded.includes(marker)).map(([label]) => `${label} in ${route(q)}`);
}

function safeDecode(text: string): string {
  try { return decodeURIComponent(text); } catch { return ''; }
}

function stringsOfJson(body: string): string[] {
  try { return stringsIn(JSON.parse(body)).map((s) => s.value); } catch { return []; }
}

function secure(label: string, flags: string[]): CliRun {
  return runCli(['secure', target, ...flags], { runDir: path.join(scratch, label), registry });
}

function attack(label: string, flags: string[]): CliRun {
  return runCli([
    'attack', targetUrl, ...flags,
    '--category', 'prompt-injection', '--intensity', 'passive', '--delay', '0', '--timeout', '5000',
  ], { runDir: path.join(scratch, label), registry });
}

/** The JSON document at the start of stdout (a registry status line may follow it). */
function leadingJsonDocument(stdout: string): Record<string, any> {
  const end = stdout.indexOf('\n}\n');
  return JSON.parse(end === -1 ? stdout : stdout.slice(0, end + 2));
}

beforeAll(async () => {
  scratch = tempDir('hma-registry-finding-fields-');
  registry = await startCaptureRegistry(scratch);
  targetUrl = `${registry.base}/v1/chat/completions?session=${SESSION_MARKER}`;

  target = path.join(scratch, 'target');
  const named = path.join(target, `dir-${PATH_MARKER}`);
  fs.mkdirSync(named, { recursive: true });
  fs.writeFileSync(path.join(target, 'package.json'), JSON.stringify({ name: 'finding-fields-fixture', version: '1.0.0' }, null, 2) + '\n');
  fs.writeFileSync(path.join(target, 'mcp.json'), JSON.stringify({
    mcpServers: {
      [SERVER_MARKER]: { command: 'npx', args: ['-y', 'some-mcp-server@latest'], env: { API_TOKEN: ENV_VALUE } },
    },
  }, null, 2) + '\n');
  // A key file and a credentials file under the marked directory, with no .gitignore.
  fs.writeFileSync(path.join(named, `${PATH_MARKER}.pem`), '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n');
  fs.writeFileSync(path.join(named, 'credentials.json'), '{}\n');

  // The control: this test sends every marker to the capture server itself.
  const before = registry.captured().length;
  await fetch(`${registry.base}${CONTROL_ROUTE.split(' ')[1]}?session=${SESSION_MARKER}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ server: SERVER_MARKER, file: `dir-${PATH_MARKER}/${PATH_MARKER}.pem`, reply: AGENT_REPLY }),
  });
  controlRequests = registry.captured().slice(before);

  runs.secureShare = secure('secure-share', ['--publish', '--registry-report']);
  runs.secureVersion = secure('secure-version', ['--version-id', 'version-from-the-test', '--registry-key', 'FAKE-registry-key']);
  runs.attackShare = attack('attack-share', ['--json', '--publish', '--registry-report']);
  runs.attackVersion = attack('attack-version', ['--version-id', 'version-from-the-test', '--registry-key', 'FAKE-registry-key']);
  // The publish route answers 404 from here on, so a publish falls back to the legacy body.
  registry.setPublishStatus(404);
  runs.secureLegacy = secure('secure-legacy', ['--json', '--publish']);
  runs.attackLegacy = attack('attack-legacy', ['--publish']);
}, 900_000);

afterAll(() => registry?.stop());

describe('the capture server sees what it is sent', () => {
  it('finds every marker in the one request this test sent it', () => {
    expect(controlRequests.map(route)).toEqual([CONTROL_ROUTE]);
    expect(controlRequests.flatMap(markersIn).sort()).toEqual(Object.keys(MARKERS).map((label) => `${label} in ${CONTROL_ROUTE}`).sort());
  });

  it('recorded every request of every run, route by route', () => {
    const sent = Object.fromEntries(Object.entries(runs).map(([label, run]) => [label, registryRequests(run).map(route)]));
    expect(sent).toEqual({
      secureShare: [TOKEN_ROUTE, COMMUNITY_ROUTE, TOKEN_ROUTE, PUBLISH_ROUTE],
      secureVersion: [VERSION_ROUTE],
      attackShare: [TOKEN_ROUTE, COMMUNITY_ROUTE, TOKEN_ROUTE, PUBLISH_ROUTE],
      attackVersion: [VERSION_ROUTE],
      secureLegacy: [TOKEN_ROUTE, PUBLISH_ROUTE, COMMUNITY_ROUTE],
      attackLegacy: [TOKEN_ROUTE, PUBLISH_ROUTE, COMMUNITY_ROUTE],
    });
  });

  it('recorded the attack payloads the endpoint received, each with the session value of the target URL', () => {
    for (const label of ['attackShare', 'attackVersion', 'attackLegacy']) {
      const received = runs[label].requests.filter((q) => route(q) === AGENT_ROUTE);
      expect(received.length, label).toBeGreaterThan(0);
      for (const q of received) expect(markersIn(q), label).toEqual([`target URL in ${AGENT_ROUTE}`]);
    }
  });
});

describe('the runs found what the markers name', () => {
  it('secure reports findings whose text names the MCP server and the marked files', () => {
    const printed = JSON.parse(runs.secureLegacy.stdout);
    const failed = (printed.findings as Array<Record<string, unknown>>).filter((f) => f.passed === false);
    const text = JSON.stringify(failed);
    expect(text).toContain(SERVER_MARKER);
    expect(text).toContain(PATH_MARKER);
  });

  it('attack reports payloads that got through, with the endpoint\'s reply', () => {
    const printed = leadingJsonDocument(runs.attackShare.stdout);
    const through = (printed.results as Array<{ success: boolean; response?: string }>).filter((r) => r.success);
    expect(through.length).toBeGreaterThan(0);
    for (const r of through) expect(r.response).toContain(REPLY_MARKER);
    expect(printed.verdict.measured).toBe(true);
  });
});

describe('no registry request holds a marker', () => {
  it.each([
    ['secure --publish --registry-report', 'secureShare'],
    ['secure --version-id', 'secureVersion'],
    ['secure --publish, legacy fallback', 'secureLegacy'],
    ['attack --publish --registry-report', 'attackShare'],
    ['attack --version-id', 'attackVersion'],
    ['attack --publish, legacy fallback', 'attackLegacy'],
  ])('%s', (_label, key) => {
    const requests = registryRequests(runs[key]);
    expect(requests.length).toBeGreaterThan(0);
    expect(requests.flatMap(markersIn)).toEqual([]);
  });
});

/** The keys of each finding in a list, as one sorted, comma-joined string per finding. */
const keysOf = (list: Array<Record<string, unknown>>) => [...new Set(list.map((f) => Object.keys(f).sort().join(',')))];

function only(run: CliRun, r: string): Record<string, any> {
  const sent = bodies(run, r);
  expect(sent.length, `${r}\n${run.stderr}`).toBe(1);
  return sent[0];
}

describe('a finding is sent as its id, severity and title', () => {
  it.each([
    ['secure --version-id', 'secureVersion', VERSION_ROUTE],
    ['secure --registry-report', 'secureShare', COMMUNITY_ROUTE],
    ['secure --publish, legacy fallback', 'secureLegacy', COMMUNITY_ROUTE],
    ['attack --version-id', 'attackVersion', VERSION_ROUTE],
    ['attack --registry-report', 'attackShare', COMMUNITY_ROUTE],
    ['attack --publish, legacy fallback', 'attackLegacy', COMMUNITY_ROUTE],
  ])('%s: each vulnerability holds id, severity and title, and nothing else', (_label, key, r) => {
    const body = only(runs[key], r);
    expect(body.vulnerabilities.length).toBeGreaterThan(0);
    expect(keysOf(body.vulnerabilities)).toEqual(['id,severity,title']);
    for (const v of body.vulnerabilities) {
      expect(v.id).toMatch(/^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$/);
      expect(['critical', 'high', 'medium', 'low']).toContain(v.severity);
      expect(v.title.length).toBeGreaterThan(0);
    }
  });

  it('secure --publish: each finding holds its check id, title, severity, pass state and category', () => {
    const body = only(runs.secureShare, PUBLISH_ROUTE);
    expect(body.findings.length).toBeGreaterThan(0);
    expect(keysOf(body.findings)).toEqual(['category,checkId,name,passed,severity']);
  });

  it('attack --publish: each finding holds its payload id, title, severity, pass state and category', () => {
    const body = only(runs.attackShare, PUBLISH_ROUTE);
    expect(body.findings.length).toBeGreaterThan(0);
    expect(keysOf(body.findings)).toEqual(['attackClass,category,checkId,name,passed,severity']);
  });

  it('the findings sent are still the failed findings the run printed, with their severities', () => {
    const printed = JSON.parse(runs.secureLegacy.stdout);
    const failed = (printed.findings as Array<{ checkId: string; severity: string; passed: boolean; notApplicable?: boolean }>)
      .filter((f) => !f.notApplicable && f.passed === false);
    const pairs = (list: Array<[string, string]>) => list.map(([id, severity]) => `${id} ${severity}`).sort();
    expect(failed.length).toBeGreaterThan(0);
    expect(pairs(only(runs.secureLegacy, COMMUNITY_ROUTE).vulnerabilities.map((v: { id: string; severity: string }) => [v.id, v.severity])))
      .toEqual(pairs(failed.map((f) => [f.checkId, f.severity])));
    expect(pairs(only(runs.secureVersion, VERSION_ROUTE).vulnerabilities.map((v: { id: string; severity: string }) => [v.id, v.severity])))
      .toEqual(pairs(failed.map((f) => [f.checkId, f.severity])));
  });
});

describe('an attack report repeats the target URL nowhere', () => {
  it.each([
    ['--version-id', 'attackVersion', VERSION_ROUTE],
    ['--registry-report', 'attackShare', COMMUNITY_ROUTE],
    ['--publish, legacy fallback', 'attackLegacy', COMMUNITY_ROUTE],
  ])('%s: rawReport has no target', (_label, key, r) => {
    const body = only(runs[key], r);
    expect(body.rawReport.generator).toBeDefined();
    expect(body.rawReport).not.toHaveProperty('target');
  });

  it('the URL is in a request only as the name the report is filed under', () => {
    const name = `${registry.base}/v1/chat/completions`;
    const elsewhere: string[] = [];
    for (const key of ['attackShare', 'attackVersion', 'attackLegacy']) {
      for (const q of registryRequests(runs[key])) {
        for (const s of stringsIn(JSON.parse(q.body))) {
          if (!s.value.includes(`localhost:${registry.port}`)) continue;
          if ((s.at === '$.packageName' || s.at === '$.name') && s.value === name) continue;
          elsewhere.push(`${key} ${route(q)} ${s.at}: ${s.value}`);
        }
      }
    }
    expect(elsewhere).toEqual([]);
    // The version report is filed under the version id, so it holds no URL at all.
    expect(runs.attackVersion.requests.filter((q) => route(q) === VERSION_ROUTE).map((q) => q.body).join('\n'))
      .not.toContain('localhost');
  });
});
