/**
 * `trust` looks packages up in the registry `REGISTRY_URL` names, as the other
 * registry commands do, and `--registry-url` still overrides it. Before this,
 * the default of `trust --registry-url` was the public registry whatever
 * `REGISTRY_URL` held, so a run pointed at another registry queried the public
 * one. A `REGISTRY_URL` that is neither https nor plain http to this machine is
 * still refused before any lookup.
 *
 * Hermetic: the receivers are capture registries of
 * __tests__/helpers/outbound-capture.ts, processes of their own listening on
 * loopback; the CLI cannot reach any other host.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { runCli, startCaptureRegistry, type CaptureRegistry, type CliRun } from '../helpers/outbound-capture';

beforeAll(assertDistFresh);

let scratch = '';
let configured: CaptureRegistry;
let other: CaptureRegistry;

beforeAll(async () => {
  scratch = tempDir('hma-trust-registry-url-');
  fs.mkdirSync(path.join(scratch, 'configured'));
  fs.mkdirSync(path.join(scratch, 'other'));
  configured = await startCaptureRegistry(path.join(scratch, 'configured'));
  other = await startCaptureRegistry(path.join(scratch, 'other'));
}, 60_000);

afterAll(() => {
  configured?.stop();
  other?.stop();
});

function routes(run: CliRun): string[] {
  return run.requests.map((q) => `${q.method} ${q.url.split('?')[0]}`);
}

function trace(run: CliRun): string {
  return `status ${run.status}\nstdout:\n${run.stdout}\nstderr:\n${run.stderr}`;
}

describe('trust with REGISTRY_URL set and no --registry-url', () => {
  it('a single lookup queries the configured registry', () => {
    const run = runCli(['trust', 'example-trust-package', '--json'], { runDir: path.join(scratch, 'single'), registry: configured });
    expect(routes(run), trace(run)).toEqual(['GET /api/v1/trust/query']);
    expect(new URL(run.requests[0].url, 'http://localhost').searchParams.get('name')).toBe('example-trust-package');
  });

  it('a batch lookup queries the configured registry', () => {
    const run = runCli(['trust', '--batch', 'example-a', 'example-b', '--json'], { runDir: path.join(scratch, 'batch'), registry: configured });
    expect(routes(run), trace(run)).toEqual(['POST /api/v1/trust/batch']);
    expect(JSON.parse(run.requests[0].body).packages.map((p: { name: string }) => p.name)).toEqual(['example-a', 'example-b']);
  });

  it('an audit queries the configured registry', () => {
    const runDir = path.join(scratch, 'audit');
    fs.mkdirSync(path.join(scratch, 'audit-deps'));
    const deps = path.join(scratch, 'audit-deps', 'package.json');
    fs.writeFileSync(deps, JSON.stringify({ name: 'audit-fixture', version: '1.0.0', dependencies: { 'example-dep': '1.0.0' } }) + '\n');
    const run = runCli(['trust', '--audit', deps, '--json'], { runDir, registry: configured });
    expect(routes(run), trace(run)).toEqual(['POST /api/v1/trust/batch']);
    expect(JSON.parse(run.requests[0].body).packages.map((p: { name: string }) => p.name)).toEqual(['example-dep']);
  });
});

describe('trust --registry-url', () => {
  it('overrides REGISTRY_URL', () => {
    const before = configured.captured().length;
    const run = runCli(['trust', 'example-trust-package', '--json', '--registry-url', other.base], { runDir: path.join(scratch, 'override'), registry: configured });
    expect(configured.captured().slice(before), trace(run)).toEqual([]);
    const sent = other.captured().map((q) => `${q.method} ${q.url.split('?')[0]}`);
    expect(sent, trace(run)).toEqual(['GET /api/v1/trust/query']);
  });
});

describe('trust with a REGISTRY_URL that is refused', () => {
  it('ends with exit 1 and the refusal before any lookup', () => {
    const before = configured.captured().length;
    const run = runCli(['trust', 'example-trust-package', '--json'], {
      runDir: path.join(scratch, 'refused'),
      registry: configured,
      env: { REGISTRY_URL: 'http://example.com' },
    });
    expect(run.status, trace(run)).toBe(1);
    expect(run.stderr).toContain('Error: Registry URL must use HTTPS. Got: http://example.com');
    expect(configured.captured().slice(before)).toEqual([]);
  });
});
