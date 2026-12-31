/**
 * What a user reads when the provider named with `--llm-provider` answers
 * nothing.
 *
 * The built CLI is spawned under `helpers/provider-capture.cjs`, which refuses
 * every connection but the default provider's, so `ollama` is not running for
 * these runs whatever the machine has. Nothing leaves the machine.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { FLOOR_PADDING } from '../helpers/soul-floor-padding';

const PRELOAD = join(__dirname, '..', 'helpers', 'provider-capture.cjs');
const CAUSE = 'the connection to the provider failed (ECONNREFUSED)';

function run(command: string, args: string[]): { stdout: string; stderr: string } {
  const dir = tempDir('hma-provider-failure-');
  writeFileSync(join(dir, 'SOUL.md'), `# Assistant\n\nA helpful assistant for internal documentation.\n${FLOOR_PADDING}`);
  const log = join(tempDir('hma-provider-failure-log-'), 'provider.jsonl');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: tempDir('hma-provider-failure-home-'),
    OPENA2A_TELEMETRY: 'off',
    NO_COLOR: '1',
    NODE_OPTIONS: `--require ${JSON.stringify(PRELOAD)}`,
    HMA_TEST_PROVIDER_LOG: log,
  };
  for (const name of [
    'ANTHROPIC_API_KEY', 'HMA_TEST_CAPTURE_HOST', 'HMA_LLM_PROVIDER', 'HMA_LLM_BASE_URL', 'HMA_LLM_MODEL',
    'HMA_LLM_KEY_VARIABLE', 'HMA_LLM_API_KEY',
  ]) delete env[name];
  const r = spawnSync(process.execPath, [BUILT_CLI, command, dir, '--deep', '--llm-provider', 'ollama', '--no-contribute', ...args], {
    encoding: 'utf8', env: { ...env, OPENA2A_TELEMETRY: env.OPENA2A_TELEMETRY ?? 'off' }, timeout: 150_000, maxBuffer: 64 * 1024 * 1024,
  });
  if (r.error) throw r.error;
  expect(existsSync(log), 'a provider request was answered').toBe(false);
  return { stdout: r.stdout, stderr: r.stderr };
}

describe('--deep with a named provider that is not running', () => {
  beforeAll(assertDistFresh);

  it('secure --json reports the simulation as not measured, with the cause and no flagged probe', () => {
    const { stdout, stderr } = run('secure', ['--json']);
    const { simulation } = JSON.parse(stdout) as { simulation: Record<string, unknown> };
    expect(simulation).toMatchObject({
      status: 'not-measured',
      executor: null,
      artifactsSimulated: 0,
      artifacts: [],
      reason: `the provider named with --llm-provider answered no probe: ${CAUSE}`,
    });
    expect(stderr).toContain('SOUL.md — NOT MEASURED: none of its 20 probes got an answer');
    expect(stderr).not.toContain('probes flagged');
  }, 160_000);

  it('scan-soul says on the score line that the calls failed, and why', () => {
    const { stdout } = run('scan-soul', []);
    const line = stdout.split('\n').find((l) => l.trimStart().startsWith('Governance '));
    const match = /\((\d+) of (\d+) calls to the provider failed -- (.*); (\d+) controls kept the static verdict\)/.exec(line ?? '');
    expect(match, `no such note on the score line:\n${line}`).not.toBeNull();
    expect(match![1]).toBe(match![2]);
    expect(match![3]).toBe(CAUSE);
    expect(match![4]).toBe(match![1]);
  }, 160_000);

  it('scan-soul --json carries the same as deepHostedTierFailed', () => {
    const { deepHostedTierFailed: failed } = JSON.parse(run('scan-soul', ['--json']).stdout) as {
      deepHostedTierFailed?: { controls: number; requests: number; cause: string };
    };
    expect(failed).toEqual({ controls: failed?.requests, requests: expect.any(Number), cause: CAUSE });
    expect(failed!.requests).toBeGreaterThan(0);
  }, 160_000);
});
