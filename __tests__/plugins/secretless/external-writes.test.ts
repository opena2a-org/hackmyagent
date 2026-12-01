// secretless-ai's init writes its own files and names them only afterwards.
// A caller that allows only writes the plugin names first (fix-all passes
// `externalWrites: false`) gets no init run, no preview, and keeps the finding.

import { describe, it, expect } from 'vitest';
import { SecretlessPlugin } from '../../../src/plugins/secretless';
import { tempDir } from '../../helpers/temp-dir';

function stubbed() {
  const calls = { init: 0 };
  const api = {
    detectAITools: () => [{ tool: 'claude', configDir: '.claude', settingsFile: '.claude/settings.json', hooksSupported: true }],
    verify: () => ({ envVars: {}, exposedInContext: [], exposedInTranscripts: [], passed: false }),
    scan: () => [],
    init: () => {
      calls.init++;
      return { toolsDetected: ['claude'], toolsConfigured: ['claude'], filesCreated: ['x'], filesModified: [], secretsFound: 0 };
    },
  };
  const plugin = new SecretlessPlugin();
  (plugin as unknown as { api: typeof api }).api = api;
  return { plugin, calls };
}

describe('SecretlessPlugin under externalWrites: false', () => {
  it('does not run init and returns no remediation', async () => {
    const dir = tempDir('secretless-external-');
    const { plugin, calls } = stubbed();

    expect((await plugin.scan(dir)).map((f) => f.id)).toEqual(['SLAI-003']);
    expect(await plugin.fix(dir, { externalWrites: false })).toEqual([]);
    expect(calls.init).toBe(0);
  });

  it('previews nothing under --dry-run', async () => {
    const dir = tempDir('secretless-external-dry-');
    const { plugin, calls } = stubbed();

    expect(await plugin.fix(dir, { dryRun: true, externalWrites: false })).toEqual([]);
    expect(calls.init).toBe(0);
  });

  it('still runs init for a caller that does not set it', async () => {
    const dir = tempDir('secretless-external-default-');
    const { plugin, calls } = stubbed();

    expect((await plugin.fix(dir)).map((r) => r.findingId)).toEqual(['SLAI-001']);
    expect(calls.init).toBe(1);
  });
});
