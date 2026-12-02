/**
 * `openclaw.plugin.json` and `.nemoclaw/` make a target an OpenClaw project,
 * so the gateway and CVE findings count for it, only where the openclaw type
 * reports everything the type its package settles on would. A web app, an API
 * or an MCP server keeps its own type: those types run checks openclaw does
 * not, and a file in the scanned tree must not take them away.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner, openclawTypeCovers } from '../../src/hardening/scanner';
import type { ProjectType } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

const MARKERS = ['openclaw.plugin.json', '.nemoclaw'] as const;

const PACKAGES: Record<string, { pkg: Record<string, unknown>; type: ProjectType }> = {
  library: { pkg: { name: 't', version: '1.0.0' }, type: 'library' },
  cli: { pkg: { name: 't', version: '1.0.0', bin: { t: 'cli.js' } }, type: 'cli' },
  webapp: { pkg: { name: 't', version: '1.0.0', dependencies: { react: '18.0.0' } }, type: 'webapp' },
  api: { pkg: { name: 't', version: '1.0.0', dependencies: { express: '4.0.0' } }, type: 'api' },
  mcp: { pkg: { name: 't', version: '1.0.0', dependencies: { '@modelcontextprotocol/sdk': '1.0.0' } }, type: 'mcp' },
};

function project(pkg: Record<string, unknown>, marker?: string): string {
  const dir = tempDir('hma-oc-marker-');
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
  if (marker === '.nemoclaw') mkdirSync(path.join(dir, marker));
  else if (marker) writeFileSync(path.join(dir, marker), '{}\n');
  return dir;
}

async function projectType(dir: string): Promise<string> {
  return (await new HardeningScanner().scan({ targetDir: dir, scanDepth: 'quick' })).projectType;
}

async function platform(dir: string): Promise<string> {
  return (await new HardeningScanner().scan({ targetDir: dir, scanDepth: 'quick' })).platform;
}

describe('each OpenClaw and NemoClaw marker sets the openclaw platform', () => {
  const FIVE = ['.openclaw', '.moltbot', '.nemoclaw', 'openclaw.json', 'openclaw.plugin.json'] as const;

  it('a package with no marker is not on the openclaw platform (non-vacuity)', async () => {
    expect((await platform(project(PACKAGES.library.pkg))).split('+')).not.toContain('openclaw');
  }, 60_000);

  for (const marker of FIVE) {
    it(`a package holding ${marker} is on the openclaw platform`, async () => {
      const dir = project(PACKAGES.library.pkg);
      if (marker.startsWith('.')) mkdirSync(path.join(dir, marker));
      else writeFileSync(path.join(dir, marker), '{}\n');
      expect((await platform(dir)).split('+')).toContain('openclaw');
    }, 60_000);
  }
});

describe('openclaw.plugin.json and .nemoclaw/ as OpenClaw markers', () => {
  it('openclawTypeCovers: true where openclaw loses no check, false for webapp, api and mcp', () => {
    expect(openclawTypeCovers('library')).toBe(true);
    expect(openclawTypeCovers('cli')).toBe(true);
    expect(openclawTypeCovers('sdk')).toBe(true);
    expect(openclawTypeCovers('webapp')).toBe(false);
    expect(openclawTypeCovers('api')).toBe(false);
    expect(openclawTypeCovers('mcp')).toBe(false);
  });

  for (const [label, { pkg, type }] of Object.entries(PACKAGES)) {
    it(`a ${label} package with no marker is typed ${type} (non-vacuity)`, async () => {
      expect(await projectType(project(pkg))).toBe(type);
    }, 60_000);

    for (const marker of MARKERS) {
      const expected = openclawTypeCovers(type) ? 'openclaw' : type;
      it(`a ${label} package holding ${marker} is typed ${expected}`, async () => {
        expect(await projectType(project(pkg, marker))).toBe(expected);
      }, 60_000);
    }
  }
});
