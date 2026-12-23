/**
 * AIM-001 reads a package.json keyword by its parts: the keyword, trimmed and
 * lower-cased, is split at hyphens, underscores, dots, slashes and spaces, and
 * it marks an agent project when a part is exactly `agent`, `agents`,
 * `agentic` or `a2a`. An `agent` part that belongs to the name of an HTTP
 * connection agent (`user-agent`, `http-agent`, `https-agent`, `proxy-agent`,
 * `agent-base`) is the network sense of the word. An `agentCard` or `a2a`
 * field marks an agent project whatever the keywords are.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

let dir: string;

beforeEach(() => {
  dir = tempDir('hma-aim001-');
});

async function aim001(pkg: Record<string, unknown>): Promise<SecurityFinding[]> {
  await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify(pkg));
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings.filter((f: SecurityFinding) => f.checkId === 'AIM-001' && f.passed === false);
}

describe('AIM-001 agent keyword', () => {
  it('fires for a package with the exact keyword agent', async () => {
    expect(await aim001({ name: 'bot', version: '1.0.0', keywords: ['agent'] })).toHaveLength(1);
  });

  it('fires for a package that declares an a2a field', async () => {
    expect(await aim001({ name: 'bot', version: '1.0.0', a2a: { skills: [] } })).toHaveLength(1);
  });

  it('does not fire once an identity file is present', async () => {
    await fs.writeFile(path.join(dir, 'aim.json'), JSON.stringify({ name: 'bot', publicKey: 'k' }));
    expect(await aim001({ name: 'bot', version: '1.0.0', keywords: ['agent'] })).toEqual([]);
  });

  it('fires for a package that declares an agentCard field', async () => {
    expect(await aim001({ name: 'bot', version: '1.0.0', agentCard: { name: 'bot' } })).toHaveLength(1);
  });

  it('fires at medium severity on package.json, with no flag, setting or ignore file', async () => {
    const findings = await aim001({ name: 'bot', version: '1.0.0', keywords: ['agent'] });
    expect(findings.map((f) => [f.checkId, f.severity, f.file])).toEqual([['AIM-001', 'medium', 'package.json']]);
  });
});

describe('AIM-001 agent keyword, read by its parts', () => {
  const pkg = (keywords: unknown[]) => ({ name: 'lib', version: '1.0.0', keywords });

  it.each([
    'agent',
    'Agent',
    'AGENT',
    'a2a',
    'A2A',
    'agents',
    'ai-agent',
    'ai-agents',
    'agentic',
    'multi-agent',
    'llm-agent',
    'agent-framework',
    'a2a-protocol',
  ])('reports: %s', async (keyword) => {
    expect(await aim001(pkg([keyword]))).toHaveLength(1);
  });

  it('reports: a list with a number ahead of agent', async () => {
    expect(await aim001(pkg([42, 'agent']))).toHaveLength(1);
  });

  it('reports: agent with spaces around it, as the exact match did', async () => {
    expect(await aim001(pkg(['  Agent  ']))).toHaveLength(1);
  });

  it.each(['ai_agent', 'ai.agent', 'ai/agent', 'ai agent'])('reports: %s, split at its separator', async (keyword) => {
    expect(await aim001(pkg([keyword]))).toHaveLength(1);
  });

  it.each(['user-agent', 'reagent', 'agentkeepalive', 'magenta', 'reagents', 'https-proxy-agent'])(
    'does not report: %s',
    async (keyword) => {
      expect(await aim001(pkg([keyword]))).toEqual([]);
    },
  );

  it.each(['user_agent', 'user agent', 'useragent', 'http-agent', 'https-agent', 'proxy-agent', 'agent-base'])(
    'does not report the network agent name: %s',
    async (keyword) => {
      expect(await aim001(pkg([keyword]))).toEqual([]);
    },
  );

  it('does not report: a list with no string in it', async () => {
    expect(await aim001(pkg([42, null, { agent: true }, ['agent']]))).toEqual([]);
  });

  it('reports: ai-agent in a list that also holds user-agent and agent-base', async () => {
    expect(await aim001(pkg(['user-agent', 'agent-base', 'ai-agent']))).toHaveLength(1);
  });

  it('reports: one keyword that holds both a network agent name and an agent part', async () => {
    expect(await aim001(pkg(['user-agent-ai-agent']))).toHaveLength(1);
    expect(await aim001(pkg(['http-agent-agents']))).toHaveLength(1);
  });
});
