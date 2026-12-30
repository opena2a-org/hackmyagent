/**
 * The class the parser gives a JSON file that carries a top-level `servers`
 * key and is not named as an MCP config, as it stands today.
 *
 * `servers` is the key one assistant keeps its MCP server map under. The
 * parser's content rule for MCP configs reads `mcpServers` only, and it runs
 * before the rules below it. These tests hold the class each such file gets
 * today, one per rule that follows the MCP rule, so a later change that makes
 * the content rule read every assistant's key is measured against them.
 */

import { describe, it, expect } from 'vitest';
import { classifyArtifactType } from '../../src/nanomind-core/ingestion/artifact-parser';

const SERVERS = { servers: { files: { command: 'node', args: ['./tools/files.js'] } } };

function json(extra: Record<string, unknown>): string {
  return JSON.stringify({ ...SERVERS, ...extra }, null, 2);
}

describe('a JSON file with a top-level servers key keeps the class its name or its other keys give it', () => {
  it('named as a system prompt: system_prompt', () => {
    expect(classifyArtifactType(json({}), 'prompts/system-prompt.json')).toBe('system_prompt');
  });

  it('declaring agentType: agent_config', () => {
    expect(classifyArtifactType(json({ agentType: 'assistant' }), 'deploy/service.json')).toBe('agent_config');
  });

  it('declaring capabilities and constraints: agent_config', () => {
    expect(
      classifyArtifactType(json({ capabilities: ['read'], constraints: ['no-network'] }), 'deploy/service.json'),
    ).toBe('agent_config');
  });

  it('named agent.json: a2a_card', () => {
    expect(classifyArtifactType(json({ name: 'card' }), '.well-known/agent.json')).toBe('a2a_card');
  });

  it('named as an env file: env_file', () => {
    expect(classifyArtifactType(json({}), 'deploy/.env.json')).toBe('env_file');
  });

  it('holding a key shape: credential_file', () => {
    const key = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
    expect(classifyArtifactType(json({ accessKeyId: key }), 'deploy/service.json')).toBe('credential_file');
  });

  it('with nothing else: not an MCP config', () => {
    expect(classifyArtifactType(json({}), 'deploy/service.json')).not.toBe('mcp_config');
  });

  it('the same files under the mcpServers key are MCP configs', () => {
    const config = JSON.stringify({ mcpServers: SERVERS.servers, agentType: 'assistant' }, null, 2);
    expect(classifyArtifactType(config, 'deploy/service.json')).toBe('mcp_config');
  });
});
