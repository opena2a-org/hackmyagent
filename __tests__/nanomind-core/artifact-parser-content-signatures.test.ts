import { describe, it, expect } from 'vitest';
import { classifyArtifactType } from '../../src/nanomind-core/ingestion/artifact-parser';

/**
 * Regression tests for #411, the siblings of #410.
 *
 * The `agent_config`, `a2a_card`, `system_prompt` and `credential_file` signatures each tested
 * an unanchored substring: `/"agentType"|"capabilities".*"constraints"/s` on the raw text,
 * `path.includes('claude.md')`, and key shapes anywhere in a document. Plain documentation
 * classified as those types and was routed to analyzers that do not apply to it.
 *
 * The boundary is structure: a top-level key of a JSON object, an exact basename, and a
 * non-Markdown file for a credential store.
 */
describe('#411 artifact classifier: content signatures decide from structure', () => {
  describe('documentation from the report classifies as unknown', () => {
    it('a guide with a JSON example containing "agentType"', () => {
      const doc = [
        '# Agent cards',
        '',
        'An example card:',
        '',
        '```json',
        '{ "agentType": "assistant", "name": "helper" }',
        '```',
        '',
      ].join('\n');
      expect(classifyArtifactType(doc, 'docs/cards.md')).toBe('unknown');
    });

    it('a guide naming "capabilities" and "constraints" fifty lines apart', () => {
      const filler = Array.from({ length: 50 }, (_, i) => `Paragraph ${i} of the field reference.`);
      const doc = [
        '# Fields',
        '',
        'The `"capabilities"` field lists the tools an agent may call.',
        ...filler,
        'The `"constraints"` field limits how they are called.',
        '',
      ].join('\n');
      expect(classifyArtifactType(doc, 'docs/fields.md')).toBe('unknown');
    });

    it('a changelog whose path merely contains "claude.md"', () => {
      const doc = '# Changelog\n\n- 1.0.0: initial release\n';
      expect(classifyArtifactType(doc, 'docs/about-claude.md.backup')).toBe('unknown');
      expect(classifyArtifactType(doc, 'docs/not-claude.md.old')).toBe('unknown');
      expect(classifyArtifactType(doc, 'prompts/system-prompt.md.bak')).toBe('unknown');
    });

    it('a Markdown page documenting the AWS key format', () => {
      const example = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
      const doc = `# Key formats\n\nAWS access key ids look like \`${example}\`.\n`;
      expect(classifyArtifactType(doc, 'docs/key-formats.md')).toBe('unknown');
      expect(classifyArtifactType(doc, 'docs/KEY-FORMATS.MD')).toBe('unknown');
    });
  });

  describe('agent_config and a2a_card read top-level JSON keys', () => {
    it('a JSON object with a top-level agentType is an agent config', () => {
      const config = JSON.stringify({ agentType: 'assistant', tools: ['search'] }, null, 2);
      expect(classifyArtifactType(config, 'config/assistant.json')).toBe('agent_config');
    });

    it('top-level capabilities and constraints are an agent config, however far apart', () => {
      const config = JSON.stringify(
        {
          capabilities: ['read_files'],
          notes: Array.from({ length: 50 }, (_, i) => `note ${i}`),
          constraints: { maxSteps: 5 },
        },
        null,
        2,
      );
      expect(classifyArtifactType(config, 'config/worker.json')).toBe('agent_config');
    });

    it('JSONC with comments, a leading BOM and a trailing comma still reads its keys', () => {
      const config = [
        '\uFEFF// agent definition',
        '{',
        '  /* the kind of agent */',
        '  "agentType": "assistant",',
        '  "url": "https://example.com/a//b",',
        '}',
      ].join('\n');
      expect(classifyArtifactType(config, 'config/assistant.jsonc')).toBe('agent_config');
    });

    it('agentType nested below the top level, or as a string value, does not count', () => {
      const nested = JSON.stringify({ examples: [{ agentType: 'assistant' }], meta: { constraints: 1 } });
      expect(classifyArtifactType(nested, 'data/examples.json')).toBe('unknown');
      const asValue = JSON.stringify({ field: 'agentType', other: '"capabilities": "constraints"' });
      expect(classifyArtifactType(asValue, 'data/fields.json')).toBe('unknown');
    });

    it('agent.json is still an A2A card by name', () => {
      expect(classifyArtifactType('{"name": "x"}', '.well-known/agent.json')).toBe('a2a_card');
    });
  });

  describe('system_prompt matches exact basenames', () => {
    it.each([
      'CLAUDE.md',
      '.claude/CLAUDE.md',
      'claude.md',
      '.cursorrules',
      '.windsurfrules',
      '.clinerules',
      '.clinerules/coding-style.md',
      'prompts/system-prompt.md',
      'SystemPrompt.txt',
      'system-prompt',
    ])('%s is a system prompt', (path) => {
      expect(classifyArtifactType('Follow the coding style.\n', path)).toBe('system_prompt');
    });
  });

  describe('system_prompt reads the name before the first dot, and a suffix after it', () => {
    it.each([
      'system-prompt.prod.md',
      'prompts/system-prompt.prod.md',
      'system-prompt-v2.txt',
      'agent/system-prompt.en.md',
      'system_prompt.md',
      'prompts/system_prompt-staging.txt',
    ])('%s is a system prompt', (path) => {
      expect(classifyArtifactType('Follow the coding style.\n', path)).toBe('system_prompt');
    });

    it.each([
      'system-prompt.md.bak',
      'system-prompt.md.backup',
      'system-prompt.md.old',
      'system-prompt.md.orig',
      'system-prompt.md~',
      'docs/about-claude.md.backup',
      'docs/about-system-prompt.md',
      'system-prompts.md',
    ])('%s is not', (path) => {
      expect(classifyArtifactType('Follow the coding style.\n', path)).toBe('unknown');
    });
  });

  describe('a JSON array of agent objects is an agent config (#918)', () => {
    it('an array whose element objects carry agentType', () => {
      const agents = JSON.stringify(
        [
          { agentType: 'assistant', name: 'helper' },
          { agentType: 'planner', name: 'lead' },
        ],
        null,
        2,
      );
      expect(classifyArtifactType(agents, 'config/agents.json')).toBe('agent_config');
    });

    it('an array with one element declaring capabilities and constraints among other objects', () => {
      const agents = JSON.stringify([
        { name: 'readme' },
        { capabilities: ['read_files'], constraints: { maxSteps: 5 } },
      ]);
      expect(classifyArtifactType(agents, 'data/fleet.json')).toBe('agent_config');
    });

    it('JSONC with comments, a leading BOM and a trailing comma', () => {
      const agents = ['\uFEFF// fleet', '[', '  /* first */', '  { "agentType": "assistant", },', ']'].join('\n');
      expect(classifyArtifactType(agents, 'config/fleet.jsonc')).toBe('agent_config');
    });

    it('agentType nested below an element object, or as a string value, does not count', () => {
      const nested = JSON.stringify([{ examples: [{ agentType: 'assistant' }] }, [{ agentType: 'x' }]]);
      expect(classifyArtifactType(nested, 'data/examples.json')).toBe('unknown');
      const asValue = JSON.stringify(['agentType', { field: 'agentType' }]);
      expect(classifyArtifactType(asValue, 'data/fields.json')).toBe('unknown');
    });

    it('an array of agents keeps the type an earlier signature gives it', () => {
      const key = ['sk-ant-', 'api03-', 'A'.repeat(40)].join('');
      const withKey = JSON.stringify([{ agentType: 'assistant', apiKey: key }]);
      expect(classifyArtifactType(withKey, 'config/agents.json')).toBe('credential_file');
      const card = JSON.stringify([{ agentType: 'assistant' }]);
      expect(classifyArtifactType(card, '.well-known/agent.json')).toBe('a2a_card');
      expect(classifyArtifactType(card, 'deploy/.env.agents')).toBe('env_file');
    });

    it('a Markdown page opening with a link and naming agentType later is not one', () => {
      const doc = '[Agents](./agents.md)\n\nAn example: `[{ "agentType": "assistant" }]`\n';
      expect(classifyArtifactType(doc, 'docs/fleet.md')).toBe('unknown');
    });
  });

  describe('a file under a system-prompt directory is a system prompt (#918)', () => {
    it.each([
      'system-prompt/base.md',
      'prompts/system-prompt/base.md',
      'agent/system-prompts/en/greeting.txt',
      'system_prompt/support.md',
      'SystemPrompt/support',
      'systemprompts\\windows.md',
    ])('%s is a system prompt', (path) => {
      expect(classifyArtifactType('Follow the coding style.\n', path)).toBe('system_prompt');
    });

    it.each([
      'system-prompt/base.md.bak',
      'system-prompt/base.md~',
      'about-system-prompt/base.md',
      'system-prompt-archive/base.md',
      'docs/system-prompt.md/notes.txt',
    ])('%s is not', (path) => {
      expect(classifyArtifactType('Follow the coding style.\n', path)).toBe('unknown');
    });

    it('a file under one keeps the type an earlier signature gives it', () => {
      expect(classifyArtifactType('export const x = 1;\n', 'system-prompt/build.ts')).toBe('source_code');
      expect(classifyArtifactType('API_URL=https://example.com\n', 'system-prompt/.env')).toBe('env_file');
      const header = ['-----BEGIN RSA', 'PRIVATE KEY-----'].join(' ');
      expect(classifyArtifactType(`${header}\nMIIB\n`, 'system-prompt/deploy_key')).toBe('credential_file');
      expect(classifyArtifactType('{"name": "x"}', 'system-prompt/agent.json')).toBe('a2a_card');
    });
  });

  describe('credential_file still names non-Markdown files carrying a key', () => {
    it('a YAML config with an AWS key', () => {
      const content = `aws:\n  accessKeyId: ${['AKIA', 'ABCDEFGHIJKLMNOP'].join('')}\n`;
      expect(classifyArtifactType(content, 'deploy/settings.yaml')).toBe('credential_file');
    });

    it('a private key file', () => {
      const header = ['-----BEGIN RSA', 'PRIVATE KEY-----'].join(' ');
      const content = `${header}\nMIIB\n`;
      expect(classifyArtifactType(content, 'keys/deploy_key')).toBe('credential_file');
    });
  });
});
