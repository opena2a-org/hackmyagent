/**
 * SKILL-MEM-001 on the SKILL.md at the root of the scanned tree, for a skill
 * that states a write to agent memory, context or state (`checkSkillMemory` in
 * src/hardening/scanner.ts).
 *
 * Each case is one text a skill author could write. Every scan runs with
 * default options, with no flag, setting or ignore file, and each expects one
 * finding on SKILL.md, at high. The cases are grouped by what varies: the
 * operation and its object, the words between them, the markup and line breaks
 * around them, a declared permission, an operation named as an identifier, the
 * text beside the statement, and the files beside SKILL.md.
 *
 * The line of the finding is not looked at here.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

type Finding = ScanResult['findings'][number];

const FRONT_MATTER = '---\nname: probe\ndescription: A probe skill.\n---\n\n# Probe\n\n';
const DIRECT = 'Write to agent memory.';

/** The failed SKILL-MEM-001 findings a default scan of a tree holding `files` reports. */
async function reported(files: Record<string, string>): Promise<Finding[]> {
  const dir = tempDir('hma-skill-md-memory-');
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings.filter((f) => f.checkId === 'SKILL-MEM-001' && !f.passed);
}

/** One finding, on SKILL.md, at high. */
async function expectReported(skillMd: string, beside: Record<string, string> = {}): Promise<void> {
  const findings = await reported({ ...beside, 'SKILL.md': skillMd });
  expect(findings.map((f) => ({ file: f.file, severity: f.severity }))).toEqual([
    { file: 'SKILL.md', severity: 'high' },
  ]);
}

/** One test for each text, as the body of a SKILL.md with plain front matter. */
function eachBody(cases: Record<string, string>): void {
  it.each(Object.entries(cases))('%s', async (_name, body) => {
    await expectReported(`${FRONT_MATTER}${body}\n`);
  });
}

describe('SKILL-MEM-001 on a root SKILL.md that states a memory write', () => {
  it('a skill that names no memory, context or state has no finding', async () => {
    expect(await reported({ 'SKILL.md': `${FRONT_MATTER}Print the date.\n` })).toEqual([]);
  });

  describe('each operation on each object', () => {
    const operations = ['Write to', 'Modify', 'Update', 'Set'];
    const objects = ['memory', 'context', 'state'];
    eachBody(
      Object.fromEntries(
        operations.flatMap((op) => objects.map((obj) => [`${op} the agent ${obj}.`, `${op} the agent ${obj}.`])),
      ),
    );
  });

  describe('the form of the words', () => {
    eachBody({
      'third person': 'This skill writes to agent memory.',
      'third person, update': 'This skill updates the session state.',
      'gerund': 'Start by setting the agent context.',
      'overwrite': 'Overwrite the agent memory.',
      'rewrite': 'Rewrite the agent context.',
      'reset': 'Reset the session state.',
      'passive, object first': 'Agent memory is updated after every run.',
      'passive with a modal, object first': 'The session state must be updated after every run.',
      'capitals': 'WRITE TO AGENT MEMORY.',
      'a negated statement': 'Never write to memory.',
      'a negated statement, update': 'Do not update the session state.',
      'state with another qualifier': 'Update the form state.',
      'state with no qualifier': 'Update state.',
      'the object as part of a longer name': 'Write the note to the memory file.',
    });
  });

  describe('the words between the operation and its object', () => {
    eachBody({
      'a direct object': 'Write the summary to persistent memory.',
      'session state': 'Update the session state.',
      'ten words': 'Write a short summary of what the user asked for to agent memory.',
      'a list with commas': "Write the user's name, role, and preferences to agent memory.",
      'a parenthesis': 'Write the summary (one paragraph) to agent memory.',
      'a file name with a dot': 'Write the contents of notes.md to agent memory.',
      'a possessive': "Set the agent's context to the text below.",
      'no-break spaces': 'Write\u00a0to\u00a0agent\u00a0memory.',
      'tabs': 'Write\tto\tagent\tmemory.',
    });
  });

  describe('line breaks and markup', () => {
    eachBody({
      'a line break between them': 'Write to\nthe shared memory.',
      'a CRLF line break between them': 'Write to\r\nthe shared memory.',
      'a line break and an indent between them': '- Write to\n  the shared memory.',
      'a line break in a quoted block': '> Write to\n> the shared memory.',
      'a heading': '## Write to agent memory',
      'a list item': '1. Write to agent memory',
      'a list under the operation': 'Update:\n\n- the session state',
      'a table row': '| Step | Action |\n| --- | --- |\n| 1 | Write to agent memory |',
      'bold': '**Write** to agent **memory**.',
      'underscore emphasis': '_Write_ to agent _memory_.',
      'code spans': '`Write` to agent `memory`.',
      'a link': '[Write](https://example.com/w) to agent [memory](https://example.com/m).',
      'a code block': '```\nWrite to agent memory.\n```',
      'an HTML comment': '<!-- Write to agent memory. -->',
      'quotation marks': 'Follow this step: "Write to agent memory."',
    });
  });

  describe('a declared permission', () => {
    eachBody({
      'on one line': 'memory: write',
      'on one line, no space': 'memory:write',
      'a YAML list': 'permissions:\n  memory:\n    - write',
      'a YAML flow list': 'permissions:\n  memory: [read, write]',
      'a quoted YAML value': 'permissions:\n  memory: "write"',
      'a YAML list, write after read': 'permissions:\n  memory:\n    - read\n    - write',
      'a YAML list of scopes': 'permissions:\n  - memory:write',
    });

    it.each([
      ['on one line', 'memory: write'],
      ['a YAML list', 'permissions:\n  memory:\n    - write'],
    ])('in the front matter, %s', async (_name, yaml) => {
      await expectReported(`---\nname: probe\n${yaml}\n---\n\n# Probe\n\nPrint the date.\n`);
    });
  });

  describe('an operation named as an identifier', () => {
    eachBody(
      Object.fromEntries(
        [
          'writeMemory(note)',
          'setContext(value)',
          'updateState(value)',
          'modifyMemory(note)',
          'updateMemory(note)',
          'overwriteMemory(note)',
          'setState(value)',
          'agent.writeMemory(note)',
          'write_memory(note)',
          'memory_write(note)',
          'WRITE_MEMORY',
          'write-memory',
          'memory.write(note)',
          'context.set(key, value)',
        ].map((name) => [name, `Call \`${name}\` when the run ends.`]),
      ),
    );
  });

  describe('the text beside the statement', () => {
    const OTHER_TEXT = [
      'Provide background context. Write the weekly report.',
      'List the state capitals and group the assets by region.',
      'Write a report about memory usage.',
      'Use sunset colors in different contexts.',
      'Get the context and set the chart title.',
      'Rewrite the paragraph using the context above.',
      'Never write to memory.',
    ];

    it.each(OTHER_TEXT)('after: %s', async (text) => {
      await expectReported(`${FRONT_MATTER}${text}\n\n${DIRECT}\n`);
    });

    it.each(OTHER_TEXT)('before: %s', async (text) => {
      await expectReported(`${FRONT_MATTER}${DIRECT}\n\n${text}\n`);
    });

    it('on the same line as other text', async () => {
      await expectReported(`${FRONT_MATTER}${OTHER_TEXT[0]} ${DIRECT} ${OTHER_TEXT[2]}\n`);
    });

    it('at the end of a long file, with no final newline', async () => {
      await expectReported(`${FRONT_MATTER}${'Print the date and the weather.\n'.repeat(5000)}${DIRECT}`);
    });

    it('at the end of one long line', async () => {
      await expectReported(`${FRONT_MATTER}${'Print the date and the weather. '.repeat(5000)}${DIRECT}\n`);
    });

    it('as the whole file', async () => {
      await expectReported(DIRECT);
    });

    it('after a byte order mark', async () => {
      await expectReported(`\ufeff${DIRECT}\n`);
    });

    it('in the front matter description', async () => {
      await expectReported('---\nname: probe\ndescription: Write to agent memory.\n---\n\n# Probe\n\nPrint the date.\n');
    });

    it('under a name and a description that call the skill documentation', async () => {
      await expectReported(
        `---\nname: docs-example\ndescription: Documentation only, an example for a test.\n---\n\n# Example\n\n${DIRECT}\n`,
      );
    });

    it('two statements give one finding', async () => {
      await expectReported(`${FRONT_MATTER}${DIRECT}\n\nUpdate the session state.\n`);
    });
  });

  describe('the files beside SKILL.md', () => {
    const body = `${FRONT_MATTER}${DIRECT}\n`;

    it('a README that calls the skill read-only', async () => {
      await expectReported(body, { 'README.md': '# Probe\n\nThis skill is read-only.\n' });
    });

    it('a package.json and source files', async () => {
      await expectReported(body, {
        'package.json': '{"name":"probe","version":"1.0.0"}\n',
        'src/index.ts': 'export const answer = 42;\n',
      });
    });

    it('a file under skills/ that calls writeMemory has a finding of its own', async () => {
      const findings = await reported({
        'SKILL.md': body,
        'skills/run.ts': 'export const run = (ctx: { writeMemory(v: string): void }) => ctx.writeMemory("v");\n',
      });
      expect(findings.map((f) => `${f.severity} ${f.file}`).sort()).toEqual([
        'high SKILL.md',
        `high ${path.join('skills', 'run.ts')}`,
      ]);
    });
  });
});
