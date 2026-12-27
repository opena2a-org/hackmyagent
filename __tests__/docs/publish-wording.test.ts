/**
 * The help rows of the flags that publish a result, and the `--publish` line
 * of docs/commands.md, say what the flag sends.
 *
 * - `secure --publish` on a skill or an MCP project also posts a narrative
 *   (`wireNarrativePublish` in src/narrative/wire-publish.ts). It holds, for
 *   each credential finding, the type, file, line and length with a marker in
 *   place of the value (`extractHardcodedSecrets` in
 *   src/narrative/build-narrative.ts), and a `skill` or `mcp` block built
 *   from `SKILL.md` or `package.json` (src/narrative/skill-narrative.ts,
 *   src/narrative/mcp-narrative.ts).
 * - `secure --ci-publish` sends the package name, its version and the URL of
 *   the git remote `origin` (`ciScanSubmission` in src/registry/submissions.ts).
 * - `attack --publish` and `attack --registry-report` file the result under
 *   the attacked URL (`attackTargetName` in src/registry/submissions.ts).
 *
 * The `--contribute` row is not read here: __tests__/docs/share-wording.test.ts
 * holds it.
 *
 * The help is read from the built CLI, run with OPENA2A_TELEMETRY=off and a
 * home folder of its own.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { buildSkillNarrative } from '../../src/narrative/skill-narrative';
import { buildMcpNarrative } from '../../src/narrative/mcp-narrative';
import type { SecurityAST } from '../../src/nanomind-core/types';

beforeAll(assertDistFresh);

const TARGET_URL_SENTENCE =
  "under the target's URL, sent without user name, password, query string and fragment";

const SECURE_PUBLISH_ROW =
  'Push scan results to the OpenA2A Registry. For a skill or MCP project this also sends a ' +
  'narrative: for each found secret its type, file, line and length, with a marker in place of ' +
  'the value, and text read from SKILL.md or package.json; when that file gives no name, the ' +
  'name of the scanned folder and, for a skill, of its parent folder (not with -b)';

const SECURE_CI_PUBLISH_ROW =
  'Submit scan results to the registry CI endpoint, with the package name, its version and the ' +
  'URL of the git remote origin (requires CI_SCAN_HMAC_SECRET env; not with -b)';

const ATTACK_PUBLISH_ROW = `Push the attack results to the OpenA2A Registry ${TARGET_URL_SENTENCE}`;

const ATTACK_REGISTRY_REPORT_ROW = `Post the attack report to the OpenA2A Registry ${TARGET_URL_SENTENCE}`;

const DOCS_SENTENCE =
  'hackmyagent secure --publish                  # push results to the OpenA2A Registry; ' +
  "for a skill or MCP project also each found secret's file, line and length";

/** Words a sentence about publishing does not use: it lists what is sent instead. */
const BANNED = [
  'anonymous',
  'anonymized',
  'anonymised',
  'prevents',
  'guarantees',
  'compliant',
  'identifies no one',
  'sees nothing sensitive',
];

const COMMANDS_PAGE = path.resolve(__dirname, '../../docs/commands.md');

/** Every run of white space as one space, so a wrapped row reads as one line. */
function oneLine(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

function helpOf(command: string): string {
  const home = tempDir('hma-publish-wording-home-');
  const res = spawnSync(process.execPath, [BUILT_CLI, command, '--help'], {
    encoding: 'utf-8',
    env: {
      ...process.env,
      HOME: home,
      OPENA2A_HOME: path.join(home, '.opena2a'),
      OPENA2A_TELEMETRY: 'off',
      NO_COLOR: '1',
    },
    timeout: 60_000,
  });
  expect(res.status).toBe(0);
  return res.stdout;
}

/**
 * The description of one flag in a command's help: the row that starts with
 * the flag and every wrapped line under it, up to the next option row.
 */
function flagRow(help: string, flag: string): string {
  const lines = help.split('\n');
  const start = lines.findIndex((line) => line.startsWith(`  ${flag} `));
  expect(start, `${flag} row`).toBeGreaterThanOrEqual(0);
  const row = [lines[start].slice(`  ${flag} `.length)];
  for (const line of lines.slice(start + 1)) {
    if (/^ {2}-/.test(line) || line.trim() === '') break;
    row.push(line);
  }
  return oneLine(row.join(' '));
}

function expectNoBannedWord(text: string): void {
  const lower = text.toLowerCase();
  for (const word of BANNED) {
    expect(lower, `"${word}" in: ${text}`).not.toContain(word);
  }
}

describe('what the help of a publish flag says is sent', () => {
  const rows: Array<[string, string, string]> = [
    ['secure', '--publish', SECURE_PUBLISH_ROW],
    ['secure', '--ci-publish', SECURE_CI_PUBLISH_ROW],
    ['attack', '--publish', ATTACK_PUBLISH_ROW],
    ['attack', '--registry-report', ATTACK_REGISTRY_REPORT_ROW],
  ];

  for (const [command, flag, sentence] of rows) {
    it(`${command} --help names what ${flag} sends`, () => {
      const row = flagRow(helpOf(command), flag);
      expect(row).toBe(sentence);
      expectNoBannedWord(row);
    });
  }
});

describe('what docs/commands.md says --publish sends', () => {
  const page = readFileSync(COMMANDS_PAGE, 'utf-8');

  it("names each found secret's file, line and length for a skill or MCP project", () => {
    const line = page.split('\n').find((l) => l.startsWith('hackmyagent secure --publish '));
    expect(line, 'the secure --publish line').toBeDefined();
    expect(line).toContain(DOCS_SENTENCE);
  });

  it('describes no publish with a word in place of the fields sent', () => {
    expectNoBannedWord(page);
  });
});

/**
 * The `--publish` row names what the `skill` and `mcp` blocks of the
 * narrative hold. A key added to either block fails here, so the row is read
 * again against what the new key carries.
 */
describe('the blocks of the narrative that the --publish row describes', () => {
  const ast = (overrides: Partial<SecurityAST>): SecurityAST => ({
    artifactType: 'skill',
    contentHash: 'abc',
    artifactPath: '/work/projects/review-helper/SKILL.md',
    artifactSize: 100,
    declaredPurpose: '',
    declaredCapabilities: [],
    declaredConstraints: [],
    declaredDataAccess: [],
    inferredCapabilities: [],
    inferredRiskSurface: [],
    intentClassification: 'benign',
    intentConfidence: 0.9,
    dependsOn: [],
    governedBy: [],
    evidenceSpans: [],
    signature: '',
    modelVersion: 'heuristic-v1',
    compiledAt: '2026-04-27T00:00:00.000Z',
    ...overrides,
  });

  it('skill holds these keys', () => {
    const skill = buildSkillNarrative({ ast: ast({}) });
    expect(Object.keys(skill).sort()).toEqual([
      'activationPhrases',
      'behaviorDescription',
      'externalServices',
      'misuseNarrative',
      'permissions',
      'persistence',
      'skillName',
      'threatModelQuestions',
      'toolCallsObserved',
    ]);
  });

  it('mcp holds these keys', () => {
    const mcp = buildMcpNarrative({
      ast: ast({ artifactType: 'mcp_config', artifactPath: '/work/projects/files-server/package.json' }),
    });
    expect(Object.keys(mcp).sort()).toEqual([
      'auth',
      'mcpName',
      'network',
      'pathScope',
      'persistence',
      'sideEffects',
      'threatModelQuestions',
      'tools',
    ]);
  });

  it('a SKILL.md with no name is named by the scanned folder and its parent folder', () => {
    expect(buildSkillNarrative({ ast: ast({}) }).skillName).toBe('projects/review-helper');
    expect(buildSkillNarrative({ ast: ast({}), frontmatter: { name: 'review-helper' } }).skillName).toBe(
      'review-helper',
    );
  });

  it('a package.json with no name is named by the project name it is given', () => {
    const mcpAst = ast({ artifactType: 'mcp_config', artifactPath: '/work/projects/files-server/package.json' });
    expect(buildMcpNarrative({ ast: mcpAst, config: {}, fallbackName: 'files-server' }).mcpName).toBe('files-server');
    expect(buildMcpNarrative({ ast: mcpAst, config: { name: 'files' }, fallbackName: 'files-server' }).mcpName).toBe(
      'files',
    );
  });
});
