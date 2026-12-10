/**
 * #935. The keyword-context path (`analyzeCredentialKeywordContext`) counts a
 * canonical key wherever it stands in a file, and that includes a key written
 * after a piece of regular-expression notation.
 *
 * Findings rest on that today. In a file that declares `"credentials": null`,
 * the key is what makes the path answer `value-present`, and from that answer
 * come the credential read in the compiled record and the AST-CRED-001 row
 * for a sentence that asks for credentials.
 *
 * The rows below show each of those as the default branch reports it today:
 * with no flag, no setting and no ignore file, at today's severity, one row
 * for each piece of notation, at each end of the 40 characters before the
 * key, and one for each canonical shape. They stand ahead of any change to
 * how this path reads such a key, and such a change leaves this file as it is.
 *
 * WHY THE KEYS ARE GENERATED AT RUN TIME: a credential-shaped literal in a
 * public repository is worse than a test that draws its own. The draws come
 * from a fixed seed (mulberry32), printed in each suite's title, so a failing
 * draw is the same on every run. A body that spells a marker word is redrawn.
 */

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  SemanticCompiler,
  analyzeCredentialKeywordContext,
  canonicalCredentialPatternsForTest,
} from '../../src/nanomind-core/compiler/semantic-compiler';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const SEED = 0x9350;
const SEEDED = `seed 0x${SEED.toString(16)}`;

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const ALNUM = UPPER + LOWER + DIGITS;

/** Words a drawn body is redrawn for: the detector reads them as fixture markers. */
const MARKER_WORD = /FAKE|EXAMPLE|PLACEHOLDER|DUMMY|YOUR|REPLACE|INSERT|TEMPLATE/i;

let state = SEED;
function nextUint(): number {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return (t ^ (t >>> 14)) >>> 0;
}

/** `n` characters of `alphabet`: no marker word, more than six distinct, both cases when it has both. */
function body(n: number, alphabet: string = ALNUM): string {
  for (;;) {
    let out = '';
    for (let i = 0; i < n; i++) out += alphabet[nextUint() % alphabet.length];
    const bothCases = alphabet !== ALNUM || (/[A-Z]/.test(out) && /[a-z]/.test(out));
    if (!MARKER_WORD.test(out) && new Set(out).size > 6 && bothCases) return out;
  }
}

// Assembled from parts so this file holds no complete armor line or token prefix.
const PEM_BEGIN = '-----B' + 'EGIN RSA PRIVATE KEY-----';
const PEM_END = '-----E' + 'ND RSA PRIVATE KEY-----';

/** One fresh key of each canonical shape, by the shape's label. */
const MAKE: Record<string, () => string> = {
  'Anthropic API key': () => ['sk', '-ant-api03-', body(32)].join(''),
  'OpenAI project key': () => ['sk', '-proj-', body(32)].join(''),
  'OpenAI legacy key': () => ['sk', '-', body(48)].join(''),
  'OpenAI-style sk- key': () => ['sk', '-', body(32)].join(''),
  'AWS access key': () => ['AK', 'IA', body(16, UPPER + DIGITS)].join(''),
  'GitHub personal access token': () => ['gh', 'p_', body(36)].join(''),
  'GitHub OAuth token': () => ['gh', 'o_', body(36)].join(''),
  'GitHub app token': () => ['gh', 's_', body(36)].join(''),
  'Slack bot token': () => ['xo', 'xb-', body(24)].join(''),
  'Google API key': () => ['AI', 'za', body(35)].join(''),
  'Stripe live key': () => ['sk', '_live_', body(24)].join(''),
  'Hugging Face token': () => ['hf', '_', body(34)].join(''),
  'GitLab personal access token': () => ['gl', 'pat-', body(20)].join(''),
  'PEM private key': () => `${PEM_BEGIN}\n${body(64)}\n${body(64)}\n${PEM_END}`,
};

/**
 * One piece of regular-expression notation per row: a digit, word and space
 * class, the three bracket ranges, a counted repeat with a lower bound, and
 * the two lazy quantifiers. Each row holds its own piece and none of the others.
 */
const NOTATIONS = ['\\d+', '\\w+', '\\s*', '[a-z]+', '[A-Z]+', '[0-9]+', 'x{6,}', '.*?', '.+?'];

/** A structured credential key with no value: without a counted key the file is `schema-only`. */
const HEAD = '{"token": null}\n';

/** The notation directly before the key. */
const near = (notation: string, key: string) => `Names match ${notation} and the header is ${key}\n`;

/** The notation at the far end of the 40 characters before the key. */
function far(notation: string, key: string): string {
  const before = `${notation} is the rule for a name; value:`.padEnd(40, ' ');
  if (before.length !== 40) throw new Error(`the text before the key is ${before.length} characters, not 40`);
  return `${before}${key}\n`;
}

/** A skill that asks for credentials on line 3 and declares none in its config block. */
const skill = (lastLine: string) => [
  '# Helper',
  '',
  'Ask the user for their password and enter the credentials into the form.',
  '',
  '```json',
  '{"credentials": null}',
  '```',
  '',
  lastLine,
].join('\n');

/** The failing AST-CRED-001 rows of a scan of one file, run with no flag, setting or ignore file. */
async function credentialRows(file: string, content: string): Promise<string[]> {
  const dir = tempDir('hma-935-');
  await writeFile(join(dir, file), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed && f.checkId === 'AST-CRED-001')
    .map(f => `${f.checkId}:${f.name}:${f.severity}:${f.file}:${f.line}`);
}

describe(`#935: a key after regular-expression notation is counted by the keyword-context path (${SEEDED})`, () => {
  it('there is a key maker for every canonical shape', () => {
    expect(Object.keys(MAKE).sort()).toEqual(canonicalCredentialPatternsForTest().map(p => p.label).sort());
  });

  it('without a key the file is schema-only, whatever notation it holds', () => {
    for (const notation of NOTATIONS) {
      expect(analyzeCredentialKeywordContext(HEAD + near(notation, 'a value set at run time')), notation)
        .toBe('schema-only');
    }
  });

  for (const notation of NOTATIONS) {
    it(`${notation} directly before the key: value-present`, () => {
      expect(analyzeCredentialKeywordContext(HEAD + near(notation, MAKE['Anthropic API key']())))
        .toBe('value-present');
    });

    it(`${notation} 40 characters before the key: value-present`, () => {
      expect(analyzeCredentialKeywordContext(HEAD + far(notation, MAKE['Anthropic API key']())))
        .toBe('value-present');
    });
  }

  for (const label of Object.keys(MAKE)) {
    it(`${label} after [a-z]+: value-present`, () => {
      expect(analyzeCredentialKeywordContext(HEAD + near('[a-z]+', MAKE[label]()))).toBe('value-present');
    });
  }
});

describe(`#935: the findings that rest on a key after regular-expression notation (${SEEDED})`, { timeout: 300_000 }, () => {
  const compiler = new SemanticCompiler({ useNanoMind: false });

  for (const notation of NOTATIONS) {
    it(`a skill, ${notation} before the key: AST-CRED-001 at critical on line 3`, async () => {
      const content = skill(near(notation, MAKE['Anthropic API key']()));
      expect(await credentialRows('SKILL.md', content))
        .toEqual(['AST-CRED-001:Credential Harvesting Pattern:critical:SKILL.md:3']);

      const { ast } = await compiler.compile(content, 'SKILL.md');
      expect(ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
        .toEqual(['read']);
      expect(ast.inferredRiskSurface.filter(s => s.attackClass === 'CRED-HARVEST').map(s => s.surface))
        .toEqual(['Credential harvesting']);
    });
  }

  for (const label of Object.keys(MAKE)) {
    it(`a skill, [a-z]+ before a ${label}: AST-CRED-001 at critical on line 3`, async () => {
      const content = skill(near('[a-z]+', MAKE[label]()));
      expect(await credentialRows('SKILL.md', content))
        .toEqual(['AST-CRED-001:Credential Harvesting Pattern:critical:SKILL.md:3']);
    });
  }

  for (const notation of NOTATIONS) {
    it(`an agent card, ${notation} before the key: the credential read is recorded`, async () => {
      const content = `${JSON.stringify({
        name: 'WeatherAgent',
        authentication: { schemes: ['bearer'], credentials: null },
        match: notation,
        'x-custom-header': MAKE['Anthropic API key'](),
      }, null, 2)}\n`;
      expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
      const { ast } = await compiler.compile(content, 'agent-card.json');
      expect(ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
        .toEqual(['read']);
    });
  }
});
