// A JSON Web Token written into a source file is reported by its value.
//
// `secure` on a tree whose `src/a.mjs` held `export const value = "<JWT>"`
// printed 98/100 and exit 0, while the same file holding a Google API key
// printed 69/100 and exit 1 with AST-CRED-003 at `src/a.mjs:<line>`. The scan
// that reads a source file for credential values (`scanCanonicalCredentialFormats`
// in `src/nanomind-core/compiler/semantic-compiler.ts`) now matches the token
// with the shared `findJwtMatch`, so the token gets the same two findings, at
// the file and line it sits on, whatever the identifier it is assigned to.
//
// Every token below is built when the test runs, from fixed inputs: a header
// and a payload encoded here, and a signature that is the SHA-256 of a fixed
// string. Nothing is drawn at random and none is or ever was a live credential.

import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { scanCanonicalCredentialFormatsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const JWT_LABEL = 'JSON Web Token';

/** base64url of a JSON object: the encoding of a token's first two segments. */
const b64 = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');

/** 43 base64url characters fixed by `seed`: the width of an HS256 signature. */
const signature = (seed: string): string => createHash('sha256').update(seed).digest('base64url');

/** A three-segment token with a real header and payload, fixed by `seed`. */
const jwt = (seed = 'a'): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `svc-${seed}`, iat: 1_700_000_000 })}.${signature(seed)}`;

/** Synthetic filler: alphanumeric, the same alphabet the pinned-shape tests use. */
const fill = (n: number): string =>
  'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5Ab6Cd7Ef8Gh9Ij0Kl1Mn2Op3'.repeat(3).slice(0, n);

interface Failing {
  id: string;
  severity: string;
  file: string | undefined;
  line: number | undefined;
  message: string;
}

/** The failing findings of the real semantic pipeline over one `src/a.mjs`. */
async function scanSource(content: string): Promise<{ failing: Failing[]; all: string }> {
  const dir = tempDir('hma-jwt-source-');
  await mkdir(join(dir, 'src'));
  await writeFile(join(dir, 'src', 'a.mjs'), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  const failing = result.mergedFindings
    .filter(f => !f.passed)
    .map(f => ({ id: f.checkId, severity: f.severity, file: f.file, line: f.line, message: f.message }))
    .sort((a, b) => a.id.localeCompare(b.id));
  return { failing, all: JSON.stringify(result.mergedFindings) };
}

const idsAndSeverities = (failing: Failing[]): string[] => failing.map(f => `${f.id}:${f.severity}`);

/** What a hardcoded credential value in a source file is reported as. */
const CREDENTIAL_IN_SOURCE = ['AST-CRED-001:high', 'AST-CRED-003:critical'];

describe('a JSON Web Token in a source file is reported by its value', () => {
  it('reports the token in src/a.mjs under a neutral identifier, with the file and the line', async () => {
    const token = jwt();
    // The token sits on line 3.
    const { failing, all } = await scanSource(`// module\n\nexport const value = "${token}";\n`);

    expect(idsAndSeverities(failing)).toEqual(CREDENTIAL_IN_SOURCE);
    const hardcoded = failing.find(f => f.id === 'AST-CRED-003')!;
    expect(hardcoded.file).toBe(join('src', 'a.mjs'));
    expect(hardcoded.line).toBe(3);
    expect(hardcoded.message).toBe(`Hardcoded secret: ${JWT_LABEL}: [REDACTED]`);
    const context = failing.find(f => f.id === 'AST-CRED-001')!;
    expect(context.file).toBe(join('src', 'a.mjs'));
    expect(context.line).toBe(3);

    // The finding names the shape and the place. It carries no part of the token.
    for (const segment of token.split('.')) {
      expect(all, 'a segment of the token reached a finding').not.toContain(segment);
    }
  }, 120_000);

  it('the Google API key control is reported as before, and the token gets the same findings', async () => {
    const control = await scanSource(`// module\n\nexport const value = "AIza${fill(35)}";\n`);
    expect(idsAndSeverities(control.failing)).toEqual(CREDENTIAL_IN_SOURCE);
    const hardcoded = control.failing.find(f => f.id === 'AST-CRED-003')!;
    expect(hardcoded.file).toBe(join('src', 'a.mjs'));
    expect(hardcoded.line).toBe(3);
    expect(hardcoded.message).toBe('Hardcoded secret: Google API key: [REDACTED]');
    expect(scanCanonicalCredentialFormatsForTest(`export const value = "AIza${fill(35)}";\n`).map(h => h.label))
      .toEqual(['Google API key']);

    const token = await scanSource(`// module\n\nexport const value = "${jwt()}";\n`);
    expect(idsAndSeverities(token.failing)).toEqual(idsAndSeverities(control.failing));
  }, 120_000);

  it('a base64url string with no token header is not reported', async () => {
    // Three dot-joined base64url segments of a token's widths. The first is
    // the encoding of bytes that are not a JSON object, so it does not open
    // the way a token header does.
    const first = Buffer.from('header-shaped filler, 27 b.').toString('base64url');
    const notToken = `${first}.${fill(60)}.${signature('b')}`;
    expect(notToken).toMatch(/^[A-Za-z0-9_-]{36}\.[A-Za-z0-9_-]{60}\.[A-Za-z0-9_-]{43}$/);
    const content = `// module\n\nexport const value = "${notToken}";\n`;

    expect(scanCanonicalCredentialFormatsForTest(content)).toEqual([]);
    expect((await scanSource(content)).failing).toEqual([]);

    // One run of base64url with no dots, as long as a whole token, likewise.
    const run = `export const value = "${b64({ alg: 'HS256', typ: 'JWT' })}${fill(60)}";\n`;
    expect(scanCanonicalCredentialFormatsForTest(run)).toEqual([]);
  }, 120_000);
});

describe('the value decides: the identifier and the carrier around a token do not', () => {
  const token = jwt('c');
  const carriers: Array<[string, string]> = [
    ['a constant named value', `export const value = "${token}";\n`],
    ['a constant named x', `const x = '${token}';\n`],
    ['a constant named item', `let item = \`${token}\`;\n`],
    ['a constant named exampleKey', `const exampleKey = "${token}";\n`],
    ['a constant named placeholder', `const placeholder = "${token}";\n`],
    ['an array element', `export default ["${token}"];\n`],
    ['a call argument', `send("${token}");\n`],
    ['a bare line', `${token}\n`],
    ['a line comment', `// ${token}\n`],
    ['underscore filler before it', `${'_'.repeat(38)}${token}\n`],
  ];
  for (const [name, content] of carriers) {
    it(`${name}: one hit, at the token`, () => {
      const hits = scanCanonicalCredentialFormatsForTest(content);
      expect(hits).toEqual([
        { label: JWT_LABEL, evidence: `${JWT_LABEL}: [REDACTED]`, index: content.indexOf(token) },
      ]);
    });
  }

  it('each token in a file is a hit of its own, at its own offset', () => {
    const first = jwt('d');
    const second = jwt('e');
    const content = `const a = "${first}";\nconst b = 1;\nconst c = "${second}";\n`;
    const hits = scanCanonicalCredentialFormatsForTest(content);
    expect(hits.map(h => h.label)).toEqual([JWT_LABEL, JWT_LABEL]);
    expect(hits.map(h => h.index)).toEqual([content.indexOf(first), content.indexOf(second)]);
  });

  it('a token beside a vendor key is reported together with it', () => {
    const content = `const a = "AIza${fill(35)}";\nconst b = "${jwt('f')}";\n`;
    expect(scanCanonicalCredentialFormatsForTest(content).map(h => h.label).sort())
      .toEqual(['Google API key', JWT_LABEL].sort());
  });
});
