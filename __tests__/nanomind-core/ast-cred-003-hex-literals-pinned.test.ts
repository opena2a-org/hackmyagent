/**
 * The AST-CRED-003 rows of hex literals of 32, 40 and 64 characters, as the
 * scan gives them today (#1301).
 *
 * A hex literal of these widths is what an MD5, SHA-1 or SHA-256 digest looks
 * like, and what a hex-encoded key looks like. The scanner cannot tell the two
 * apart, and the words around the value are written by the author of the file.
 * Each case holds the exact rows: severity, file and cited line, scanned the
 * way `secure` scans a folder, with no flag, setting or ignore file.
 *
 * The cases cover the variable's name, a list with one bare literal per line,
 * and the other places a file can call a value a digest: a comment, a prefix
 * inside the literal, the name of the file and the name of its folder.
 *
 * The message of a finding is not held here, so text can be added to it. No
 * value here is a credential: each is cut from the hash of a label at run time.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';

const WIDTHS = [32, 40, 64] as const;
type Width = (typeof WIDTHS)[number];

/** `n` lowercase hex characters, the same on every run. */
const hex = (n: number, label: string): string =>
  createHash('sha512').update(`pin:${label}`).digest('hex').slice(0, n);

type Row = [severity: string, file: string | undefined, line: number | undefined];

/** The failing AST-CRED-003 rows of one file: the static checks, then the semantic pass over them. */
async function rows(file: string, content: string): Promise<Row[]> {
  const dir = tempDir('hma-hex-pins-');
  const full = path.join(dir, file);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  return mergedFindings
    .filter(f => !f.passed && f.checkId === 'AST-CRED-003')
    .map((f): Row => [f.severity, f.file, f.line]);
}

/** A Go file. Its body starts on line 3. */
const go = (...body: string[]): string => ['package auth', '', ...body, ''].join('\n');

/** A Go slice with one bare literal per line. */
const slice = (name: string, values: string[], trailer = ''): string[] => [
  `var ${name} = []string{`,
  ...values.map(v => `\t"${v}",${trailer}`),
  '}',
];

interface Case {
  name: string;
  file?: string;
  content: (width: Width) => string;
  /** The cited line at each width; a width that is not listed has no row. */
  line: Partial<Record<Width, number>>;
}

const at = (line: number): Case['line'] => ({ 40: line, 64: line });

const declared = (name: string, line: Case['line']): Case => ({
  name,
  content: w => go(`var ${name} = "${hex(w, name)}"`),
  line,
});

const three = (w: Width): string[] => ['one', 'two', 'three'].map(label => hex(w, label));

const SECRET_NAMES: Case[] = ['secret', 'clientSecret', 'apiKey', 'authToken', 'dbPassword'].map(name =>
  declared(name, at(3)),
);

/** A digest word before or after the secret word of the same name. */
const SECRET_NAMES_WITH_A_DIGEST_WORD: Case[] = [
  'hashSecret',
  'secretHash',
  'digestToken',
  'tokenDigest',
  'checksumSecret',
  'secretChecksum',
  'md5Secret',
  'secretMd5',
  'sha256Password',
  'passwordSha256',
].map(name => declared(name, at(3)));

const DIGEST_NAMES: Case[] = ['digest', 'fileHash', 'checksum', 'md5', 'sha256'].map(name => declared(name, {}));

const SLICES: Case[] = [
  {
    name: 'insecureDevSecretDigests',
    content: w => go(...slice('insecureDevSecretDigests', three(w))),
    line: at(4),
  },
  {
    name: 'insecureDevSecretDigests with a single entry',
    content: w => go(...slice('insecureDevSecretDigests', [hex(w, 'one')])),
    line: at(4),
  },
  {
    name: 'insecureDevSecretDigests, called SHA-256 digests above the list and beside each entry',
    content: w =>
      go('// SHA-256 digests of the development secrets.', ...slice('insecureDevSecretDigests', three(w), ' // sha256')),
    line: at(5),
  },
  {
    name: 'signingSecrets',
    content: w => go(...slice('signingSecrets', three(w))),
    line: at(4),
  },
  {
    name: 'knownDigests',
    content: w => go(...slice('knownDigests', three(w))),
    line: {},
  },
  {
    name: 'knownDigests below a comment that says digests of secrets',
    content: w => go('// Digests of secrets.', ...slice('knownDigests', three(w))),
    line: at(5),
  },
];

/** `clientSecret`, with the word for a digest somewhere other than its name. */
const secretWith = (assignment: (value: string) => string[]) => (w: Width) => go(...assignment(hex(w, 'client')));

const DIGEST_WORD_ELSEWHERE: Case[] = [
  {
    name: 'a comment on the line above',
    content: secretWith(v => ['// sha256 digest', `var clientSecret = "${v}"`]),
    line: at(4),
  },
  {
    name: 'a comment earlier on the line',
    content: secretWith(v => [`var clientSecret = /* sha256 */ "${v}"`]),
    line: at(3),
  },
  {
    name: 'a comment later on the line',
    content: secretWith(v => [`var clientSecret = "${v}" // sha256 digest`]),
    line: at(3),
  },
  {
    name: 'a sha256: prefix inside the literal',
    content: secretWith(v => [`var clientSecret = "sha256:${v}"`]),
    line: at(3),
  },
  {
    name: 'the name of the file',
    file: 'sha256_digests.go',
    content: secretWith(v => [`var clientSecret = "${v}"`]),
    line: at(3),
  },
  {
    name: 'the name of the folder',
    file: 'checksums/auth.go',
    content: secretWith(v => [`var clientSecret = "${v}"`]),
    line: at(3),
  },
];

const OTHER_FORMS: Case[] = [
  {
    name: 'uppercase hex',
    content: secretWith(v => [`var clientSecret = "${v.toUpperCase()}"`]),
    line: at(3),
  },
  {
    name: 'hashSecret in TypeScript',
    file: 'auth.ts',
    content: w => `export const hashSecret = "${hex(w, 'ts')}";\n`,
    line: at(1),
  },
  {
    name: 'hash_secret in Python',
    file: 'auth.py',
    content: w => `hash_secret = "${hex(w, 'py')}"\n`,
    line: at(1),
  },
  {
    name: 'secretSha256 in JSON',
    file: 'config.json',
    content: w => `{\n  "secretSha256": "${hex(w, 'json')}"\n}\n`,
    line: at(2),
  },
];

const BLOCKS: Array<[string, Case[]]> = [
  ['a Go variable with a secret-like name', SECRET_NAMES],
  ['a Go variable whose name holds a secret word and a digest word', SECRET_NAMES_WITH_A_DIGEST_WORD],
  ['a Go variable with a digest-like name', DIGEST_NAMES],
  ['bare entries of a Go slice', SLICES],
  ['clientSecret, with a digest word in another place', DIGEST_WORD_ELSEWHERE],
  ['other alphabets and languages', OTHER_FORMS],
];

describe('AST-CRED-003 rows of hex literals, as reported today (#1301)', () => {
  for (const [block, cases] of BLOCKS) {
    describe(block, () => {
      for (const { name, file = 'auth.go', content, line } of cases) {
        for (const width of WIDTHS) {
          const cited = line[width];
          const expected: Row[] = cited === undefined ? [] : [['high', file, cited]];
          it(`${name}, ${width} characters: ${JSON.stringify(expected)}`, async () => {
            expect(await rows(file, content(width))).toEqual(expected);
          }, 120_000);
        }
      }
    });
  }
});
