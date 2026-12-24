/**
 * A PGP private-key armor header in an `.asc` or YAML file is reported as
 * CRED-002, and the header alone decides it: the words around it, the body
 * under it and the place it sits in the file change nothing.
 *
 * Header text is built from fragments so no key block sits in this source.
 */
import { describe, it, expect, vi } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { fs as trackedFs } from '../../src/hardening/tracked-fs';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { MAX_ARMOR_SCAN_BYTES, scanForPgpPrivateKey } from '../../src/hardening/armored-private-key';
import { CREDENTIAL_SHAPES, shapeAlternation } from '../../src/types/credential-format';
import { generateVerifyCommand } from '../../src/ui/verify-command';
import { tempDir } from '../helpers/temp-dir';

const HEADER = ['-----BEGIN', 'PGP PRIVATE', 'KEY BLOCK-----'].join(' ');
const FOOTER = ['-----END', 'PGP PRIVATE', 'KEY BLOCK-----'].join(' ');
const PUBLIC_HEADER = ['-----BEGIN', 'PGP PUBLIC', 'KEY BLOCK-----'].join(' ');
const BODY = 'lQOYBGFhYWEBCADFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEF';
const BLOCK = `${HEADER}\n\n${BODY}\n${BODY}\n=AbCd\n${FOOTER}\n`;
const indented = (block: string): string => block.replace(/^(?=.)/gm, '  ');

async function write(dir: string, rel: string, content: string | Buffer): Promise<void> {
  await fs.mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
  await fs.writeFile(path.join(dir, rel), content);
}

async function scan(dir: string): Promise<{ findings: SecurityFinding[]; allFindings: SecurityFinding[] }> {
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return { findings: result.findings, allFindings: result.allFindings ?? [] };
}

async function keyFindings(dir: string): Promise<SecurityFinding[]> {
  return (await scan(dir)).findings.filter((f) => f.checkId === 'CRED-002' && !f.passed);
}

/** One tree, one file: the CRITICAL finding names it and the header's line. */
async function expectReported(rel: string, content: string | Buffer, line: number): Promise<void> {
  const dir = tempDir('hma-pgp-armor-');
  await write(dir, rel, content);
  const found = await keyFindings(dir);
  expect(found.map((f) => [f.severity, f.file, f.line])).toEqual([['critical', path.normalize(rel), line]]);
  expect(generateVerifyCommand(found[0], dir)).toMatch(new RegExp(`^sed -n '${line}p' `));
}

describe('a PGP private-key armor header is reported', () => {
  it('the registry source is the header text itself, with no regex metacharacter', () => {
    const shape = CREDENTIAL_SHAPES.find((s) => s.id === 'pgp-private-key');
    expect(shapeAlternation(shape!)).toBe(HEADER);
    expect(HEADER).toMatch(/^[A-Z -]+$/);
  });

  it('in an .asc file', () => expectReported('signing.asc', BLOCK, 1));
  it('in config.yaml', () => expectReported('config.yaml', `name: app\nkey: |\n${indented(BLOCK)}`, 3));
  it('in a .yml file below the root', () => expectReported('deploy/prod/values.yml', `key: |\n${indented(BLOCK)}`, 2));
  it('whatever the letter case of the extension', () => expectReported('SIGNING.ASC', BLOCK, 1));
  it('in a one-line YAML string with escaped line breaks', () =>
    expectReported('config.yaml', `key: "${BLOCK.replace(/\n/g, '\\n')}"\n`, 1));

  it('the finding quotes none of the file', async () => {
    const dir = tempDir('hma-pgp-armor-quote-');
    await write(dir, 'signing.asc', BLOCK);
    const text = JSON.stringify(await keyFindings(dir));
    expect(text).toContain('signing.asc');
    expect(text).not.toContain(BODY.slice(0, 12));
    expect(text).not.toContain(HEADER);
  });

  for (const [order, encode] of [
    ['little', (b: Buffer) => b],
    ['big', (b: Buffer) => Buffer.from(b).swap16()],
  ] as const) {
    it(`in a UTF-16 ${order}-endian .asc file`, () =>
      expectReported('signing.asc', encode(Buffer.from(`\uFEFFComment\r\n${BLOCK}`, 'utf16le')), 2));
  }
});

describe('text the file controls does not decide it', () => {
  for (const words of ['placeholder', 'example_key', 'template_key', 'YOUR_KEY', '<YOUR_', 'FAKE DUMMY EXAMPLE', '\\d', '[a-z', '{20,', 'hmac test fixture sample']) {
    it(`${JSON.stringify(words)} directly before the header`, async () => {
      await expectReported('config.yaml', `# ${words}\nkey: |\n${indented(BLOCK)}`, 3);
      await expectReported('config.yaml', `key: "${words.replace(/\\/g, '\\\\')} ${HEADER}"\n`, 1);
      await expectReported('signing.asc', `${words} ${BLOCK}`, 1);
    });
  }

  for (const width of [1, 16, 39]) {
    it(`a body wrapped at ${width} columns`, async () => {
      const body = BODY.match(new RegExp(`.{1,${width}}`, 'g'))!.join('\n');
      const block = `${HEADER}\n\n${body}\n${FOOTER}\n`;
      await expectReported('signing.asc', block, 1);
      await expectReported('config.yaml', `key: |\n${indented(block)}`, 2);
    });
  }

  it('a header with an empty, placeholder or missing body', async () => {
    for (const rest of ['', `\n${FOOTER}\n`, `\n<your key here>\n${FOOTER}\n`, '\n[REDACTED]\n']) {
      await expectReported('config.yaml', `key: ${HEADER}${rest}`, 1);
    }
  });

  it('the folder and file name', async () => {
    for (const rel of ['examples/example.asc', '__tests__/fixtures/key.test.yaml', 'training/corpus/sample.yaml', 'docs/placeholder.asc']) {
      await expectReported(rel, BLOCK, 1);
    }
  });
});

describe('the whole file is read', () => {
  it('a header past the first 5 MiB is reported with its line', async () => {
    const filler = `${'x'.repeat(1023)}\n`.repeat(6 * 1024);
    await expectReported('signing.asc', filler + BLOCK, 6 * 1024 + 1);
    await expectReported('config.yaml', filler.replace(/x{2}/g, '# ') + BLOCK, 6 * 1024 + 1);
  });

  it('a header split across two reads is found at every split point', async () => {
    const chunk = 1024 * 1024;
    const reader = (content: Buffer) => ({
      read: async (into: Buffer, offset: number, length: number, position: number) => ({
        bytesRead: content.copy(into, offset, position, Math.min(content.length, position + length)),
      }),
    });
    for (const encoding of ['latin1', 'utf16le'] as const) {
      const header = Buffer.from(HEADER, encoding);
      for (let before = 0; before <= header.length; before++) {
        const filler = Buffer.alloc(chunk - before, 'a');
        filler[10] = 10;
        filler[filler.length - 1] = 10;
        const result = await scanForPgpPrivateKey(reader(Buffer.concat([filler, header])));
        expect(result, `${encoding}, ${before} bytes in the first read`).toEqual({ kind: 'found', line: 3 });
      }
    }
  });

  it('a file that goes on past the bound is incomplete, one that ends on it is not', async () => {
    const file = path.join(tempDir('hma-pgp-armor-bound-'), 'f');
    await fs.writeFile(file, 'a'.repeat(100));
    const handle = await fs.open(file, 'r');
    try {
      expect(await scanForPgpPrivateKey(handle, 100)).toEqual({ kind: 'absent' });
      expect(await scanForPgpPrivateKey(handle, 99)).toEqual({ kind: 'incomplete' });
    } finally {
      await handle.close();
    }
  });

  it('a file past the bound is named as not fully read, and no clean record is filed', async () => {
    const dir = tempDir('hma-pgp-armor-big-');
    await write(dir, 'big.asc', '');
    await fs.truncate(path.join(dir, 'big.asc'), MAX_ARMOR_SCAN_BYTES + 1); // sparse
    const { allFindings } = await scan(dir);
    const records = allFindings.filter((f) => f.checkId === 'CRED-002');
    expect(records.map((f) => [f.passed, f.severity, f.file])).toEqual([[false, 'high', 'big.asc']]);
    expect(records[0].message).toContain('incomplete');
  });

  it('a file that cannot be opened is disclosed as unread, and no clean record is filed', async () => {
    const dir = tempDir('hma-pgp-armor-unread-');
    await write(dir, 'signing.asc', BLOCK);
    // The denial is injected, so the case is the same for every user, root included.
    const open = trackedFs.open;
    const spy = vi.spyOn(trackedFs, 'open').mockImplementation(async (file, ...rest) => {
      if (path.basename(String(file)) !== 'signing.asc') return open(file, ...rest);
      throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES', path: String(file) });
    });
    try {
      const { findings, allFindings } = await scan(dir);
      expect(findings.filter((f) => f.checkId === 'SCAN-UNREAD-001').map((f) => f.file)).toEqual(['signing.asc']);
      expect(allFindings.filter((f) => f.checkId === 'CRED-002')).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('other findings keep their place', () => {
  it('each armored file and the key-file record are separate findings', async () => {
    const dir = tempDir('hma-pgp-armor-many-');
    await write(dir, 'a.asc', BLOCK);
    await write(dir, 'config.yaml', `key: |\n${indented(BLOCK)}`);
    await write(dir, 'server.key', 'FAKE-KEY\n');
    expect((await keyFindings(dir)).map((f) => f.file).sort()).toEqual(['a.asc', 'config.yaml', 'server.key']);
  });

  it('an .hmaignore entry for one armored file leaves the others reported', async () => {
    const dir = tempDir('hma-pgp-armor-ignore-');
    await write(dir, 'a.asc', BLOCK);
    await write(dir, 'b.asc', BLOCK);
    await write(dir, 'server.key', 'FAKE-KEY\n');
    await write(dir, '.hmaignore', 'a.asc\n');
    expect((await keyFindings(dir)).map((f) => f.file).sort()).toEqual(['b.asc', 'server.key']);
  });
});

describe('controls', () => {
  it('a public key block is not a private key', async () => {
    const dir = tempDir('hma-pgp-armor-public-');
    await write(dir, 'signing.asc', `${PUBLIC_HEADER}\n\n${BODY}\n`);
    await write(dir, 'config.yaml', 'name: app\n');
    const { allFindings } = await scan(dir);
    expect(allFindings.filter((f) => f.checkId === 'CRED-002').map((f) => f.passed)).toEqual([true]);
  });
});
