/**
 * #999 — the Fix commands the steganography checks print run as written.
 *
 * UNICODE-STEGO-003 spliced `JSON.stringify(path)` into a double-quoted
 * `node -e` argument, so the path's quotes closed the shell's and pasting the
 * command for `eval-hidden.js` failed with `ReferenceError: hidden is not
 * defined`. UNICODE-STEGO-001 and -004 built `xxd` + the quoted path, and the
 * renderer escapes the line for display, so for a file whose NAME carries an
 * invisible code point the printed command named a file that does not exist:
 * `xxd 'benign\u{e0041}evil.js'`.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { escapeForDisplay } from '../../src/ui/display-safe';
import { rebaseOwnFileCitation } from '../../src/ui/verify-command';
import { tempDir } from '../helpers/temp-dir';

const ZWSP = Buffer.from([0xe2, 0x80, 0x8b]); // U+200B
const TAG_0001 = Buffer.from([0xf3, 0xa0, 0x80, 0x81]); // U+E0001
const HIDDEN_NAME = `benign${String.fromCodePoint(0xe0041)}evil.js`;

describe('UNICODE-STEGO Fix commands (#999)', () => {
  let dir: string;

  beforeEach(async () => {
    dir = tempDir('hma-stego-fix-');
    await fs.writeFile(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  });

  async function finding(checkId: string, file: string): Promise<SecurityFinding> {
    const result = await new HardeningScanner().scan({ targetDir: dir });
    const hit = result.findings.find((f) => f.checkId === checkId && f.file === file && !f.passed);
    expect(hit, `${checkId} did not fire on ${file}`).toBeDefined();
    return hit!;
  }

  it('UNICODE-STEGO-003: the printed command runs and lists the hidden code points', async () => {
    const payload = Buffer.concat(Array.from({ length: 40 }, () => Buffer.from([0xef, 0xb8, 0x80]))); // U+FE00 x40
    await fs.writeFile(path.join(dir, 'eval-hidden.js'), Buffer.concat([Buffer.from("eval('"), payload, Buffer.from("');\n")]));

    const f = await finding('UNICODE-STEGO-003', 'eval-hidden.js');
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed).toMatch(/^node -e '/);
    const run = spawnSync('/bin/sh', ['-c', printed], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...process.env, PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH ?? ''}` },
    });
    expect(run.stderr).not.toMatch(/ReferenceError/);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("'fe00'");
  });

  it('UNICODE-STEGO-003: a path with a quote or a space is an argument, not script text', async () => {
    const payload = Buffer.concat(Array.from({ length: 40 }, () => Buffer.from([0xef, 0xb8, 0x80])));
    const name = `it's here.js`;
    await fs.writeFile(path.join(dir, name), Buffer.concat([Buffer.from("eval('"), payload, Buffer.from("');\n")]));

    const f = await finding('UNICODE-STEGO-003', name);
    const run = spawnSync('/bin/sh', ['-c', escapeForDisplay(f.fix ?? '')], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...process.env, PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH ?? ''}` },
    });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("'fe00'");
  });

  // The Fix was `xxd … | grep …`, which only locates the bytes. It now
  // names the change: escape a code point a string literal holds, delete one
  // anywhere else.
  it('UNICODE-STEGO-001: a code point inside a string literal gets its escape sequence', async () => {
    await fs.writeFile(path.join(dir, 'plain.js'), Buffer.concat([Buffer.from('// a\nconst a = "x'), ZWSP, Buffer.from('";\n')]));
    const f = await finding('UNICODE-STEGO-001', 'plain.js');
    expect(f.fix).toBe(
      'Replace the raw U+200B inside the string literal on line 2 with its escape sequence \\u200B, so the code point is visible in the source; delete it if the string does not need it.',
    );
  });

  it('UNICODE-STEGO-001: a code point outside a string literal gets a command that deletes it', async () => {
    const bom = Buffer.from([0xef, 0xbb, 0xbf]); // U+FEFF mid-file
    const file = path.join(dir, 'plain.js');
    await fs.writeFile(file, Buffer.concat([
      Buffer.from('const a = "x";\nconst b'), bom, Buffer.from(' = 1; // y'), ZWSP, Buffer.from('\nconst c = "'), ZWSP, Buffer.from('";\n'),
    ]));
    const f = await finding('UNICODE-STEGO-001', 'plain.js');
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed).toMatch(/^perl -CSD -i -pe '.*if \$\. == 2' plain\.js$/);
    expect(printed).not.toMatch(/xxd/);

    const run = spawnSync('/bin/sh', ['-c', printed], { cwd: dir, encoding: 'utf8' });
    expect(run.status, run.stderr).toBe(0);
    // Line 2 loses both code points; line 3, which the command does not name, keeps its own.
    expect(await fs.readFile(file, 'utf8')).toBe('const a = "x";\nconst b = 1; // y\nconst c = "\u200B";\n');

    const rebased = escapeForDisplay(rebaseOwnFileCitation(f.fix ?? '', f.file, dir));
    expect(rebased.endsWith(` ${path.join(dir, 'plain.js')}`)).toBe(true);
  });

  // The printed command quotes the file's real name, not its display
  // rendering: a space, a quote and a backslash in the name reach the shell as
  // the bytes on disk, so pasting the command edits the reported file.
  it('UNICODE-STEGO-001: the deletion command names the real path of a file whose name needs quoting', async () => {
    const rel = path.join(`sub dir`, `it's a\\b.js`);
    const file = path.join(dir, rel);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, Buffer.concat([Buffer.from('const a = 1; // x'), ZWSP, Buffer.from('\n')]));

    const f = await finding('UNICODE-STEGO-001', rel);
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed.endsWith(` 'sub dir/it'\\''s a\\b.js'`)).toBe(true);
    expect(printed).not.toContain('\\\\b.js');

    const run = spawnSync('/bin/sh', ['-c', printed], { cwd: dir, encoding: 'utf8' });
    expect(run.status, run.stderr).toBe(0);
    expect(await fs.readFile(file, 'utf8')).toBe('const a = 1; // x\n');

    // The text output's form, rebased onto the scan root, runs from anywhere.
    await fs.writeFile(file, Buffer.concat([Buffer.from('const a = 1; // x'), ZWSP, Buffer.from('\n')]));
    const rebased = escapeForDisplay(rebaseOwnFileCitation(f.fix ?? '', f.file, dir));
    const rebasedRun = spawnSync('/bin/sh', ['-c', rebased], { cwd: path.dirname(dir), encoding: 'utf8' });
    expect(rebasedRun.status, rebasedRun.stderr).toBe(0);
    expect(await fs.readFile(file, 'utf8')).toBe('const a = 1; // x\n');
  });

  it('UNICODE-STEGO-001: a name carrying an invisible code point gets no command naming a different file', async () => {
    await fs.writeFile(path.join(dir, HIDDEN_NAME), Buffer.concat([Buffer.from('const a = "x'), ZWSP, Buffer.from('";\n')]));
    const f = await finding('UNICODE-STEGO-001', HIDDEN_NAME);
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed).not.toMatch(/xxd|perl/);
    expect(printed).not.toContain('\\u{e0041}');
    expect(printed).toMatch(/escape sequence \\u200B/);
  });

  it('UNICODE-STEGO-001: a quoted word inside a block comment is not a string literal', async () => {
    await fs.writeFile(path.join(dir, 'doc.js'), Buffer.concat([
      Buffer.from('/*\n * say "x'), ZWSP, Buffer.from('"\n */\nconst a = 1;\n'),
    ]));
    const f = await finding('UNICODE-STEGO-001', 'doc.js');
    expect(escapeForDisplay(f.fix ?? '')).toMatch(/^perl -CSD -i -pe '.*if \$\. == 2' doc\.js$/);
  });

  it('UNICODE-STEGO-001: a name carrying an invisible code point gets no deletion command', async () => {
    await fs.writeFile(path.join(dir, HIDDEN_NAME), Buffer.concat([Buffer.from('const a = 1; // x'), ZWSP, Buffer.from('\n')]));
    const f = await finding('UNICODE-STEGO-001', HIDDEN_NAME);
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed).not.toMatch(/xxd|perl/);
    expect(printed).not.toContain('\\u{e0041}');
    expect(printed).toMatch(/^Delete the invisible U\+200B .*cannot be shown truthfully/);
  });

  // #1017 — the text output rebases the cited file onto the scan root, as the
  // `Verify:` line does, so the command runs from any directory.
  it('UNICODE-STEGO-004 and -003: the printed commands run from the parent of the target', async () => {
    const parent = path.dirname(dir);
    await fs.writeFile(path.join(dir, 'tags.js'), Buffer.concat([Buffer.from('const z = "t'), Buffer.from(String.fromCodePoint(0xe0041)), Buffer.from('";\n')]));
    const tags = await finding('UNICODE-STEGO-004', 'tags.js');
    const search = escapeForDisplay(rebaseOwnFileCitation(tags.fix ?? '', tags.file, dir));
    expect(search).toMatch(/^LC_ALL=C grep -nbo /);
    expect(search).toContain(` ${path.join(dir, 'tags.js')}   # `);
    const searchRun = spawnSync('/bin/sh', ['-c', search], { cwd: parent });
    expect(searchRun.stderr.toString()).not.toMatch(/No such file/);
    expect(searchRun.status, searchRun.stderr.toString()).toBe(0);
    expect(searchRun.stdout.toString('utf8')).toBe(`1:12:${String.fromCodePoint(0xe0041)}\n`);

    const payload = Buffer.concat(Array.from({ length: 40 }, () => Buffer.from([0xef, 0xb8, 0x80])));
    await fs.writeFile(path.join(dir, 'eval-hidden.js'), Buffer.concat([Buffer.from("eval('"), payload, Buffer.from("');\n")]));
    const evalHit = await finding('UNICODE-STEGO-003', 'eval-hidden.js');
    const node = escapeForDisplay(rebaseOwnFileCitation(evalHit.fix ?? '', evalHit.file, dir));
    expect(node).toMatch(/^node -e '/);
    const nodeRun = spawnSync('/bin/sh', ['-c', node], {
      cwd: parent,
      encoding: 'utf8',
      env: { ...process.env, PATH: `${path.dirname(process.execPath)}${path.delimiter}${process.env.PATH ?? ''}` },
    });
    expect(nodeRun.status, nodeRun.stderr).toBe(0);
    expect(nodeRun.stdout).toContain("'fe00'");
  });

  it('UNICODE-STEGO-004: the title names what the check reports, and a hidden name gets no command', async () => {
    await fs.writeFile(path.join(dir, 'tag-block.js'), Buffer.concat([Buffer.from('const z = "t'), TAG_0001, Buffer.from('";\n')]));
    const plain = await finding('UNICODE-STEGO-004', 'tag-block.js');
    expect(plain.name).toBe('Invisible Plane-14 Characters Detected');
    expect(plain.fix).toBe(
      `LC_ALL=C grep -nbo "$(printf '\\363[\\240-\\257][\\200-\\277][\\200-\\277]')" tag-block.js   # one row per invisible plane-14 character (U+E0000-U+EFFFF): line:byte offset. Delete each one; where a string literal needs the code point, write it as an escape sequence such as \\u{E0041} instead of the raw character.`,
    );

    await fs.rm(path.join(dir, 'tag-block.js'));
    const hidden = `tag${String.fromCodePoint(0xe0041)}block.js`;
    await fs.writeFile(path.join(dir, hidden), Buffer.concat([Buffer.from('const z = "t'), TAG_0001, Buffer.from('";\n')]));
    const f = await finding('UNICODE-STEGO-004', hidden);
    const printed = escapeForDisplay(f.fix ?? '');
    expect(printed).not.toMatch(/xxd|grep/);
    expect(printed).toMatch(/cannot be shown truthfully/);
    expect(printed).toMatch(/escape sequence such as \\u\{E0041\}/);
  });

  // The Fix was `xxd <file> | grep "f3a0"`. xxd prints bytes in pairs, so a
  // character starting at an odd byte offset showed as `..f3 a0..` and the
  // grep printed nothing for it. The byte search lists every one.
  it('UNICODE-STEGO-004: the printed command lists every counted code point at any byte offset', async () => {
    // A prefix of one byte before the code points at even indexes and two
    // before the others, so they start at odd and even offsets alike.
    function withOffsets(cps: number[]): { bytes: Buffer; rows: string[] } {
      const parts: Buffer[] = [];
      const rows: string[] = [];
      let offset = 0;
      cps.forEach((cp, i) => {
        const prefix = Buffer.from(i % 2 === 0 ? 'a' : 'ab');
        const ch = Buffer.from(String.fromCodePoint(cp));
        rows.push(`1:${offset + prefix.length}:${String.fromCodePoint(cp)}`);
        parts.push(prefix, ch);
        offset += prefix.length + ch.length;
      });
      // U+F0000 (F3 B0 80 80), the first code point of plane 15, is outside
      // the range the check counts, and so is U+DFFFF (F3 9F BF BF) below it.
      parts.push(Buffer.from('a'), Buffer.from(String.fromCodePoint(0xf0000)), Buffer.from(String.fromCodePoint(0xdffff)), Buffer.from('\n'));
      return { bytes: Buffer.concat(parts), rows };
    }
    function run(command: string): string[] {
      const r = spawnSync('/bin/sh', ['-c', command], { cwd: dir });
      expect(r.status, r.stderr.toString()).toBe(0);
      return r.stdout.toString('utf8').trimEnd().split('\n');
    }

    // U+E0000-U+E00FF alone: UNICODE-STEGO-001 stays silent, so 004 reports.
    const low = withOffsets([0xe0000, 0xe0001, 0xe0041, 0xe007f, 0xe0080, 0xe00ff]);
    expect(low.rows.some((row) => Number(row.split(':')[1]) % 2 === 1)).toBe(true);
    await fs.writeFile(path.join(dir, 'odd.js'), low.bytes);
    const f = await finding('UNICODE-STEGO-004', 'odd.js');
    const printed = escapeForDisplay(f.fix ?? '');
    expect(run(printed)).toEqual(low.rows);

    // The same command covers U+E0100-U+E01FF, the rest of the range it counts.
    const high = withOffsets([0xe0100, 0xe01ef, 0xe01f0, 0xe01ff]);
    await fs.writeFile(path.join(dir, 'high.js'), high.bytes);
    expect(run(printed.replace(' odd.js ', ' high.js '))).toEqual(high.rows);

    // #999: and U+E0200-U+EFFFF, the unassigned rest of plane 14.
    const rest = withOffsets([0xe0200, 0xe0fff, 0xe1000, 0xe8000, 0xeffff]);
    await fs.writeFile(path.join(dir, 'rest.js'), rest.bytes);
    expect(run(printed.replace(' odd.js ', ' rest.js '))).toEqual(rest.rows);
  });
});
