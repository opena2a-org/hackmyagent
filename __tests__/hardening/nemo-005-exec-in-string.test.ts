import { describe, it, expect, beforeEach } from 'vitest';
import { HardeningScanner } from '../../src/hardening/scanner';
import * as fs from 'fs/promises';
import * as path from 'path';
import { tempDir } from '../helpers/temp-dir';

// NEMO-005 reports an exec() / execSync() call whose template literal
// interpolates a name-like variable. In every fixture below the call stands in
// code, next to quotes, template literals, regular expressions or comment
// markers. Each is written to a temporary folder, scanned with no ignore file
// and no option, and must be reported at critical on the line of the call.
describe('NEMO-005 reports an exec call that stands in code', () => {
  let scanner: HardeningScanner;
  let dir: string;

  beforeEach(() => {
    scanner = new HardeningScanner();
    dir = tempDir('hma-nemo005-in-string-');
  });

  /** Scan `lines` as run.ts; the only NEMO-005 finding must be critical, on `line`. */
  async function expectCritical(lines: string[], line: number) {
    await fs.writeFile(path.join(dir, 'run.ts'), lines.join('\n'));
    const result = await scanner.scan({ targetDir: dir });
    const hits = result.findings.filter((f) => f.checkId === 'NEMO-005' && !f.passed);
    expect(hits).toHaveLength(1);
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].file).toBe('run.ts');
    expect(hits[0].line).toBe(line);
  }

  it('a plain call', async () => {
    await expectCritical(['exec(`git clone ${name}`);'], 1);
  });

  it('a plain execSync call with a space before the parenthesis', async () => {
    await expectCritical(['execSync (`git clone ${name}`);'], 1);
  });

  describe('inside an interpolation', () => {
    it('a call in the interpolation of a template literal', async () => {
      await expectCritical(['const s = `out: ${execSync(`ls ${name}`)}`;'], 1);
    });

    it('a call whose argument is concatenated, in an interpolation', async () => {
      await expectCritical(["const s = `out: ${execSync('ls ' + name)}`;"], 1);
    });

    it('a call after a string that holds a closing brace, in an interpolation', async () => {
      await expectCritical(["const s = `out: ${'}' + execSync(`ls ${name}`)}`;"], 1);
    });

    it('a call in an interpolation nested in another', async () => {
      await expectCritical(['const s = `a ${ok ? `b ${execSync(`ls ${name}`)}` : 1}`;'], 1);
    });
  });

  describe('on a line that also names exec in a string', () => {
    it('the string comes before the call', async () => {
      await expectCritical(["log('exec (clone)'); exec(`git clone ${name}`);"], 1);
    });

    it('the string comes after the call', async () => {
      await expectCritical(["exec(`git clone ${name}`); log('exec (clone)');"], 1);
    });

    it('the string is a template literal with an interpolated name', async () => {
      await expectCritical(['log(`exec (clone) ${name}`); exec(cmd);'], 1);
    });
  });

  describe('beside quotes', () => {
    it('a call after a quote that never closes on the line', async () => {
      await expectCritical(["x = 'text; exec(`git clone ${name}`);"], 1);
    });

    it('a call after an apostrophe in the text of an element', async () => {
      await expectCritical(["<p>don't</p>; exec(`git clone ${name}`);"], 1);
    });

    it('a call between a string that ends in an escaped backslash and another string', async () => {
      await expectCritical(["sep = '\\\\'; exec(`git clone ${name}`); end = '';"], 1);
    });

    it('a call between a regular expression that holds a quote and a comment that holds one', async () => {
      await expectCritical(["if (/'/.test(s)) exec(`git clone ${name}`); // it's"], 1);
    });
  });

  describe('on a line that begins inside something opened on an earlier line', () => {
    it('a template literal closes before the call', async () => {
      await expectCritical(['const usage = `', 'text`; exec(`git clone ${name}`);'], 2);
    });

    it('a continued string closes before the call, and another string follows it', async () => {
      await expectCritical(
        ["const usage = 'text \\", "more'; exec(`git clone ${name}`); log('');"],
        2,
      );
    });

    it('a block comment with an apostrophe closes before the call, and another follows it', async () => {
      await expectCritical(["/* this", "don't */ exec(`git clone ${name}`); // it's"], 2);
    });

    it('template text that starts with slashes holds the call in an interpolation', async () => {
      await expectCritical(['const s = `', '// ${execSync(`ls ${name}`)}', '`;'], 2);
    });
  });

  it('a call far along a very long line', async () => {
    await expectCritical([`${';'.repeat(100_001)} exec(\`git clone \${name}\`);`], 1);
  });
});
