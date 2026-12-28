/**
 * #524 — `rebaseOwnFileCitation` rewrites a fix citation of the finding's own
 * target-relative file onto the scan root, and nothing else.
 */
import { describe, it, expect } from 'vitest';
import { rebaseOwnFileCitation } from '../../src/ui/verify-command';

const ROOT = '/work/skill-out';

describe('#524 rebaseOwnFileCitation', () => {
  it('rebases the own-file operand onto the scan root', () => {
    expect(rebaseOwnFileCitation('hackmyagent check SKILL.md', 'SKILL.md', ROOT))
      .toBe('hackmyagent check /work/skill-out/SKILL.md');
  });

  it('keeps the prose after the command', () => {
    expect(rebaseOwnFileCitation('hackmyagent check skills/a/SKILL.md  — re-check it', 'skills/a/SKILL.md', ROOT))
      .toBe('hackmyagent check /work/skill-out/skills/a/SKILL.md  — re-check it');
  });

  it('quotes a rebased path that needs it', () => {
    expect(rebaseOwnFileCitation("hackmyagent check 'my skill.md'", 'my skill.md', ROOT))
      .toBe("hackmyagent check '/work/skill-out/my skill.md'");
  });

  it('treats a $ in the root as text, not as a replacement pattern', () => {
    const out = rebaseOwnFileCitation('hackmyagent check SKILL.md', 'SKILL.md', '/work/a$&b');
    expect(out).toContain('a$&b/SKILL.md');
    expect(out).not.toContain('SKILL.mdSKILL.md');
  });

  it('rebases the --prefix directory of a DEP-001 fix, which is the directory of its package.json (#1225)', () => {
    const fix = (dir: string) => `Run \`npm install --package-lock-only --ignore-scripts --prefix ${dir}\` and commit it.`;
    expect(rebaseOwnFileCitation(fix('.'), 'package.json', ROOT)).toBe(fix('/work/skill-out'));
    expect(rebaseOwnFileCitation(fix('pkgs/a'), 'pkgs/a/package.json', ROOT)).toBe(fix('/work/skill-out/pkgs/a'));
    expect(rebaseOwnFileCitation(fix("'my pkg'"), 'my pkg/package.json', ROOT)).toBe(fix("'/work/skill-out/my pkg'"));
    expect(rebaseOwnFileCitation(fix('pkgs/a'), 'pkgs/a/package.json', '/work/a$&b')).toBe(fix("'/work/a$&b/pkgs/a'"));
    // Another directory, or another file's finding, is left as authored.
    expect(rebaseOwnFileCitation(fix('pkgs/ab'), 'pkgs/a/package.json', ROOT)).toBe(fix('pkgs/ab'));
    expect(rebaseOwnFileCitation(fix('pkgs/a'), 'pkgs/a/SKILL.md', ROOT)).toBe(fix('pkgs/a'));
  });

  it('leaves any other operand as authored', () => {
    for (const text of [
      'hackmyagent check express',
      'hackmyagent harden-soul .',
      'hackmyagent check other/SKILL.md',
      'hackmyagent check SKILL.md.bak',
      'cat SKILL.md',
    ]) {
      expect(rebaseOwnFileCitation(text, 'SKILL.md', ROOT)).toBe(text);
    }
  });

  it('is a no-op without a root, a file, or for an absolute file', () => {
    expect(rebaseOwnFileCitation('hackmyagent check SKILL.md', 'SKILL.md', undefined)).toBe('hackmyagent check SKILL.md');
    expect(rebaseOwnFileCitation('hackmyagent check SKILL.md', undefined, ROOT)).toBe('hackmyagent check SKILL.md');
    expect(rebaseOwnFileCitation('hackmyagent check /abs/SKILL.md', '/abs/SKILL.md', ROOT)).toBe('hackmyagent check /abs/SKILL.md');
  });

  it('#1017 rebases the xxd and node -e citations of the steganography checks', () => {
    expect(rebaseOwnFileCitation('xxd tags.js | grep "f3a0"', 'tags.js', ROOT))
      .toBe('xxd /work/skill-out/tags.js | grep "f3a0"');
    expect(rebaseOwnFileCitation(`xxd 'my tags.js' | grep "f3a0"`, 'my tags.js', ROOT))
      .toBe(`xxd '/work/skill-out/my tags.js' | grep "f3a0"`);
    const search = `LC_ALL=C grep -nbo "$(printf '\\363\\240[\\200-\\207][\\200-\\277]')"`;
    expect(rebaseOwnFileCitation(`${search} tags.js   # one row each`, 'tags.js', ROOT))
      .toBe(`${search} /work/skill-out/tags.js   # one row each`);
    expect(rebaseOwnFileCitation(`${search} 'my tags.js'`, 'my tags.js', ROOT))
      .toBe(`${search} '/work/skill-out/my tags.js'`);
    const script = `'const s=require("fs").readFileSync(process.argv[1],"utf8"); console.log(s)'`;
    expect(rebaseOwnFileCitation(`node -e ${script} lib/eval.js`, 'lib/eval.js', ROOT))
      .toBe(`node -e ${script} /work/skill-out/lib/eval.js`);
    // UNICODE-STEGO-001 cites a perl deletion, not xxd.
    const perl = `perl -CSD -i -pe 's/[\\x{200B}-\\x{200D}]//g if $. == 3'`;
    expect(rebaseOwnFileCitation(`${perl} tags.js`, 'tags.js', ROOT))
      .toBe(`${perl} /work/skill-out/tags.js`);
  });

  it('#1017 leaves an xxd or node -e of another file as authored', () => {
    for (const text of ['xxd other.js | grep "f3a0"', 'xxd tags.js.bak', `node -e 'x' other.js`, 'node tags.js', `perl -CSD -i -pe 'x' other.js`]) {
      expect(rebaseOwnFileCitation(text, 'tags.js', ROOT)).toBe(text);
    }
  });

  it('leaves the text unchanged when the own path cannot be named', () => {
    const invisible = 'SKI‍LL.md';
    const text = `hackmyagent check ${invisible}`;
    expect(rebaseOwnFileCitation(text, invisible, ROOT)).toBe(text);
  });
});
