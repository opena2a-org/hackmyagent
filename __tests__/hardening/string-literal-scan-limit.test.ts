import { describe, it, expect } from 'vitest';
import * as fs from 'fs/promises';
import * as path from 'path';
import {
  HardeningScanner,
  blankCommentRegions,
  blankTemplateLiteralSpans,
  isMatchInsideStringLiteral,
  stringLiteralVerdict,
} from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';
import { countRegExpTests } from '../helpers/work-count';

/**
 * The string-literal test (`isMatchInsideStringLiteral`) and the two line
 * blankers in front of it walk a line under a step limit. The limit grows
 * with the line and a walk takes at most two steps per character, so a line
 * of any length is read to its end. If the limit is ever reached, the answer
 * is "not known", and a caller reports: when the scanner cannot tell, it
 * reports.
 *
 * Each call site that sets a finding aside on an "inside" answer has a cell
 * of the same shape: more than 100,000 characters of padding, then real code
 * on the same line.
 */

/** Past the earlier fixed limit of 100,000 steps. */
const OVER = 150_000;
/** Below it. */
const UNDER = 99_000;

const stringPad = (n: number): string => `const pad = '${'x'.repeat(n)}'; `;
const commentPad = (n: number): string => `/* ${'x'.repeat(n)} */ `;
const templatePad = (n: number): string => `const pad = \`${'x'.repeat(n)}\`; `;
/** Ordinary minified code: short words and punctuators, no literal at all. */
const codePad = (n: number): string => 'a=b.c(d);'.repeat(Math.ceil(n / 9));

type Row = [checkId: string, name: string, line: number | undefined, severity: string];

async function nemo(root: string): Promise<any[]> {
  return (new HardeningScanner() as any).checkNemoClawPatterns(root, false);
}

async function failing(root: string, checkId: string): Promise<Row[]> {
  return (await nemo(root))
    .filter((f) => f.checkId === checkId && !f.passed)
    .map((f) => [f.checkId, f.name, f.line, f.severity]);
}

async function project(prefix: string, file: string, text: string): Promise<string> {
  const root = tempDir(prefix);
  await fs.writeFile(path.join(root, file), text);
  return root;
}

const EVAL: Row = ['NEMO-009', 'Unsafe deserialization: eval()', 1, 'critical'];

describe('NEMO-009 TS/JS sites on a line longer than 100,000 characters', () => {
  it('W1: a line padded to 150,000 characters, then a real eval(userInput): exactly one finding', async () => {
    const root = await project('limit-w1-', 'app.ts', stringPad(OVER) + 'eval(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([EVAL]);
  });

  it('W2: the same with 99,000 characters gives the output of the base, byte for byte', async () => {
    const root = await project('limit-w2-', 'app.ts', stringPad(UNDER) + 'eval(userInput);\n');
    // Pinned from checkNemoClawPatterns on the default branch before this change.
    expect(JSON.stringify(await nemo(root))).toBe(W2_BASE_OUTPUT);
  });

  it('W3: a 150,000-character string, then eval(x) inside a string literal: zero findings', async () => {
    const root = await project('limit-w3-', 'app.ts', stringPad(OVER) + "const s = 'eval(x)';\n");
    expect(await failing(root, 'NEMO-009')).toEqual([]);
  });

  it('reports a real eval after a block comment of more than 100,000 characters', async () => {
    const root = await project('limit-n9-cmt-', 'app.ts', commentPad(OVER) + 'eval(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([EVAL]);
  });

  it('reports a real eval after 150,000 characters of ordinary minified code', async () => {
    const root = await project('limit-n9-code-', 'app.js', codePad(OVER) + 'eval(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([EVAL]);
  });

  it('reads eval(x) inside a string literal after 150,000 characters of minified code as text', async () => {
    const root = await project('limit-n9-code-str-', 'app.js', codePad(OVER) + "const s = 'eval(x)';\n");
    expect(await failing(root, 'NEMO-009')).toEqual([]);
  });

  it('reports a real indirect eval after 150,000 characters of padding', async () => {
    const root = await project('limit-n9-ind-', 'app.ts', stringPad(OVER) + 'globalThis.eval(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([
      ['NEMO-009', 'Unsafe deserialization: indirect eval()', 1, 'critical'],
    ]);
  });

  it('reports a real (0, eval)(…) after 150,000 characters of padding', async () => {
    const root = await project('limit-n9-comma-', 'app.ts', stringPad(OVER) + '(0, eval)(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([
      ['NEMO-009', 'Unsafe deserialization: indirect eval()', 1, 'critical'],
    ]);
  });

  it('reports a real new Function() after 150,000 characters of padding', async () => {
    const root = await project('limit-n9-fn-', 'app.ts', stringPad(OVER) + 'const f = new Function(body);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([
      ['NEMO-009', 'Unsafe deserialization: new Function()', 1, 'critical'],
    ]);
  });

  it('reports a real JSON5.parse after 150,000 characters of padding', async () => {
    const root = await project('limit-n9-json5-', 'app.ts', stringPad(OVER) + 'const cfg = JSON5.parse(text);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([
      ['NEMO-009', 'Unsafe deserialization: JSON5.parse', 1, 'high'],
    ]);
  });
});

describe('NEMO-009 behind the template-literal blanker on a long line', () => {
  it('reports a real eval after a one-line template literal of more than 100,000 characters', async () => {
    const root = await project('limit-n9-tpl-', 'app.ts', templatePad(OVER) + 'eval(userInput);\n');
    expect(await failing(root, 'NEMO-009')).toEqual([EVAL]);
  });

  it('reads eval(x) inside a string literal after such a template as text', async () => {
    const root = await project('limit-n9-tpl-str-', 'app.ts', templatePad(OVER) + "const s = 'eval(x)';\n");
    expect(await failing(root, 'NEMO-009')).toEqual([]);
  });

  it('reports a real eval after a template that closes more than 100,000 characters into its second line', async () => {
    const text = 'const doc = `first line\n' + 'x'.repeat(OVER) + '`; eval(userInput);\n';
    const root = await project('limit-n9-tpl-2-', 'app.ts', text);
    expect(await failing(root, 'NEMO-009')).toEqual([
      ['NEMO-009', 'Unsafe deserialization: eval()', 2, 'critical'],
    ]);
  });

  it('still reads a token inside that long second line of the template as text', async () => {
    const text = 'const doc = `first line\n' + 'x'.repeat(OVER) + ' eval(x) `;\n';
    const root = await project('limit-n9-tpl-3-', 'app.ts', text);
    expect(await failing(root, 'NEMO-009')).toEqual([]);
  });
});

describe('the template blanker on a line it walks for more than 100,000 steps', () => {
  const real = 'eval(userInput)';
  const line =
    'const t = `' + 'x'.repeat(OVER) + ' eval(x) `; ' + real + "; const s = 'eval(y)'; const u = `open";

  it('reads the whole line: template text is text, the code after it is code, a string after it is text', () => {
    const state = { inTemplateLiteral: false, inBlockComment: false };
    const out = blankTemplateLiteralSpans(line, state);
    expect(out.length).toBe(line.length);
    expect(stringLiteralVerdict(out, out.indexOf('eval(x)'))).toBe('inside');
    expect(stringLiteralVerdict(out, out.indexOf(real))).toBe('code');
    expect(stringLiteralVerdict(out, out.indexOf('eval(y)'))).toBe('inside');
    expect(isMatchInsideStringLiteral(out, out.indexOf(real))).toBe(false);
  });

  it('returns the template text blanked up to that count and standing after it', () => {
    const state = { inTemplateLiteral: false, inBlockComment: false };
    const out = blankTemplateLiteralSpans(line, state);
    expect(out.slice(0, 10)).toBe('const t = ');
    expect(out.slice(10, 90_000)).toBe(' '.repeat(89_990));
    expect(out.slice(110_000)).toBe(line.slice(110_000));
  });

  it('carries what the whole line leaves open, and says the walk passed that count', () => {
    const state = { inTemplateLiteral: false, inBlockComment: false };
    blankTemplateLiteralSpans(line, state);
    expect(state).toEqual({ inTemplateLiteral: true, inBlockComment: false, walkedPastCount: true });
    const state2 = { inTemplateLiteral: false, inBlockComment: false };
    blankTemplateLiteralSpans(codePad(OVER) + '/* open', state2);
    expect(state2).toEqual({ inTemplateLiteral: false, inBlockComment: true, walkedPastCount: true });
  });

  it('carries the template out of a line under that count, as before', () => {
    const state = { inTemplateLiteral: false, inBlockComment: false };
    const out = blankTemplateLiteralSpans('const t = `' + 'x'.repeat(UNDER - 100), state);
    expect(state).toEqual({ inTemplateLiteral: true, inBlockComment: false });
    expect(out).toBe('const t = ' + ' '.repeat(UNDER - 99));
  });

  it('a position the reading under that count called code stays code', () => {
    // The slashes spend the fork budget, so the reading under the fixed
    // count answers code for the rest of the line; it still does.
    const forked = '}`a`/1;'.repeat(8) + 'const t = `' + 'x'.repeat(OVER) + ' eval(x) `;';
    const state = { inTemplateLiteral: false, inBlockComment: false };
    const out = blankTemplateLiteralSpans(forked, state);
    expect(stringLiteralVerdict(out, out.indexOf('eval(x)'))).toBe('code');
  });
});

describe('LOG-002 on a line longer than 100,000 characters', () => {
  async function log002(text: string): Promise<unknown[]> {
    const root = await project('limit-log2-', 'server.ts', text);
    const drafts: any[] = await (new HardeningScanner() as any).checkLoggingSecurity(root, false);
    return drafts
      .filter((f) => f.checkId === 'LOG-002' && !f.passed)
      .map((f) => [f.checkId, f.file, f.line, f.severity]);
  }

  it('reports a real console.log(password) after 150,000 characters of padding', async () => {
    expect(await log002(stringPad(OVER) + 'console.log(password);\n')).toEqual([
      ['LOG-002', 'server.ts', 1, 'high'],
    ]);
  });

  it('reads console.log(password) inside a string literal there as text', async () => {
    expect(await log002(stringPad(OVER) + "const s = 'console.log(password)';\n")).toEqual([]);
  });
});

describe('the predicate on a long line', () => {
  it('answers by the line itself, not by how far into it the match sits', () => {
    for (const pad of [stringPad(OVER), commentPad(OVER), templatePad(OVER), codePad(OVER)]) {
      const line = pad + "eval(userInput); const s = 'eval(x)';";
      expect(stringLiteralVerdict(line, line.indexOf('eval(userInput)'))).toBe('code');
      expect(stringLiteralVerdict(line, line.indexOf('eval(x)'))).toBe('inside');
      expect(isMatchInsideStringLiteral(line, line.indexOf('eval(userInput)'))).toBe(false);
      expect(isMatchInsideStringLiteral(line, line.indexOf('eval(x)'))).toBe(true);
    }
  });

  it('reads a 2,000,000-character line of one-letter words to its end', () => {
    // The densest input for the step count: two steps per word character.
    const line = 'a.'.repeat(1_000_000) + "eval(p); 'eval(q)'";
    expect(stringLiteralVerdict(line, line.indexOf('eval(p)'))).toBe('code');
    expect(stringLiteralVerdict(line, line.indexOf('eval(q)'))).toBe('inside');
  });

  it('a long line with many forking slashes is read to its end by at most 64 lexings', async () => {
    // Six undecidable slashes (`}` then `/`) fork the walk into 64 lexings,
    // each of which reads the 300,000-character tail; the 10,000 further
    // ones are past the fork budget, where a path stops branching and the
    // rest of it reads as code. So the walk asks for the kind of each
    // character at most twice in each of the 64 lexings.
    const tail = 'a = b + c; '.repeat(Math.ceil(300_000 / 11));
    const line = '} /a/ '.repeat(6) + tail + '} /a/ '.repeat(10_000) + "eval(p); 'eval(q)'";
    const bound = 2 * 64 * line.length;
    let real: string | undefined;
    const tests = await countRegExpTests(() => { real = stringLiteralVerdict(line, line.indexOf('eval(p)')); }, bound);
    console.log(`forking-slash line of ${line.length} characters walked in ${tests} token tests (bound ${bound})`);
    expect(tests).toBeGreaterThan(line.length);
    expect(tests).toBeLessThanOrEqual(bound);
    expect(real).toBe('code');

    // With the further slashes ahead of the tail, no path reads the tail at
    // all; a path that went on branching would read it once per branch.
    const ahead = '} /a/ '.repeat(8) + tail + 'eval(p);';
    const testsAhead = await countRegExpTests(() => { real = stringLiteralVerdict(ahead, ahead.indexOf('eval(p)')); }, bound);
    expect(testsAhead).toBeLessThanOrEqual(ahead.length);
    expect(real).toBe('code');
  });
});

describe('the step limit, when a walk reaches it', () => {
  // The default limit is above what a walk can take, so these cells pass a
  // small one. Every exit answers "not known" from where the walk stopped;
  // none answers "inside".
  const LIMIT = 20;
  const real = 'eval(userInput)';

  const cells: Array<[what: string, line: string]> = [
    ['in code', `${'a = b; '.repeat(10)}${real};`],
    ['inside a quoted string', `const pad = '${'x'.repeat(40)}'; ${real};`],
    ['inside a template literal', `const pad = \`${'x'.repeat(40)}\`; ${real};`],
    ['inside a template interpolation', `const pad = \`\${${'x'.repeat(40)}}\`; ${real};`],
    ['after an undecidable slash', `} / ${'a = b; '.repeat(10)}${real};`],
  ];

  for (const [what, line] of cells) {
    it(`${what}: the rest of the line is not known, and the predicate does not call it inside`, () => {
      const at = line.indexOf(real);
      expect(stringLiteralVerdict(line, at, LIMIT)).toBe('unknown');
      // With the limit a walk really has, the same position is code.
      expect(stringLiteralVerdict(line, at)).toBe('code');
      expect(isMatchInsideStringLiteral(line, at)).toBe(false);
    });
  }

  it('a position settled before the limit keeps its answer', () => {
    const line = `'eval(x)'; ${'a = b; '.repeat(10)}${real};`;
    expect(stringLiteralVerdict(line, line.indexOf('eval(x)'), LIMIT)).toBe('inside');
    expect(stringLiteralVerdict(line, 0, LIMIT)).toBe('code');
    expect(stringLiteralVerdict(line, line.indexOf(real), LIMIT)).toBe('unknown');
  });

  it('the comment blanker returns the line unblanked, drops its carry, and the predicate answers not known', () => {
    const line = `/* ${'x'.repeat(40)} */ ${real}; /* open`;
    const state = { inBlockComment: false };
    const out = blankCommentRegions(line, state, LIMIT);
    expect(out).toBe(line);
    expect(state.inBlockComment).toBe(false);
    expect(stringLiteralVerdict(out, out.indexOf(real))).toBe('unknown');
    expect(isMatchInsideStringLiteral(out, out.indexOf(real))).toBe(false);
    // The next blanker call settles its own line and the mark is gone.
    const settled = blankCommentRegions(line, state);
    expect(state.inBlockComment).toBe(true);
    expect(settled.length).toBe(line.length);
    expect(stringLiteralVerdict(settled, settled.indexOf(real))).toBe('code');
    expect(stringLiteralVerdict(line, line.indexOf(real))).toBe('code');
  });

  it('the template blanker returns the line unblanked, drops both carries, and the predicate answers not known', () => {
    // The carried template closes 40 characters in; a blanker that stopped
    // part-way would leave the closing backtick standing as an opener.
    const line = `${'x'.repeat(40)}\`; ${real}; const t = \`open`;
    const state = { inTemplateLiteral: true, inBlockComment: false };
    const out = blankTemplateLiteralSpans(line, state, LIMIT);
    expect(out).toBe(line);
    expect(state).toEqual({ inTemplateLiteral: false, inBlockComment: false });
    expect(stringLiteralVerdict(out, out.indexOf(real))).toBe('unknown');
    expect(isMatchInsideStringLiteral(out, out.indexOf(real))).toBe(false);
    // With the limit a walk really has, the line is settled: the template
    // text and its closing backtick are blanked and the call is code.
    const state2 = { inTemplateLiteral: true, inBlockComment: false };
    const settled = blankTemplateLiteralSpans(line, state2);
    expect(settled.startsWith(' '.repeat(41) + '; ')).toBe(true);
    expect(state2).toEqual({ inTemplateLiteral: true, inBlockComment: false });
    expect(stringLiteralVerdict(settled, settled.indexOf(real))).toBe('code');
  });
});

const W2_BASE_OUTPUT =
  "[{\"checkId\":\"NEMO-002\",\"name\":\"Blueprint/artifact digest verification gap\",\"description\":\"No empty digest fields or digest-skip logic found.\",\"category\":\"nemo-integrity\",\"severity\":\"critical\",\"passed\":true,\"message\":\"No digest verification gaps detected\",\"fixable\":false,\"guidance\":\"Empty or missing digest fields bypass integrity verification, allowing tampered artifacts to pass through the supply chain unchecked.\"}," +
  "{\"checkId\":\"NEMO-003\",\"name\":\"Hot-reload policy paths reachable from user input\",\"description\":\"No policy reload paths reachable from user input found.\",\"category\":\"nemo-policy\",\"severity\":\"high\",\"passed\":true,\"message\":\"No unsafe policy reload paths detected\",\"fixable\":false,\"guidance\":\"User-reachable policy reload paths allow attackers to modify security policies via crafted requests, potentially disabling protections at runtime.\"}," +
  "{\"checkId\":\"NEMO-004\",\"name\":\"API key passed as CLI argument\",\"description\":\"No credentials passed as CLI arguments detected.\",\"category\":\"nemo-secrets\",\"severity\":\"high\",\"passed\":true,\"message\":\"No CLI credential exposure detected\",\"fixable\":false,\"guidance\":\"CLI arguments are visible in process listings (ps aux), shell history, and log files. Environment variables and stdin keep credentials out of these surfaces.\"}," +
  "{\"checkId\":\"NEMO-005\",\"name\":\"exec() with user-controlled string interpolation\",\"description\":\"No exec() calls with user-controlled string interpolation found.\",\"category\":\"nemo-injection\",\"severity\":\"critical\",\"passed\":true,\"message\":\"No command injection via exec() detected\",\"fixable\":false,\"guidance\":\"exec() passes strings to /bin/sh, which interprets shell metacharacters. User-controlled interpolation in exec() enables arbitrary command execution.\"}," +
  "{\"checkId\":\"NEMO-007\",\"name\":\"Full process.env passthrough to subprocess\",\"description\":\"No full process.env passthrough to subprocesses found.\",\"category\":\"nemo-secrets\",\"severity\":\"high\",\"passed\":true,\"message\":\"No process.env leakage to subprocesses detected\",\"fixable\":false,\"guidance\":\"Spreading process.env leaks all environment variables (including API keys and tokens) to child processes. Use an explicit allowlist of only needed variables.\"}," +
  "{\"checkId\":\"NEMO-008\",\"name\":\"TOCTOU race between verify and apply\",\"description\":\"No verify/apply TOCTOU patterns detected.\",\"category\":\"nemo-integrity\",\"severity\":\"high\",\"passed\":true,\"message\":\"No TOCTOU race conditions detected\",\"fixable\":false,\"guidance\":\"When verify and execute are separate steps, an attacker can swap the artifact between verification and use. Atomic verify-then-execute eliminates this race window.\"}," +
  "{\"checkId\":\"NEMO-009\",\"name\":\"Unsafe deserialization: eval()\",\"description\":\"eval() executes arbitrary JavaScript code. If the input comes from untrusted sources, this enables code injection.\",\"category\":\"nemo-deserialization\",\"severity\":\"critical\",\"passed\":false,\"message\":\"eval() at line 1\",\"fixable\":false,\"file\":\"app.ts\",\"line\":1,\"fix\":\"Use JSON.parse() for data, or a sandboxed evaluator for expressions.\",\"guidance\":\"eval() executes arbitrary JavaScript. If the string comes from user input, network data, or files, an attacker can inject any code.\"}]";
