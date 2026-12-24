import { describe, it, expect, beforeEach } from 'vitest';
import { HardeningScanner } from '../../src/hardening/scanner';
import * as fs from 'fs/promises';
import * as path from 'path';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 tests every match of a pattern on a line.
 *
 * The TS/JS half of the check has four patterns: bare eval, indirect eval,
 * new Function and JSON5.parse. A line can carry the same token twice, once
 * as text in a string and once as a call. Each cell below writes one such
 * line and expects the call to be reported, once, at the severity the check
 * gives that pattern.
 */
describe('NEMO-009 tests every match of a pattern on a line', () => {
  let scanner: HardeningScanner;
  let dir: string;

  beforeEach(() => {
    scanner = new HardeningScanner();
    dir = tempDir('hackmyagent-nemo009-every-');
  });

  type Finding = {
    checkId?: string;
    passed?: boolean;
    name?: string;
    severity?: string;
    line?: number;
    file?: string;
  };

  async function nemo009(source: string): Promise<Finding[]> {
    await fs.writeFile(path.join(dir, 'agent.ts'), source);
    const result = await scanner.scan({ targetDir: dir });
    return (result.findings as Finding[]).filter((f) => f.checkId === 'NEMO-009' && !f.passed);
  }

  it('a real eval( after a quoted eval( on the same line is reported', async () => {
    const hits = await nemo009("screenInput('eval(x)', 'piped'); eval(payload);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(1);
    expect(hits[0].file).toBe('agent.ts');
  });

  it('a real new Function( after a quoted new Function( on the same line is reported', async () => {
    const hits = await nemo009("screenInput('new Function(x)', 'piped'); const run = new Function(payload);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: new Function()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(1);
  });

  it('a real JSON5.parse after a quoted JSON5.parse on the same line is reported', async () => {
    const hits = await nemo009("screenInput('JSON5.parse(x)', 'piped'); const data = JSON5.parse(payload);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: JSON5.parse');
    expect(hits[0].severity).toBe('high');
    expect(hits[0].line).toBe(1);
  });

  it('a real globalThis.eval( after a quoted globalThis.eval( on the same line is reported', async () => {
    const hits = await nemo009("screenInput('globalThis.eval(x)', 'piped'); globalThis.eval(payload);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: indirect eval()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(1);
  });

  it('a real (0, eval)( after a quoted globalThis.eval( on the same line is reported', async () => {
    const hits = await nemo009("screenInput('globalThis.eval(x)', 'piped'); (0, eval)(payload);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: indirect eval()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(1);
  });

  it('a real eval( after two quoted eval( and a commented one is reported once', async () => {
    const hits = await nemo009("log('eval(a)', \"eval(b)\"); /* eval(c) */ eval(payload); eval(other);\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
  });

  it('each pattern with a real call after a quoted one reports its own finding for the line', async () => {
    const hits = await nemo009(
      [
        'const ok = 1;',
        "screen('eval(x) new Function(x) JSON5.parse(x)'); eval(a); new Function(b); JSON5.parse(c);",
      ].join('\n'),
    );
    expect(hits.map((h) => h.name).sort()).toEqual([
      'Unsafe deserialization: JSON5.parse',
      'Unsafe deserialization: eval()',
      'Unsafe deserialization: new Function()',
    ]);
    for (const hit of hits) expect(hit.line).toBe(2);
  });

  it('a line whose first eval( is a real call still reports, with a quoted eval( after it', async () => {
    const hits = await nemo009("eval(payload); screenInput('eval(x)', 'piped');\n");
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
  });

  it('a line whose only eval( is inside a string is not reported', async () => {
    const hits = await nemo009("screenInput('eval(x)', 'piped');\n");
    expect(hits).toHaveLength(0);
  });
});
