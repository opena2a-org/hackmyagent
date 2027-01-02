import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';
import { checkLayerOf, getCheckCounts, getCheckIdsByLayer, getCountedCheckIds, getNotCountedCheckIds, getTaxonomyMap, isDeclaredExcludedCheckId } from '../../src/hardening/taxonomy';
import { CHECK_METHOD_PREFIXES } from '../../src/hardening/coverage-ledger';
import { recordedRelease } from '../helpers/recorded-release';

/**
 * Guards the single source of truth for HMA's check/category counts.
 *
 * Regression context: `secure` scan output hardcoded `HMA_STATIC_CHECK_COUNT = 209`
 * (and README/docs said 209/44 and 187/39) while `--help` and `check-metadata`
 * derived 323/74 from the taxonomy — a self-contradiction a user running the CLI
 * could see. getCheckCounts() is now the one source every surface reads.
 *
 * The source-scan test below FAILS on the pre-fix code (which contained the
 * hardcoded literal), which is what gives this suite teeth.
 */
describe('check-count single source of truth', () => {
  const counts = getCheckCounts();

  // #970: the map minus the keys no command can report, which are declared
  // with their reason rather than counted.
  it('total equals the taxonomy map size less the declared not-counted keys', () => {
    const notCounted = getNotCountedCheckIds().flatMap(e => e.ids);
    expect(notCounted.length).toBeGreaterThan(0);
    expect(counts.total).toBe(Object.keys(getTaxonomyMap()).length - notCounted.length);
  });

  // The structural layer's SEM- ids were counted as semantic until the
  // semantic count became the analyzers' emitted ids; they are a third count.
  it('static + semantic + structural partition the total exactly', () => {
    expect(counts.static + counts.semantic + counts.structural).toBe(counts.total);
  });

  it('no counted id is in two layers and none is in no layer', () => {
    const layers = (['static', 'semantic', 'structural'] as const).map(getCheckIdsByLayer);
    const all = layers.flat();
    expect(new Set(all).size).toBe(all.length);
    expect([...all].sort()).toEqual([...getCountedCheckIds()].sort());
    expect(layers.map(l => l.length)).toEqual([counts.static, counts.semantic, counts.structural]);
  });

  it('static categories are a subset of total categories', () => {
    expect(counts.staticCategories).toBeLessThanOrEqual(counts.totalCategories);
    expect(counts.staticCategories).toBeGreaterThan(0);
  });

  // Golden values. Update these together with README.md and docs/SECURITY_CHECKS.md
  // whenever the taxonomy changes — this test fails on drift by design, forcing
  // the public-facing numbers to be updated in the same change.
  it('matches the published golden counts (update docs when this changes)', () => {
    // Raised from 324/311/13/75/70: the 24 semantic (AST) and 6 SOUL
    // narrative ids the scanner emitted without inventory entries are
    // TAXONOMY_MAP keys now, as are the 8 SEM-MCP structural checks
    // (354/37/87 → 362/45/88), which are emitted as `id:` rather than
    // `checkId:` and so were missed by a literal-only census.
    //
    // 363 → 365, and one new category: TEXT-001 and TEXT-002, the two rules
    // `scan-text` emits over a free text. They are static, they are the whole
    // of the new `text` category, and they are inventory keys rather than
    // declared exclusions because they are stable rules — which is what makes
    // `check-metadata` list them and `explain <id>` answer for them.
    //
    // 365/320/89/74 → 362/317/86/71 (#395): CODEINJ-001, TMPPATH-001 and
    // ENVLEAK-001 were counted with no caller, overlapped NEMO-005, -006 and
    // -007 (which do not match every form they did), and are deleted. Each
    // was the only id in its prefix, so the three `codeinj`, `tmppath` and
    // `envleak` categories go with them.
    //
    // 362/317/86/71 → 306/261/82/67 (#970): 56 counted ids could not be
    // reported by any command. PARSE-001..010, FAKETOOL-001..010,
    // PERSIST-004..010 and ASKILL-002 had no emitter, and the 28 HMA-NMC ids
    // are emitted only by NemoClawScanner, which no command constructs. They
    // stay taxonomy keys, declared in getNotCountedCheckIds(), and the reverse
    // census (counted-check-emitters.test.ts) holds every counted id to an
    // emitter a command reaches. The parse, faketool, askill and hma-nmc
    // categories held only those ids.
    //
    // 306/261/82/67 → 303/258/81/66 (#886): PERSIST-001..003 were counted
    // because the `secure --deep` simulation probes carried the same ids, and
    // those probes print advisory probe ids, not findings. The probes are
    // SIM-PERSIST-001..003 now, nothing else carries PERSIST-001..003, and
    // they are declared not counted with PERSIST-004..010. The persist
    // category held only those three.
    //
    // 258 static / 45 semantic → 255 static / 29 semantic / 19 structural:
    // the semantic count was every AST- and SEM- inventory id, which is not
    // what the seven analyzers emit. It is now the analyzers' distinct check
    // ids: the 26 AST- ids and UNICODE-STEGO-001, -004 and -005, which the
    // stego analyzer emits and which leave the static count. The 19 SEM- ids
    // of the structural layer are counted apart. The total, the categories
    // and the inventory are unchanged.
    expect(counts.total).toBe(303);
    expect(counts.static).toBe(255);
    expect(counts.semantic).toBe(29);
    expect(counts.structural).toBe(19);
    expect(counts.totalCategories).toBe(81);
    expect(counts.staticCategories).toBe(66);
  });

  const staticFigures = (text: string): number[] =>
    [...text.matchAll(/\b(\d+) static (?:checks|declared)\b/g)].map(m => Number(m[1]));

  // A recording's text capture is what the published build its sidecar names
  // printed, and that build states its own count, which the tree can be ahead
  // of until the next release. Such a capture is not rewritten by hand: it
  // would then disagree with its frames. Each one is named here, and an entry
  // holds only while its sidecar records that published build at the version
  // in package.json or at the release before it (a release may keep the
  // recording of the release before it, and the release after that fails here
  // and in recording-sidecars.test.ts until the recording is rendered again)
  // and while the capture states a count other than the derived one. Once a
  // render prints the derived count, drop the entry.
  //
  // The list holds no entry now. docs/vhs/secure-capture.txt was its one
  // entry while the recording was of 0.33.2, which printed 318. The recording
  // rendered from the published 0.34.0 prints the derived count, so the
  // census below reads that capture as it reads every other file. The list is
  // typed, so that it compiles with no entry and a later one is written as
  // `{ capture: 'docs/vhs/<name>-capture.txt', sidecar: 'docs/vhs/<name>.json' }`.
  const RECORDED_FROM_PUBLISHED_BUILD: { capture: string; sidecar: string }[] = [];

  // #970: README and docs carried the static count in eight more places than
  // the two sentences pinned below, sample captures of the scan Observations
  // line among them, and each was a literal. Every "N static checks" and
  // "N static declared" in README.md and docs/ states the derived count.
  it('every static-check count in README.md and docs/ is the derived count', () => {
    const root = join(__dirname, '../..');
    const recorded = new Set(RECORDED_FROM_PUBLISHED_BUILD.map(e => e.capture));
    const files = ['README.md'];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
        const rel = `${dir}/${entry.name}`;
        if (entry.isDirectory()) walk(rel);
        else if (/\.(md|txt)$/.test(entry.name) && !recorded.has(rel)) files.push(rel);
      }
    };
    walk('docs');
    const stated: string[] = [];
    for (const file of files) {
      for (const n of staticFigures(readFileSync(join(root, file), 'utf8'))) {
        stated.push(`${file}: ${n}`);
      }
    }
    // README (3), SECURITY_CHECKS, quick-start-capture, USE-CASES,
    // scan-my-agent (3), openclaw-security (2), red-team-mcp.
    expect(stated.length).toBeGreaterThanOrEqual(12);
    expect(stated.filter(s => !s.endsWith(`: ${counts.static}`))).toEqual([]);
  });

  it('a capture left out of that census records the published build at the version in package.json or the release before it', () => {
    const root = join(__dirname, '../..');
    const read = (rel: string): string => readFileSync(join(root, rel), 'utf8');
    const release = recordedRelease();
    for (const entry of RECORDED_FROM_PUBLISHED_BUILD) {
      const sidecar = JSON.parse(read(entry.sidecar)) as {
        version: string; npmIntegrity?: string; outputs: { capture: string };
      };
      expect(sidecar.outputs.capture).toBe(entry.capture);
      expect(
        release.admits(sidecar.version, entry.sidecar),
        `${entry.sidecar} records version ${sidecar.version}, outside the admitted range ${release.range}: render it again`,
      ).toBe(true);
      expect(sidecar.npmIntegrity, `${entry.sidecar} records no published build`).toMatch(/^sha512-/);
      const figures = staticFigures(read(entry.capture));
      expect(figures.length).toBeGreaterThan(0);
      expect(figures.every(n => n === counts.static), `${entry.capture} states the derived count: drop its entry`).toBe(false);
    }
  });

  it('the --help and MCP tool descriptions read the derived counts', () => {
    const root = join(__dirname, '../..');
    const cliSource = readFileSync(join(root, 'src/cli.ts'), 'utf8');
    const mcpSource = readFileSync(join(root, 'src/mcp-server.ts'), 'utf8');
    expect(cliSource).toMatch(/const CHECK_COUNTS = getCheckCounts\(\);/);
    expect(mcpSource).toMatch(/const MCP_CHECK_COUNTS = getCheckCounts\(\);/);
    expect(mcpSource).toMatch(/Runs \$\{MCP_CHECK_COUNTS\.static\} static checks across \$\{MCP_CHECK_COUNTS\.staticCategories\} categories/);
    for (const source of [cliSource, mcpSource]) {
      expect(source).not.toMatch(/\b\d{3} (?:static |security )?checks across \d+ categories/);
    }
  });

  // #482: the golden values above are pinned to the taxonomy, but the README
  // and docs/SECURITY_CHECKS.md were only asked to follow them, and the README
  // explained its semantic figure against the scan `Checks` line but not
  // against `check-metadata`. Two numbers, two sources: the README's 29 is the
  // distinct check ids the seven analyzers emit (the published definition),
  // `check-metadata`'s semanticChecks was every AST-/SEM- taxonomy id. The two
  // are one number now: semanticChecks is taken over the analyzers' emitted
  // ids, and the SEM- ids are `structuralChecks`. Hold each published sentence
  // to the source it names.
  // When the README was cut to its reading-load limits, these sentences moved
  // to docs/SECURITY_CHECKS.md (What the counts mean); the README keeps one
  // count per category, and its semantic count is held to the same source.
  it('README and docs/SECURITY_CHECKS.md state the counts their sources produce', () => {
    const root = join(__dirname, '../..');
    const readme = readFileSync(join(root, 'README.md'), 'utf8');
    const checksDoc = readFileSync(join(root, 'docs/SECURITY_CHECKS.md'), 'utf8');
    const figures = (text: string, pattern: RegExp): number[] => {
      const m = pattern.exec(text);
      expect(m, `expected ${pattern} to match`).not.toBeNull();
      return m!.slice(1).map(Number);
    };

    const analyzerDir = join(root, 'src/nanomind-core/analyzers');
    const emitted = new Set<string>();
    for (const file of readdirSync(analyzerDir).filter(f => f.endsWith('-analyzer.ts'))) {
      for (const m of readFileSync(join(analyzerDir, file), 'utf8').matchAll(/checkId:\s*['"`]([A-Z][A-Z0-9-]*-\d+)['"`]/g)) {
        emitted.add(m[1]);
      }
    }
    const ids = Object.keys(getTaxonomyMap());
    const sem = ids.filter(id => id.startsWith('SEM-'));
    const sharedWithStatic = [...emitted].filter(id => !id.startsWith('AST-'));

    expect(figures(checksDoc, /\*\*(\d+) static checks across (\d+) categories\*\* \((\d+) checks across (\d+) categories including the NanoMind semantic layer and the structural layer\)/))
      .toEqual([counts.static, counts.staticCategories, counts.total, counts.totalCategories]);
    expect(figures(checksDoc, /\*\*(\d+) NanoMind semantic checks\.\*\*/)).toEqual([emitted.size]);
    expect(figures(checksDoc, /\(This (\d+) is the fixed catalog of check ids the seven analyzers emit\./)).toEqual([emitted.size]);
    expect(figures(checksDoc, /reports `semanticChecks: (\d+)`/)).toEqual([counts.semantic]);
    expect(figures(checksDoc, /The structural layer's (\d+) `SEM-` checks are counted apart, as `structuralChecks: (\d+)`/))
      .toEqual([sem.length, counts.structural]);
    expect(figures(checksDoc, /and the (\d+) `UNICODE-STEGO` ids the stego analyzer emits/)).toEqual([sharedWithStatic.length]);
    expect(figures(readme, /: (\d+) semantic checks over /)).toEqual([emitted.size]);
    expect(sharedWithStatic.every(id => id.startsWith('UNICODE-STEGO-') && ids.includes(id))).toBe(true);
    expect(emitted.size).toBe(counts.semantic);
    expect(sem.length).toBe(counts.structural);

    expect(figures(checksDoc, /performs (\d+) security checks across (\d+) categories \((\d+) static checks/))
      .toEqual([counts.total, counts.totalCategories, counts.static]);
  });

  // `check-metadata`'s semanticChecks counted inventory prefixes (every AST-
  // and SEM- key) while the README counted what the seven analyzers emit, and
  // the two parted: 45 against 29. The count is held to the emission sites
  // here, id for id, so an analyzer that gains or loses a check id moves the
  // count or fails this test, and an id cannot be counted in a second layer.
  describe('semanticChecks is the distinct check ids the analyzers emit', () => {
    const root = join(__dirname, '../..');
    const analyzerDir = join(root, 'src/nanomind-core/analyzers');
    const analyzerFiles = readdirSync(analyzerDir).filter(f => f.endsWith('-analyzer.ts'));
    const emittedBy = (text: string): string[] =>
      [...text.matchAll(/checkId:\s*['"`]([A-Z][A-Z0-9-]*-\d+)['"`]/g)].map(m => m[1]);
    const emitted = [...new Set(analyzerFiles.flatMap(f => emittedBy(readFileSync(join(analyzerDir, f), 'utf8'))))].sort();

    it('reads all seven analyzers, and every checkId they set is a literal this census reads', () => {
      expect(analyzerFiles.length).toBe(7);
      for (const file of analyzerFiles) {
        const text = readFileSync(join(analyzerDir, file), 'utf8');
        const sites = [...text.matchAll(/\bcheckId:\s*(\S+)/g)].map(m => m[1]);
        // A type annotation (`checkId: string;`) declares the field; it sets no id.
        const set = sites.filter(v => !/^string\b/.test(v));
        expect(set.length, `${file} sets no check id`).toBeGreaterThan(0);
        expect(set.filter(v => !/^['"`][A-Z][A-Z0-9-]*-\d+['"`]/.test(v)), `${file} sets a check id that is not a literal`).toEqual([]);
      }
    });

    it('the semantic layer is exactly the emitted ids, and the count is their number', () => {
      expect(getCheckIdsByLayer('semantic').sort()).toEqual(emitted);
      expect(counts.semantic).toBe(emitted.length);
      expect(counts.semantic).toBe(29);
    });

    it('an emitted id is counted in no other layer', () => {
      const elsewhere = [...getCheckIdsByLayer('static'), ...getCheckIdsByLayer('structural')];
      expect(elsewhere.filter(id => emitted.includes(id))).toEqual([]);
      for (const id of ['UNICODE-STEGO-001', 'UNICODE-STEGO-004', 'UNICODE-STEGO-005']) {
        expect(emitted).toContain(id);
        expect(checkLayerOf(id)).toBe('semantic');
      }
      // The two the stego analyzer does not emit stay static.
      expect(checkLayerOf('UNICODE-STEGO-002')).toBe('static');
      expect(checkLayerOf('UNICODE-STEGO-003')).toBe('static');
    });

    it('the structural layer is exactly the SEM- inventory ids', () => {
      expect(getCheckIdsByLayer('structural').sort())
        .toEqual(getCountedCheckIds().filter(id => id.startsWith('SEM-')).sort());
    });

    it('check-metadata publishes those counts under semanticChecks and structuralChecks', () => {
      const cliSource = readFileSync(join(root, 'src/cli.ts'), 'utf8');
      expect(cliSource).toMatch(/semanticChecks: counts\.semantic,/);
      expect(cliSource).toMatch(/structuralChecks: counts\.structural,/);
      expect(cliSource).toMatch(/staticChecks: counts\.static,/);
    });
  });

  // #980: the OpenClaw guide and its USE-CASES.md row said 34 and
  // docs/SECURITY_CHECKS.md said 47, and no code defined either set. The set
  // is the check ids the scanner's `checkOpenclaw*` methods emit (the methods
  // the coverage ledger registers), read from their bodies and the helpers
  // they call; every one is an inventory key in a family those methods own.
  it('every OpenClaw count and table in the docs matches the ids the OpenClaw checks emit', () => {
    const root = join(__dirname, '../..');
    const scannerSource = readFileSync(join(root, 'src/hardening/scanner.ts'), 'utf8');
    // Imported helpers that emit findings for these methods, keyed by the call.
    const importedEmitters: Record<string, string> = {
      'validateCapabilities(': 'src/hardening/skill-capability-validator.ts',
    };
    const literalIds = (text: string): string[] =>
      [...text.matchAll(/checkId:\s*['"`]([A-Z][A-Z0-9-]*)['"`]/g)].map(m => m[1]);
    const methodBody = (name: string): string => {
      const start = scannerSource.search(new RegExp(`\\n  (?:private |public |protected )?(?:async )?${name}\\(`));
      expect(start, `scanner.ts defines ${name}`).toBeGreaterThan(-1);
      const end = scannerSource.indexOf('\n  }\n', start + 1);
      expect(end, `${name} has a closing brace`).toBeGreaterThan(start);
      return scannerSource.slice(start, end);
    };

    const methods = Object.keys(CHECK_METHOD_PREFIXES).filter(m => m.startsWith('checkOpenclaw'));
    expect(methods.length).toBeGreaterThan(0);
    const emitted = new Set<string>();
    const visited = new Set<string>();
    const pending = [...methods];
    while (pending.length > 0) {
      const name = pending.pop()!;
      if (visited.has(name)) continue;
      visited.add(name);
      const body = methodBody(name);
      literalIds(body).forEach(id => emitted.add(id));
      for (const m of body.matchAll(/this\.(\w+)\(/g)) {
        if (new RegExp(`\\n  (?:private |public |protected )?(?:async )?${m[1]}\\(`).test(scannerSource)) pending.push(m[1]);
      }
      for (const [call, file] of Object.entries(importedEmitters)) {
        if (body.includes(call)) literalIds(readFileSync(join(root, file), 'utf8')).forEach(id => emitted.add(id));
      }
    }

    const taxonomyIds = Object.keys(getTaxonomyMap());
    const checks = [...emitted].filter(id => taxonomyIds.includes(id)).sort();
    // What is left out is a status record (a read failure, a fix summary),
    // each declared excluded from the inventory, never an undeclared check.
    expect([...emitted].filter(id => !taxonomyIds.includes(id)).every(isDeclaredExcludedCheckId)).toBe(true);
    const families = new Set(methods.flatMap(m => CHECK_METHOD_PREFIXES[m]));
    const familyIds = taxonomyIds
      .filter(id => families.has(id.replace(/-\d+$/, '')) && /-\d+$/.test(id))
      .sort();
    expect(checks).toEqual(familyIds);

    const figure = (text: string, pattern: RegExp): number => {
      const m = pattern.exec(text);
      expect(m, `expected ${pattern} to match`).not.toBeNull();
      return Number(m![1]);
    };
    const checksDoc = readFileSync(join(root, 'docs/SECURITY_CHECKS.md'), 'utf8');
    const useCases = readFileSync(join(root, 'docs/USE-CASES.md'), 'utf8');
    const guide = readFileSync(join(root, 'docs/use-cases/openclaw-security.md'), 'utf8');
    expect(figure(checksDoc, /HackMyAgent includes (\d+) specialized security checks targeting OpenClaw/)).toBe(checks.length);
    expect(figure(useCases, /Run (\d+) OpenClaw-specific checks/)).toBe(checks.length);
    expect(figure(guide, /HMA includes (\d+) checks specifically for \[OpenClaw\]/)).toBe(checks.length);
    expect(figure(guide, /All (\d+) OpenClaw checks run automatically/)).toBe(checks.length);

    // The section's tables list exactly that set, so the number and the rows
    // under it cannot disagree either.
    const section = checksDoc.slice(
      checksDoc.indexOf('## OpenClaw Security Checks'),
      checksDoc.indexOf('### Auto-Fix Capabilities'),
    );
    const rows = [...section.matchAll(/^\| ([A-Z]+-\d+) \|/gm)].map(m => m[1]);
    expect(new Set(rows).size).toBe(rows.length);
    expect([...rows].sort()).toEqual(checks);
  });

  it('the scan display no longer hardcodes a static-check count (teeth)', () => {
    const cliSource = readFileSync(join(__dirname, '../../src/cli.ts'), 'utf8');
    // The pre-fix bug: `const HMA_STATIC_CHECK_COUNT = 209;`. Any hardcoded
    // static-count literal reintroduces the drift this suite exists to prevent.
    expect(cliSource).not.toMatch(/HMA_STATIC_CHECK_COUNT\s*=\s*\d+/);
    // And the display must derive from the single source.
    expect(cliSource).toMatch(/getCheckCounts\(\)\.static/);
  });
});
