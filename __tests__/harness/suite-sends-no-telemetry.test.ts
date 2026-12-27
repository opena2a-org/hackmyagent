/**
 * #963 — the test suite sends no usage telemetry to the Registry.
 *
 * Telemetry is on by default, so every spawn of the CLI in this suite sent a
 * usage event. A fresh HOME did not make each one a new install: the install
 * id is a hash of the machine identifier, so the spawns on one machine carried
 * one id. One file in this suite meant to point its runs at a discard port and
 * named a variable the SDK does not read, so every run of it posted to the
 * production endpoint.
 *
 * Three claims, held here for the whole suite rather than per file:
 *
 *   - a spawn that inherits the worker's environment sends no event, because
 *     the worker carries a test-runner marker and the CLI keeps usage
 *     telemetry off under one (src/telemetry/automation.ts); the cells without
 *     the marker and with OPENA2A_TELEMETRY=on show the instrument can see an
 *     event at all;
 *   - vitest.setup.ts points the worker's telemetry at a loopback address, so a
 *     test that turns telemetry back on still sends nothing off the machine;
 *   - a test that turns telemetry on in a spawn environment pins
 *     OPENA2A_TELEMETRY_URL to a loopback address in the same object, and no
 *     test names an OPENA2A_TELEMETRY_* variable nothing reads;
 *   - a test that spawns the CLI with an environment object that REPLACES the
 *     worker's (no spread) carries the test-runner marker forward or sets
 *     OPENA2A_TELEMETRY in that object. Without either, the CLI sees no marker
 *     and sends a usage event: one file did exactly that, naming a variable
 *     nothing reads in place of OPENA2A_TELEMETRY. The object is followed
 *     through a variable, and a marker counts only with a value the CLI reads
 *     as one (#999).
 *
 * One more, for what a spawn is handed: outside the files that measure the
 * usage event, which are listed by path, no test spawns the CLI with usage
 * telemetry turned on, whether by an OPENA2A_TELEMETRY value the CLI reads as
 * on or by taking the worker's marker out of the environment. The environment
 * is followed through a helper as well: what a call passes to a function that
 * spawns the CLI, and what a function returns for a spawn to use, in this file
 * or in a helper file it imports. A listed file, this one among them, still
 * pins the event to a loopback address.
 *
 * And one for the release and measurement scripts under scripts/, which run
 * outside this suite: each environment a script that runs the CLI builds for
 * a child sets OPENA2A_TELEMETRY=off itself, because a maintainer's shell
 * carries no marker to inherit.
 *
 * DO_NOT_TRACK is held here as well: a run with it set sends no usage event,
 * with or without a marker and whatever OPENA2A_TELEMETRY says. The pinned
 * `@opena2a/telemetry` does not read the variable, so the CLI's own gate does
 * (src/telemetry/automation.ts). vitest.setup.ts takes the variable out of
 * the worker's environment, so a cell that expects an event counts the same
 * from a shell that sets it; each cell below sets its own value.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { automationMarker, CI_MARKERS, TEST_RUNNER_MARKERS } from '../../src/telemetry/automation';

beforeAll(assertDistFresh);

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const DISCARD = 'http://127.0.0.1:9';
const LOOPBACK = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/;

/** The worker's environment with no telemetry choice of its own. */
function inherited(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.OPENA2A_TELEMETRY;
  delete env.DO_NOT_TRACK;
  return env;
}

/** The same environment with every CI and test-runner marker removed. */
function withoutMarkers(): NodeJS.ProcessEnv {
  const env = inherited();
  for (const name of [...CI_MARKERS, ...TEST_RUNNER_MARKERS, 'NODE_ENV']) delete env[name];
  return env;
}

interface Run { status: number | null; events: number; stderr: string }

function run(args: string[], base: NodeJS.ProcessEnv): Run {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    env: {
      ...base,
      HOME: tempDir('hma-963-home-'),
      XDG_CONFIG_HOME: tempDir('hma-963-xdg-'),
      NO_COLOR: '1',
      OPENA2A_TELEMETRY_DEBUG: 'print',
      OPENA2A_TELEMETRY_URL: DISCARD,
    },
  });
  const stderr = r.stderr ?? '';
  return { status: r.status, events: (stderr.match(/\[opena2a:telemetry\]/g) ?? []).length, stderr };
}

function project(): string {
  const dir = tempDir('hma-963-proj-');
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  return dir;
}

describe('a spawn that inherits the suite environment sends no usage event (#963)', { timeout: 300_000 }, () => {
  it('the worker carries a test-runner marker', () => {
    expect(automationMarker(process.env), 'vitest no longer marks its workers').toBeDefined();
  });

  it('RED-ON-BASE: secure sends no event', () => {
    const r = run(['secure', project()], inherited());
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(0);
  });

  it('RED-ON-BASE: --version says Telemetry: off', () => {
    const r = run(['--version'], inherited());
    expect(r.stderr).toMatch(/Telemetry: off/);
  });

  it('without the markers the same run sends one event (the instrument works)', () => {
    const r = run(['secure', project()], withoutMarkers());
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(1);
    expect(run(['--version'], withoutMarkers()).stderr).toMatch(/Telemetry: on/);
  });

  it('OPENA2A_TELEMETRY=on turns it back on under the marker', () => {
    const r = run(['secure', project()], { ...inherited(), OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD });
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(1);
  });
});

describe('a run with DO_NOT_TRACK set sends no usage event, whatever OPENA2A_TELEMETRY says', { timeout: 300_000 }, () => {
  const SENTENCE = 'DO_NOT_TRACK is set, so usage telemetry is off; unset it to turn telemetry on';

  it('RED-ON-BASE: DO_NOT_TRACK=1 with no marker: secure sends no event', () => {
    const r = run(['secure', project()], { ...withoutMarkers(), DO_NOT_TRACK: '1' });
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(0);
  });

  it('RED-ON-BASE: DO_NOT_TRACK=1 with OPENA2A_TELEMETRY=on and no marker: secure sends no event', () => {
    const r = run(['secure', project()], {
      ...withoutMarkers(), DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD,
    });
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(0);
  });

  it('DO_NOT_TRACK=0 with no marker: the same run sends one event (the control)', () => {
    const r = run(['secure', project()], { ...withoutMarkers(), DO_NOT_TRACK: '0' });
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(1);
  });

  it('RED-ON-BASE: DO_NOT_TRACK=1 with OPENA2A_TELEMETRY=on under the marker: secure sends no event', () => {
    const r = run(['secure', project()], {
      ...inherited(), DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD,
    });
    expect(r.status, r.stderr).toBe(0);
    expect(r.events).toBe(0);
  });

  it('RED-ON-BASE: --version says Telemetry: off and names DO_NOT_TRACK, with and without OPENA2A_TELEMETRY=on', () => {
    const plain = run(['--version'], { ...withoutMarkers(), DO_NOT_TRACK: '1' });
    expect(plain.status, plain.stderr).toBe(0);
    expect(plain.stderr).toContain(`Telemetry: off (${SENTENCE}`);
    // The switch that turns a marked run back on does nothing here, so the
    // line does not offer it.
    expect(plain.stderr).not.toContain('OPENA2A_TELEMETRY=on');

    const optedIn = run(['--version'], {
      ...withoutMarkers(), DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD,
    });
    expect(optedIn.stderr).toContain(`Telemetry: off (${SENTENCE}`);
    expect(optedIn.stderr).not.toContain('OPENA2A_TELEMETRY=on');

    expect(run(['--version'], { ...withoutMarkers(), DO_NOT_TRACK: '0' }).stderr).toMatch(/Telemetry: on/);
  });

  it('RED-ON-BASE: `telemetry status` prints state off and the same sentence', () => {
    const r = spawnSync(process.execPath, [CLI, 'telemetry', 'status'], {
      encoding: 'utf8',
      timeout: 120_000,
      env: {
        ...withoutMarkers(),
        DO_NOT_TRACK: '1',
        HOME: tempDir('hma-dnt-home-'),
        XDG_CONFIG_HOME: tempDir('hma-dnt-xdg-'),
        NO_COLOR: '1',
        OPENA2A_TELEMETRY_URL: DISCARD,
      },
    });
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/state:\s+off/);
    expect(r.stdout).toContain(`why off:     ${SENTENCE}`);
    // The line that offers `telemetry on` and OPENA2A_TELEMETRY=on is left
    // out: neither turns telemetry on while the variable is set.
    expect(r.stdout).not.toContain('toggle:');
    expect(r.stdout).not.toContain('OPENA2A_TELEMETRY=on');
  });
});

describe('vitest.setup.ts points telemetry at a loopback address (#963)', () => {
  it('the worker reaches no telemetry endpoint off this machine', () => {
    expect(process.env.OPENA2A_TELEMETRY_URL ?? '').toMatch(LOOPBACK);
  });

  it('the worker carries no DO_NOT_TRACK from the shell that started the suite', () => {
    expect(process.env.DO_NOT_TRACK).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Static half: what each test file puts in a spawn environment.
// ---------------------------------------------------------------------------

/** The OPENA2A_TELEMETRY_* variables something reads: the usage SDK and ARP. */
const READ_NAMES = new Set(['OPENA2A_TELEMETRY_URL', 'OPENA2A_TELEMETRY_DEBUG', 'OPENA2A_TELEMETRY_OPTOUT']);
const OPT_IN = new Set(['on', '1', 'true', 'yes']);
/** A child_process call whose `env` option, given without a spread, replaces the worker's environment. */
const SPAWN_CALL = /(?:^|\.)(?:spawn|spawnSync|execFile|execFileSync|fork)$/;
/**
 * `exec` and `execSync` take the whole command as one string. Only the bare
 * names and a child_process namespace are read: `RE.exec(text)` is a regular
 * expression, not a spawn.
 */
const EXEC_CALL = /^(?:(?:cp|childProcess|child_process)\.)?(?:exec|execSync)$/;
/**
 * Names a test gives the built CLI in a spawn's command or argument list (#999:
 * only `CLI` and `BUILT_CLI` were read, so `CLI_PATH` and `bin` were not).
 * Any other name counts when its declaration in the file names the CLI's entry
 * file, and so does a string that names it.
 */
const CLI_NAME = /^(?:(?:[A-Z]+_)*CLI(?:_[A-Z]+)*|cli(?:Path|Js|Entry|File)?|bin(?:Path)?|BIN(?:_PATH)?|[A-Z]+_BIN)$/;
const CLI_FILE = /\bcli\.[cm]?[jt]s\b/;
/** A property that keeps a replaced environment from sending: a marker the CLI reads, or its own telemetry choice. */
const KEEPS_OFF = new Set([...CI_MARKERS, ...TEST_RUNNER_MARKERS, 'NODE_ENV', 'OPENA2A_TELEMETRY']);
/** `OPENA2A_TELEMETRY` values the SDK reads as off. */
const OPT_OUT = new Set(['off', '0', 'false', 'no']);
/** Arguments after which the CLI exits before any command arms telemetry: a `--version` run sends no event. */
const VERSION_ONLY = new Set(['-V', '-v', '--version']);

/** Every test source: `__tests__/**` and `src/**\/*.test.ts`, as vitest includes them. */
function testSources(): string[] {
  const out: string[] = [];
  const walk = (dir: string, keep: (f: string) => boolean): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full, keep);
      else if (keep(full)) out.push(full);
    }
  };
  walk(path.join(REPO_ROOT, '__tests__'), (f) => f.endsWith('.ts'));
  walk(path.join(REPO_ROOT, 'src'), (f) => f.endsWith('.test.ts'));
  return out;
}

function keyName(name: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name)) return name.text;
  return undefined;
}

interface Finding { file: string; line: number; problem: string }

function unwrap(expr: ts.Expression): ts.Expression {
  let e = expr;
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e)
    || ts.isNonNullExpression(e) || ts.isTypeAssertionExpression(e)) e = e.expression;
  return e;
}

/** The initializer of the variable `name` declared in a block enclosing `from`, or undefined. */
function declaredValue(name: string, from: ts.Node): ts.Expression | undefined {
  for (let scope: ts.Node | undefined = from.parent; scope; scope = scope.parent) {
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isModuleBlock(scope)
      && !ts.isCaseClause(scope) && !ts.isDefaultClause(scope)) continue;
    for (const st of scope.statements) {
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === name) return d.initializer && unwrap(d.initializer);
      }
    }
  }
  return undefined;
}

/** An object literal, given inline or as a variable declared around `from`. */
function objectAt(expr: ts.Expression, from: ts.Node): ts.ObjectLiteralExpression | undefined {
  const e = unwrap(expr);
  const value = ts.isIdentifier(e) ? declaredValue(e.text, from) : e;
  return value && ts.isObjectLiteralExpression(value) ? value : undefined;
}

/** What an `env` option sets: whether it carries the worker's environment, and each property's value expression. */
interface EnvShape { inherits: boolean; values: Map<string, ts.Expression | undefined> }

/**
 * The environment a spawn is handed, or undefined when this file does not say
 * (a parameter, a helper's return value). An `env` given as a variable is
 * followed to its declaration (#999: only an inline object literal was read),
 * a spread of another literal is merged in, and a property assigned to the
 * variable later (`env.CI = 'true'`) counts. A spread of anything else, such
 * as `process.env`, carries the worker's environment and its marker.
 */
function envShape(expr: ts.Expression, from: ts.Node, depth = 0): EnvShape | undefined {
  const e = unwrap(expr);
  const obj = objectAt(e, from);
  if (!obj || depth > 3) return undefined;
  const shape: EnvShape = { inherits: false, values: new Map() };
  for (const p of obj.properties) {
    if (ts.isSpreadAssignment(p)) {
      const inner = envShape(p.expression, from, depth + 1);
      if (!inner) shape.inherits = true;
      else {
        shape.inherits ||= inner.inherits;
        for (const [k, v] of inner.values) shape.values.set(k, v);
      }
    } else if (ts.isPropertyAssignment(p)) {
      const k = keyName(p.name);
      if (k) shape.values.set(k, p.initializer);
    } else if (ts.isShorthandPropertyAssignment(p)) {
      shape.values.set(p.name.text, undefined);
    }
  }
  if (ts.isIdentifier(e)) {
    const variable = e.text;
    const assigned = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = node.left;
        if (ts.isPropertyAccessExpression(left) && ts.isIdentifier(left.expression) && left.expression.text === variable) {
          shape.values.set(left.name.text, node.right);
        } else if (ts.isElementAccessExpression(left) && ts.isIdentifier(left.expression)
          && left.expression.text === variable && ts.isStringLiteralLike(left.argumentExpression)) {
          shape.values.set(left.argumentExpression.text, node.right);
        }
      }
      ts.forEachChild(node, assigned);
    };
    assigned(from.getSourceFile());
  }
  return shape;
}

/** Whether `args` name the built CLI: by a name tests give it, by a declaration naming its entry file, or in a string. */
function namesCli(args: readonly ts.Expression[], from: ts.Node): boolean {
  let hit = false;
  const visit = (n: ts.Node): void => {
    if (hit) return;
    if (ts.isIdentifier(n)) {
      const value = CLI_NAME.test(n.text) ? undefined : declaredValue(n.text, from);
      if (CLI_NAME.test(n.text) || (value && CLI_FILE.test(value.getText()))) hit = true;
    } else if ((ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n))
      && CLI_FILE.test(n.text)) {
      hit = true;
    }
    ts.forEachChild(n, visit);
  };
  args.forEach(visit);
  return hit;
}

/** `[CLI, '--version']`: a run that exits before any command arms telemetry. */
function versionOnly(args: ts.Expression | undefined, from: ts.Node): boolean {
  if (!args || !ts.isArrayLiteralExpression(args)) return false;
  const rest = args.elements.filter((el) => !namesCli([el], from));
  return rest.length > 0 && rest.every((el) => ts.isStringLiteralLike(el) && VERSION_ONLY.has(el.text));
}

function scan(file: string): Finding[] {
  const text = readFileSync(file, 'utf8');
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const rel = path.relative(REPO_ROOT, file);
  const constants = new Map<string, string>();
  const objects: ts.ObjectLiteralExpression[] = [];
  const findings: Finding[] = [];
  const at = (node: ts.Node) => sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;

  const collectConstants = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer
      && ts.isStringLiteralLike(node.initializer)) {
      constants.set(node.name.text, node.initializer.text);
    }
    ts.forEachChild(node, collectConstants);
  };
  collectConstants(sf);

  const valueOf = (expr: ts.Expression): string | undefined => {
    if (ts.isStringLiteralLike(expr)) return expr.text;
    if (ts.isIdentifier(expr)) return constants.get(expr.text);
    return undefined;
  };

  /**
   * Whether one property of a replaced environment keeps the run from
   * sending. A value this file does not spell out is taken at its word; a
   * spelled-out one is read the way the CLI reads it (#999: `CI: ''`,
   * `CI: 'false'` and `VITEST: '0'` counted as markers, and the CLI reads none
   * of them as one).
   */
  const keepsOff = (name: string, expr: ts.Expression | undefined): boolean => {
    if (!KEEPS_OFF.has(name)) return false;
    const value = expr && valueOf(unwrap(expr));
    if (value === undefined) return true;
    if (name === 'OPENA2A_TELEMETRY') {
      const choice = value.trim().toLowerCase();
      return OPT_OUT.has(choice) || OPT_IN.has(choice);
    }
    return automationMarker({ [name]: value }) !== undefined;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) objects.push(node);
    let named: string | undefined;
    if (ts.isPropertyAssignment(node)) named = keyName(node.name);
    else if (ts.isPropertyAccessExpression(node)) named = node.name.text;
    if (named?.startsWith('OPENA2A_TELEMETRY_') && !READ_NAMES.has(named)) {
      findings.push({ file: rel, line: at(node), problem: `${named} is read by nothing` });
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText();
      const isSpawn = SPAWN_CALL.test(callee);
      const isExec = !isSpawn && EXEC_CALL.test(callee);
      if ((isSpawn || isExec) && namesCli(node.arguments.slice(0, isExec ? 1 : 2), node)
        && !(isSpawn && versionOnly(node.arguments[1], node))) {
        const options = node.arguments.slice(1).map((a) => objectAt(a, node)).find((o) => o !== undefined);
        const env = options?.properties.find((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))
          && keyName(p.name) === 'env');
        const given = env && (ts.isPropertyAssignment(env) ? env.initializer : env.name);
        const shape = given && envShape(given, node);
        if (given && shape && !shape.inherits && ![...shape.values].some(([k, v]) => keepsOff(k, v))) {
          findings.push({
            file: rel,
            line: at(given),
            problem: 'spawns the CLI with an environment that replaces the worker\'s and carries no CI or test-runner marker and no OPENA2A_TELEMETRY choice, so the run sends a usage event',
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  for (const obj of objects) {
    const props = new Map<string, ts.Expression>();
    for (const p of obj.properties) {
      if (ts.isPropertyAssignment(p)) {
        const k = keyName(p.name);
        if (k) props.set(k, p.initializer);
      }
    }
    const telemetry = props.get('OPENA2A_TELEMETRY');
    const value = telemetry && valueOf(telemetry);
    if (!value || !OPT_IN.has(value.trim().toLowerCase())) continue;
    const url = props.get('OPENA2A_TELEMETRY_URL');
    const target = url && valueOf(url);
    if (!target || !LOOPBACK.test(target)) {
      findings.push({
        file: rel,
        line: at(obj),
        problem: 'turns usage telemetry on without OPENA2A_TELEMETRY_URL set to a loopback address in the same object',
      });
    }
  }
  return findings;
}

describe('a test that turns telemetry on keeps it on this machine (#963)', () => {
  it('pins OPENA2A_TELEMETRY_URL to loopback beside every OPENA2A_TELEMETRY=on, names only variables something reads, and hands no CLI spawn a replaced environment without a marker or OPENA2A_TELEMETRY', () => {
    const findings = testSources().flatMap(scan);
    expect(findings.map((f) => `${f.file}:${f.line} ${f.problem}`)).toEqual([]);
  });

  it('the scan sees all three problems (non-vacuity)', () => {
    const dir = tempDir('hma-963-scan-');
    const bad = path.join(dir, 'bad.test.ts');
    const unread = ['OPENA2A', 'TELEMETRY', 'ENDPOINT'].join('_');
    writeFileSync(bad, [
      "const DEAD = 'http://127.0.0.1:9';",
      "const remote = { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: 'https://api.example.test/event' };",
      "const missing = { OPENA2A_TELEMETRY: 'on' };",
      `const misnamed = { OPENA2A_TELEMETRY: 'on', ${unread}: DEAD };`,
      "const ok = { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD };",
      "const off = { OPENA2A_TELEMETRY: 'off' };",
      // Line 7: the CLI, an environment that replaces the worker's, no marker
      // and no telemetry choice: the shape that posted to production.
      "spawnSync(process.execPath, [CLI, 'check', 'left-pad', '--json'], { env: { PATH: '', HOME: '', HMA_TELEMETRY: '0' } });",
      // Not problems: the CLI with the environment inherited, with its own
      // telemetry choice, or with a marker carried forward; and a plain
      // `node -e` child, which runs no CLI.
      "spawn(process.execPath, [CLI, 'secure', '.'], { env: { ...process.env, HOME: '' } });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', OPENA2A_TELEMETRY: 'off' } });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: 'true' } });",
      "spawnSync(process.execPath, ['-e', 'fetch(url)'], { env: { PATH: '', HOME: '' } });",
      '',
    ].join('\n'));
    const problems = scan(bad).map((f) => `${f.line} ${f.problem}`).sort();
    expect(problems).toEqual([
      expect.stringMatching(/^2 turns usage telemetry on/),
      expect.stringMatching(/^3 turns usage telemetry on/),
      expect.stringMatching(new RegExp(`^4 ${unread} is read by nothing`)),
      expect.stringMatching(/^4 turns usage telemetry on/),
      expect.stringMatching(/^7 spawns the CLI with an environment that replaces/),
    ]);
  });

  // #999 — each shape on lines 2-11 passed the scan before: an env given as a
  // variable, a marker spelled with a value the CLI does not read as one, a
  // CLI named CLI_PATH, bin or by its file, and execSync.
  it('the scan follows an env variable, reads marker values, and knows the other names of the CLI (non-vacuity)', () => {
    const dir = tempDir('hma-999-scan-');
    const bad = path.join(dir, 'bad.test.ts');
    // Assembled so this file does not read the CI variable itself, which
    // no-ci-short-circuit-in-tests.test.ts refuses anywhere under __tests__/.
    const ciRead = ['process', 'env', 'CI'].join('.');
    writeFileSync(bad, [
      "const replaced = { PATH: '', HOME: '' };",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: replaced });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: '' } });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: 'false', VITEST: '0' } });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', OPENA2A_TELEMETRY: '' } });",
      "execFileSync(process.execPath, [CLI_PATH, 'secure', '.'], { env: { PATH: '' } });",
      "execFileSync(bin, ['secure', '.'], { env: { PATH: '' } });",
      'execSync(`node ${CLI} secure .`, { env: { PATH: \'\' } });',
      "const ENTRY = path.join(ROOT, 'dist', 'cli.js');",
      "spawnSync(process.execPath, [ENTRY, 'secure', '.'], { env: { PATH: '' } });",
      "function run() { const env = { PATH: '' }; return spawnSync(process.execPath, [CLI, 'secure'], { env }); }",
      // Not problems: a marker assigned after the declaration or spread in
      // from another literal, a `--version` run (it exits before any command
      // arms telemetry), NODE_ENV=test, a value this file does not spell out,
      // a regular expression's exec, and the worker's environment spread in.
      "const marked = { PATH: '' }; marked.CI = 'true';",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: marked });",
      "const base = { PATH: '', VITEST: 'true' };",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { ...base, HOME: '' } });",
      "spawnSync(process.execPath, [CLI, '-V'], { env: { PATH: '' } });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', NODE_ENV: 'test' } });",
      `spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: ${ciRead} } });`,
      'const m = /x/.exec(cliOutput);',
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { ...process.env, CI: '' } });",
      '',
    ].join('\n'));
    const found = scan(bad);
    expect(found.every((f) => /^spawns the CLI with an environment that replaces/.test(f.problem))).toBe(true);
    expect(found.map((f) => f.line).sort((a, b) => a - b)).toEqual([2, 3, 4, 5, 6, 7, 8, 10, 11]);
  });
});

// ---------------------------------------------------------------------------
// A spawn with usage telemetry turned on (#963).
// ---------------------------------------------------------------------------

/**
 * The files that measure the usage event itself: whether one is built, how
 * many, and what `--help` and `--version` say when telemetry is on. Their
 * spawns turn usage telemetry on, and each pins OPENA2A_TELEMETRY_URL to a
 * loopback address in the same environment. A spawn of the CLI with usage
 * telemetry on in any other test file fails this suite.
 *
 * This file is one of them: the first block above runs the CLI without the
 * markers, and with OPENA2A_TELEMETRY=on, to show the instrument can see an
 * event at all. Each of those runs goes through `run`, which pins
 * OPENA2A_TELEMETRY_URL to the discard port after whatever the caller passed.
 */
const MEASURES_THE_EVENT: readonly string[] = [
  '__tests__/cli/exit-event-emission.test.ts',
  '__tests__/cli/telemetry-disclosure-not-anonymous.test.ts',
  '__tests__/cli/telemetry-on-findings.test.ts',
  '__tests__/cli/version-stream-split.test.ts',
  '__tests__/harness/suite-sends-no-telemetry.test.ts',
];

const TURNED_ON = 'spawns the CLI with usage telemetry turned on';
const NOT_LOCAL = `${TURNED_ON}, and does not pin OPENA2A_TELEMETRY_URL to a loopback address in the same environment`;
const WORKER_ON = 'turns usage telemetry on in the worker\'s own environment, which every later spawn inherits';
/** The marker every worker of this suite carries. NODE_ENV=test is set only where the caller's shell leaves NODE_ENV unset. */
const WORKER_MARKER = 'VITEST';

/** The NAME in `owner.NAME` or `owner['NAME']`, or undefined. */
function memberOf(node: ts.Node, owner: string): string | undefined {
  if (ts.isPropertyAccessExpression(node) && node.expression.getText() === owner) return node.name.text;
  if (ts.isElementAccessExpression(node) && node.expression.getText() === owner
    && ts.isStringLiteralLike(node.argumentExpression)) return node.argumentExpression.text;
  return undefined;
}

/**
 * One call of a helper: the function it reaches, and what each of the
 * function's parameters stands for at that call. A parameter the caller does
 * not spell out stands for undefined.
 */
interface Call { fn: ts.Node; args: Map<string, Read | undefined> }

/** An expression, and the call it is read under when it stands in a helper's body. */
interface Read { expr: ts.Expression; call?: Call }

type Helper = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression;

const PARSED = new Map<string, ts.SourceFile | undefined>();

/** The parsed source of `file`, or undefined when it cannot be read. One tree for each file, so a node stands for one place. */
function parsed(file: string): ts.SourceFile | undefined {
  if (!PARSED.has(file)) {
    let text: string | undefined;
    try { text = readFileSync(file, 'utf8'); } catch { text = undefined; }
    PARSED.set(file, text === undefined ? undefined : ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true));
  }
  return PARSED.get(file);
}

function statementsOf(scope: ts.Node): readonly ts.Statement[] {
  return ts.isBlock(scope) || ts.isSourceFile(scope) || ts.isModuleBlock(scope)
    || ts.isCaseClause(scope) || ts.isDefaultClause(scope) ? scope.statements : [];
}

/** The names a parameter declares: its own, or those of the object pattern it is taken apart by. */
function parameterNames(p: ts.ParameterDeclaration): string[] {
  if (ts.isIdentifier(p.name)) return [p.name.text];
  return p.name.elements.flatMap((el) => (ts.isBindingElement(el) && ts.isIdentifier(el.name) ? [el.name.text] : []));
}

/**
 * What the name `id` stands for where it is written, and the scope that
 * declares it: a variable's initializer, or, for a parameter of the helper
 * `call` reaches, the argument that call gives it. A parameter of any other
 * function stands for nothing this file spells out.
 */
function declared(id: ts.Identifier, call?: Call): { read?: Read; scope: ts.Node } {
  for (let scope: ts.Node | undefined = id.parent; scope; scope = scope.parent) {
    if (ts.isFunctionLike(scope) && scope.parameters.some((p) => parameterNames(p).includes(id.text))) {
      return { read: call && scope === call.fn ? call.args.get(id.text) : undefined, scope };
    }
    for (const st of statementsOf(scope)) {
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === id.text) {
          return { read: d.initializer && { expr: d.initializer, call }, scope };
        }
      }
    }
  }
  return { scope: id.getSourceFile() };
}

/** The object literal `read` stands for, followed through variables, parameters and properties. */
function literalOf(read: Read, depth = 0): { obj: ts.ObjectLiteralExpression; call?: Call } | undefined {
  const e = unwrap(read.expr);
  if (ts.isObjectLiteralExpression(e)) return { obj: e, call: read.call };
  if (depth > 8) return undefined;
  const next = ts.isIdentifier(e) ? declared(e, read.call).read
    : ts.isPropertyAccessExpression(e) ? propertyOf({ expr: e.expression, call: read.call }, e.name.text, depth + 1)
      : undefined;
  return next && literalOf(next, depth + 1);
}

/** What the property `key` of the object `owner` stands for: the last one the literal gives, its own or spread in. */
function propertyOf(owner: Read, key: string, depth = 0): Read | undefined {
  const literal = literalOf(owner, depth);
  if (!literal || depth > 8) return undefined;
  for (const p of [...literal.obj.properties].reverse()) {
    if (ts.isPropertyAssignment(p) && keyName(p.name) === key) return { expr: p.initializer, call: literal.call };
    if (ts.isShorthandPropertyAssignment(p) && p.name.text === key) return { expr: p.name, call: literal.call };
    if (ts.isSpreadAssignment(p)) {
      const inner = propertyOf({ expr: p.expression, call: literal.call }, key, depth + 1);
      if (inner) return inner;
    }
  }
  return undefined;
}

/** The function declared as `name` at the top of `sf`, or re-exported there from a file beside it. */
function declaredFunction(sf: ts.SourceFile, name: string, depth = 0): Helper | undefined {
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name?.text === name && st.body) return st;
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        const value = ts.isIdentifier(d.name) && d.name.text === name && d.initializer ? unwrap(d.initializer) : undefined;
        if (value && (ts.isArrowFunction(value) || ts.isFunctionExpression(value))) return value;
      }
    }
    if (ts.isExportDeclaration(st) && st.moduleSpecifier && ts.isStringLiteral(st.moduleSpecifier) && depth < 3
      && st.exportClause && ts.isNamedExports(st.exportClause)) {
      const el = st.exportClause.elements.find((x) => x.name.text === name);
      const target = el && moduleSource(sf, st.moduleSpecifier.text);
      if (el && target) return declaredFunction(target, (el.propertyName ?? el.name).text, depth + 1);
    }
  }
  return undefined;
}

/** The source a relative import of `sf` names, or undefined for a package. */
function moduleSource(sf: ts.SourceFile, specifier: string): ts.SourceFile | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const base = path.resolve(path.dirname(sf.fileName), specifier);
  for (const candidate of [`${base}.ts`, path.join(base, 'index.ts'), base.replace(/\.[cm]?js$/, '.ts'), base]) {
    const target = parsed(candidate);
    if (target) return target;
  }
  return undefined;
}

/**
 * The function a call's callee names: one declared in a scope around the
 * call, or one this file imports by name from a file beside it, which is how
 * a test reaches a helper under `__tests__/helpers/`.
 */
function helperOf(node: ts.CallExpression): Helper | undefined {
  const callee = unwrap(node.expression);
  if (!ts.isIdentifier(callee)) return undefined;
  for (let scope: ts.Node | undefined = node.parent; scope; scope = scope.parent) {
    for (const st of statementsOf(scope)) {
      if (ts.isFunctionDeclaration(st) && st.name?.text === callee.text && st.body) return st;
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name) || d.name.text !== callee.text) continue;
        const value = d.initializer && unwrap(d.initializer);
        return value && (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) ? value : undefined;
      }
    }
  }
  const sf = node.getSourceFile();
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const bindings = st.importClause?.namedBindings;
    const el = bindings && ts.isNamedImports(bindings) ? bindings.elements.find((x) => x.name.text === callee.text) : undefined;
    const target = el && moduleSource(sf, st.moduleSpecifier.text);
    if (el && target) return declaredFunction(target, (el.propertyName ?? el.name).text);
  }
  return undefined;
}

/**
 * What each parameter of `fn` stands for at one call: the argument written
 * there, the parameter's default where the call gives none, and for a
 * parameter taken apart by an object pattern, the property of that name.
 * `caller` is the call the arguments themselves are read under.
 */
function bind(fn: Helper, given: readonly ts.Expression[], caller?: Call): Call {
  const call: Call = { fn, args: new Map() };
  const spreadAt = given.findIndex((a) => ts.isSpreadElement(a));
  fn.parameters.forEach((p, i) => {
    const known = !p.dotDotDotToken && (spreadAt < 0 || i < spreadAt);
    const read: Read | undefined = !known ? undefined
      : i < given.length ? { expr: given[i], call: caller }
        : p.initializer && { expr: p.initializer, call };
    if (ts.isIdentifier(p.name)) {
      call.args.set(p.name.text, read);
      return;
    }
    for (const el of p.name.elements) {
      if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
      const key = el.propertyName ? keyName(el.propertyName) : el.name.text;
      const value = read && key && !el.dotDotDotToken ? propertyOf(read, key) : undefined;
      call.args.set(el.name.text, value ?? (read && el.initializer ? { expr: el.initializer, call } : undefined));
    }
  });
  return call;
}

/** Each expression `fn` returns, not counting those of a function written inside it. */
function returnsOf(fn: Helper): ts.Expression[] {
  if (!fn.body) return [];
  if (!ts.isBlock(fn.body)) return [fn.body];
  const out: ts.Expression[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionLike(node)) return;
    if (ts.isReturnStatement(node) && node.expression) out.push(node.expression);
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(fn.body, visit);
  return out;
}

/**
 * The strings `read` may be: a literal, a constant declared around it, either
 * arm of a conditional, or what the argument of a helper's call is. Undefined
 * stands for a value no file spells out, such as a parameter of a test's own
 * callback.
 */
function spelled(read: Read, depth = 0): (string | undefined)[] {
  const e = unwrap(read.expr);
  if (depth > 8) return [undefined];
  if (ts.isConditionalExpression(e)) {
    return [...spelled({ expr: e.whenTrue, call: read.call }, depth + 1), ...spelled({ expr: e.whenFalse, call: read.call }, depth + 1)];
  }
  const next = ts.isIdentifier(e) ? declared(e, read.call).read
    : ts.isPropertyAccessExpression(e) ? propertyOf({ expr: e.expression, call: read.call }, e.name.text)
      : undefined;
  if (next) return spelled(next, depth + 1);
  return [ts.isStringLiteralLike(e) ? e.text : undefined];
}

/**
 * What a spawn's `env` is made of: the variables it is built from, each with
 * the scope that declares it, and every value each name may end with. A later
 * property of an object literal replaces what a spread or an earlier property
 * gave, as it does when the object is built. An assignment to the variable
 * (`env.NAME = value`) is added to the values instead, wherever it stands in
 * the variable's scope, because it may sit under a condition; so is what
 * either arm of a conditional, or either side of `??` or `||`, gives.
 *
 * The environment is followed where it leaves the spawn's own function: a
 * parameter of a helper stands for the argument of the call it is read under,
 * a property of one (`opts.env`) for that property of the argument, and a call
 * (`env: cleaned()`, `...cleaned()`) for what the called function returns.
 */
interface Built { variables: { name: string; scope: ts.Node }[]; values: Map<string, Read[]> }

function built(read: Read, out: Built = { variables: [], values: new Map() }, depth = 0, either = false): Built {
  const e = unwrap(read.expr);
  const call = read.call;
  if (depth > 12) return out;
  const put = (name: string, value: Read, add: boolean): void => {
    out.values.set(name, add ? [...(out.values.get(name) ?? []), value] : [value]);
  };
  if (ts.isObjectLiteralExpression(e)) {
    for (const p of e.properties) {
      if (ts.isSpreadAssignment(p)) {
        built({ expr: p.expression, call }, out, depth + 1, either);
      } else if (ts.isPropertyAssignment(p)) {
        const k = keyName(p.name);
        if (k) put(k, { expr: p.initializer, call }, either);
      } else if (ts.isShorthandPropertyAssignment(p)) {
        put(p.name.text, { expr: p.name, call }, either);
      }
    }
  } else if (ts.isConditionalExpression(e)) {
    built({ expr: e.whenTrue, call }, out, depth + 1, true);
    built({ expr: e.whenFalse, call }, out, depth + 1, true);
  } else if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
    || e.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
    built({ expr: e.left, call }, out, depth + 1, true);
    built({ expr: e.right, call }, out, depth + 1, true);
  } else if (ts.isIdentifier(e)) {
    const variable = e.text;
    const { read: value, scope } = declared(e, call);
    out.variables.push({ name: variable, scope });
    if (value) built(value, out, depth + 1, either);
    const assigned = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const name = memberOf(node.left, variable);
        if (name) put(name, { expr: node.right, call }, true);
      }
      ts.forEachChild(node, assigned);
    };
    assigned(scope);
  } else if (ts.isPropertyAccessExpression(e)) {
    const value = propertyOf({ expr: e.expression, call }, e.name.text);
    if (value) built(value, out, depth + 1, either);
  } else if (ts.isCallExpression(e)) {
    const fn = helperOf(e);
    const returns = fn ? returnsOf(fn) : [];
    const inner = fn && bind(fn, e.arguments, call);
    for (const r of returns) built({ expr: r, call: inner }, out, depth + 1, either || returns.length > 1);
  }
  return out;
}

/**
 * Whether `scope` takes the worker's marker out of `owner`: `delete
 * owner.VITEST`, or `delete owner[name]` inside a `for...of` that names the
 * marker or the list of test-runner markers.
 */
function removesWorkerMarker(scope: ts.Node, owner: string): boolean {
  const named = new RegExp(`\\bTEST_RUNNER_MARKERS\\b|(['"\`])${WORKER_MARKER}\\1`);
  let hit = false;
  const visit = (node: ts.Node): void => {
    if (ts.isDeleteExpression(node)) {
      const target = unwrap(node.expression);
      if (memberOf(target, owner) === WORKER_MARKER) hit = true;
      if (ts.isElementAccessExpression(target) && target.expression.getText() === owner) {
        for (let p: ts.Node | undefined = node.parent; p; p = p.parent) {
          if (ts.isForOfStatement(p) && named.test(p.getText())) hit = true;
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(scope);
  return hit;
}

/** Whether a call is a spawn of the CLI. */
function spawnsCli(node: ts.CallExpression): boolean {
  const callee = node.expression.getText();
  const isSpawn = SPAWN_CALL.test(callee);
  const isExec = !isSpawn && EXEC_CALL.test(callee);
  return (isSpawn || isExec) && namesCli(node.arguments.slice(0, isExec ? 1 : 2), node);
}

/** The `env` option a spawn is handed, in an options object written at the spawn, held in a variable, or passed to the helper `call` reaches. */
function handedEnv(node: ts.CallExpression, call?: Call): Read | undefined {
  for (const a of node.arguments.slice(1)) {
    const env = propertyOf({ expr: a, call }, 'env');
    if (env) return env;
  }
  return undefined;
}

const REACHES = new WeakMap<ts.Node, boolean>();

/** Whether a call of `fn` reaches a spawn of the CLI, in its own body or through a helper it calls. */
function reachesCliSpawn(fn: Helper, depth = 0): boolean {
  const known = REACHES.get(fn);
  if (known !== undefined) return known;
  if (depth > 4) return false;
  REACHES.set(fn, false);
  let hit = false;
  const visit = (node: ts.Node): void => {
    if (hit) return;
    if (ts.isCallExpression(node)) {
      const helper = spawnsCli(node) ? undefined : helperOf(node);
      if (spawnsCli(node) || (helper && helper !== fn && reachesCliSpawn(helper, depth + 1))) hit = true;
    }
    ts.forEachChild(node, visit);
  };
  if (fn.body) visit(fn.body);
  REACHES.set(fn, hit);
  return hit;
}

/**
 * Each place a test source turns usage telemetry on for the CLI.
 *
 * A spawn of the CLI is one when the `env` it is handed, followed as `built`
 * follows it, either gives OPENA2A_TELEMETRY a value the CLI reads as on, or
 * loses the worker's marker (removed, or given a value the CLI does not read
 * as a marker) without OPENA2A_TELEMETRY set to off and without another
 * marker spelled out in its place. A `--version` or `--help` run counts like
 * any other: the rule is about what the spawn is handed, not about whether
 * that command sends an event.
 *
 * A call of a helper that reaches a spawn of the CLI is one as well, when what
 * the call passes turns telemetry on at that spawn: through a parameter the
 * helper spreads into the environment or sets a variable from, through an
 * options object that carries `env`, or through another helper between the
 * two. The helper is read where it is declared, in this file or in the file
 * this one imports it from, and the finding stands at the call. A spawn that
 * has the same problem whoever calls its helper is reported once, at the
 * spawn.
 *
 * The worker's own environment is the other place: an assignment that turns
 * OPENA2A_TELEMETRY on in `process.env`, or takes the marker out of it,
 * reaches every spawn after it that inherits.
 */
function turnsTelemetryOn(file: string): Finding[] {
  const sf = parsed(file);
  if (!sf) throw new Error(`cannot read ${file}`);
  const rel = path.relative(REPO_ROOT, file).split(path.sep).join('/');
  const at = (node: ts.Node) => sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
  const findings: Finding[] = [];
  const optIn = (v: string | undefined) => v !== undefined && OPT_IN.has(v.trim().toLowerCase());
  const optOut = (v: string | undefined) => v !== undefined && OPT_OUT.has(v.trim().toLowerCase());
  const marks = (name: string, v: string | undefined) => v !== undefined && automationMarker({ [name]: v }) !== undefined;

  /** The problem with the environment `given` to a spawn of the CLI, or undefined. */
  const problemOf = (given: Read | undefined): string | undefined => {
    if (!given) return undefined;
    const { variables, values } = built(given);
    const of = (name: string) => (values.get(name) ?? []).flatMap((v) => spelled(v));
    const choice = of('OPENA2A_TELEMETRY');
    const unmarked = (variables.some((v) => removesWorkerMarker(v.scope, v.name))
        || of(WORKER_MARKER).some((v) => v !== undefined && !marks(WORKER_MARKER, v)))
      && !(choice.length > 0 && choice.every(optOut))
      && ![...KEEPS_OFF].some((name) => name !== 'OPENA2A_TELEMETRY' && of(name).some((v) => marks(name, v)));
    if (!choice.some(optIn) && !unmarked) return undefined;
    const urls = of('OPENA2A_TELEMETRY_URL');
    return urls.length > 0 && urls.every((u) => u !== undefined && LOOPBACK.test(u)) ? TURNED_ON : NOT_LOCAL;
  };

  /**
   * The problems at the spawns of the CLI that one call of `fn` reaches, with
   * the helper's parameters standing for that call's arguments. A problem the
   * spawn has under any call is left to the finding at the spawn itself.
   */
  const through = (fn: Helper, call: Call, depth = 0): string[] => {
    const problems: string[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        if (spawnsCli(node)) {
          const problem = problemOf(handedEnv(node, call));
          if (problem && problem !== problemOf(handedEnv(node))) problems.push(problem);
        } else if (depth < 4) {
          const helper = helperOf(node);
          if (helper && helper !== fn && reachesCliSpawn(helper)) {
            problems.push(...through(helper, bind(helper, node.arguments, call), depth + 1));
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    if (fn.body) visit(fn.body);
    return problems;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const name = memberOf(node.left, 'process.env');
      const values = spelled({ expr: node.right });
      if ((name === 'OPENA2A_TELEMETRY' && values.some(optIn))
        || (name === WORKER_MARKER && values.some((v) => v !== undefined && !marks(WORKER_MARKER, v)))) {
        findings.push({ file: rel, line: at(node), problem: WORKER_ON });
      }
    }
    if (ts.isDeleteExpression(node) && memberOf(unwrap(node.expression), 'process.env') === WORKER_MARKER) {
      findings.push({ file: rel, line: at(node), problem: WORKER_ON });
    }
    if (ts.isCallExpression(node)) {
      if (spawnsCli(node)) {
        const given = handedEnv(node);
        const problem = problemOf(given);
        if (given && problem) findings.push({ file: rel, line: at(given.expr), problem });
      } else {
        const helper = helperOf(node);
        if (helper && reachesCliSpawn(helper)) {
          for (const problem of new Set(through(helper, bind(helper, node.arguments)))) {
            findings.push({ file: rel, line: at(node), problem });
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return findings;
}

describe('no test spawns the CLI with usage telemetry on, but the files that measure the event (#963)', () => {
  it('a spawn of the CLI with usage telemetry turned on, outside the files that measure the event, fails here', () => {
    const findings = testSources().flatMap(turnsTelemetryOn)
      .filter((f) => !(f.problem === TURNED_ON && MEASURES_THE_EVENT.includes(f.file)));
    expect(findings.map((f) => `${f.file}:${f.line} ${f.problem}`)).toEqual([]);
  });

  it('each file on the list still turns telemetry on for a spawn, and keeps the event on this machine', () => {
    expect([...MEASURES_THE_EVENT].sort()).toEqual([...new Set(MEASURES_THE_EVENT)]);
    for (const listed of MEASURES_THE_EVENT) {
      const problems = turnsTelemetryOn(path.join(REPO_ROOT, listed)).map((f) => f.problem);
      expect(problems.length, `${listed} no longer turns telemetry on: take it off the list`).toBeGreaterThan(0);
      expect(problems.filter((p) => p !== TURNED_ON), listed).toEqual([]);
    }
  });

  it('the rule sees each way a test turns telemetry on for a spawn (non-vacuity)', () => {
    const dir = tempDir('hma-963-on-');
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      "const DEAD = 'http://127.0.0.1:9';",
      // Lines 2-9: OPENA2A_TELEMETRY given a value the CLI reads as on. Inline,
      // through a variable, assigned later under a condition, through a
      // constant, in one arm of a conditional, in a literal that is spread in,
      // and in the one string execSync takes.
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD } });",
      "const viaVariable = { ...process.env, OPENA2A_TELEMETRY: '1', OPENA2A_TELEMETRY_URL: DEAD }; spawnSync(process.execPath, [CLI, 'secure'], { env: viaVariable });",
      "const later = { ...process.env, OPENA2A_TELEMETRY_URL: DEAD }; if (mode) later.OPENA2A_TELEMETRY = 'yes'; else later.OPENA2A_TELEMETRY = 'off';",
      "spawnSync(process.execPath, [CLI_PATH, 'secure'], { env: later });",
      "const ON = 'true'; execFileSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: ON, OPENA2A_TELEMETRY_URL: DEAD } });",
      "spawn(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: mode ? 'on' : 'off', OPENA2A_TELEMETRY_URL: DEAD } });",
      "const measured = { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD }; spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, ...measured } });",
      "execSync(`node ${CLI} secure .`, { env: { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD } });",
      // Lines 10-12: the worker's marker taken out of the environment with no
      // OPENA2A_TELEMETRY=off. Deleted, deleted in a loop over the list of
      // markers, and given a value the CLI does not read as a marker.
      "const bare = { ...process.env, OPENA2A_TELEMETRY_URL: DEAD }; delete bare.VITEST; spawnSync(process.execPath, [CLI, 'secure'], { env: bare });",
      "const looped = { ...process.env }; for (const name of [...CI_MARKERS, ...TEST_RUNNER_MARKERS]) delete looped[name]; spawnSync(process.execPath, [CLI, 'secure'], { env: { ...looped, OPENA2A_TELEMETRY_URL: DEAD } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, VITEST: '', OPENA2A_TELEMETRY_URL: DEAD } });",
      // Lines 13-14: on with no loopback address, or with one that is not.
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on' } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: 'https://api.example.test/event' } });",
      // Lines 15-17: the worker's own environment.
      "process.env.OPENA2A_TELEMETRY = 'on';",
      "delete process.env.VITEST;",
      "process.env['VITEST'] = '0';",
      // Not problems: telemetry off, an earlier on replaced by a later off, the
      // marker removed with telemetry off or with another marker spelled out,
      // the marker set again after it is removed, a CI marker removed (the
      // worker's stays), a child that is not the CLI, an environment passed to
      // a function rather than a spawn, a value this file does not spell out,
      // and the worker's environment given off.
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'off' } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...measured, ...process.env, OPENA2A_TELEMETRY: 'off' } });",
      "const quiet = { ...process.env }; delete quiet.VITEST; spawnSync(process.execPath, [CLI, 'secure'], { env: { ...quiet, OPENA2A_TELEMETRY: 'off' } });",
      "const other = { ...process.env, CI: 'true' }; delete other.VITEST; spawnSync(process.execPath, [CLI, 'secure'], { env: other });",
      "const again = { ...process.env }; delete again.VITEST; again.VITEST = 'true'; spawnSync(process.execPath, [CLI, 'secure'], { env: again });",
      "const noCi = { ...process.env }; delete noCi.CI; spawnSync(process.execPath, [CLI, 'secure'], { env: noCi });",
      "spawnSync(process.execPath, ['-e', 'fetch(url)'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on' } });",
      "automationOptOut({ VITEST: 'true', OPENA2A_TELEMETRY: 'on' });",
      "function each(setting) { return spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: setting } }); }",
      "process.env.OPENA2A_TELEMETRY = 'off';",
      '',
    ].join('\n'));
    const found = turnsTelemetryOn(bad).map((f) => `${f.line} ${f.problem}`);
    expect(found).toEqual([
      ...[2, 3, 5, 6, 7, 8, 9, 10, 11, 12].map((line) => `${line} ${TURNED_ON}`),
      `13 ${NOT_LOCAL}`,
      `14 ${NOT_LOCAL}`,
      ...[15, 16, 17].map((line) => `${line} ${WORKER_ON}`),
    ]);
  });

  // A helper's parameter: the spawn stands in a function, and the call decides
  // what its environment holds. The finding stands at the call.
  it('the rule follows what a call passes to a helper that spawns the CLI (non-vacuity)', () => {
    const dir = tempDir('hma-963-param-');
    writeFileSync(path.join(dir, 'spawn-helper.ts'), [
      "export function runHelper(args, opts) {",
      "  return spawnSync(process.execPath, [CLI, ...args], {",
      "    env: { ...process.env, OPENA2A_TELEMETRY: 'off', OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9', HOME: opts.home, ...(opts.env ?? {}) },",
      "  });",
      "}",
      '',
    ].join('\n'));
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      "import { runHelper } from './spawn-helper';",
      "const DEAD = 'http://127.0.0.1:9';",
      // Lines 3-10, the helpers: a parameter spread into the environment with
      // a default, one the environment starts from, one that is the value of
      // OPENA2A_TELEMETRY, one that is the whole environment (an arrow
      // function), an options object spread into the spawn's options, an
      // object pattern, a helper that calls another, and a variable the
      // parameter is assigned to.
      "function run(args, extraEnv = {}) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, NO_COLOR: '1', ...extraEnv } }); }",
      "function runWith(args, base) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...base, OPENA2A_TELEMETRY_URL: DEAD } }); }",
      "function each(setting) { return spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: setting, OPENA2A_TELEMETRY_URL: DEAD } }); }",
      "const direct = (env) => spawnSync(process.execPath, [CLI, 'secure'], { env });",
      "function withOptions(args, options) { return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', ...options }); }",
      "function taken({ env, cwd }) { return spawnSync(process.execPath, [CLI, 'secure'], { cwd, env: { ...process.env, ...env } }); }",
      "function wrapped(env) { return run(['secure'], env); }",
      "function later(mode) { const env = { ...process.env, OPENA2A_TELEMETRY_URL: DEAD }; env.OPENA2A_TELEMETRY = mode; return spawnSync(process.execPath, [CLI, 'secure'], { env }); }",
      // Lines 11-23: a call that turns telemetry on through each of them,
      // through the imported helper, and from inside a test's callback.
      "run(['secure'], { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD });",
      "run(['secure'], { OPENA2A_TELEMETRY: 'on' });",
      "runWith(['secure'], { ...process.env, OPENA2A_TELEMETRY: '1' });",
      "const stripped = { ...process.env }; delete stripped.VITEST; runWith(['secure'], stripped);",
      "each('on');",
      "each(flag ? 'yes' : 'off');",
      "direct({ ...process.env, OPENA2A_TELEMETRY: 'true', OPENA2A_TELEMETRY_URL: DEAD });",
      "withOptions(['secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD } });",
      "taken({ cwd: '.', env: { OPENA2A_TELEMETRY: 'on' } });",
      "wrapped({ OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD });",
      "later('on');",
      "runHelper(['secure'], { home: '', env: { OPENA2A_TELEMETRY: 'on' } });",
      "it('measures', () => { run(['secure'], { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: 'https://api.example.test/event' }); });",
      // Not problems: the same helpers called with nothing, with another
      // variable, or with telemetry off.
      "run(['secure']);",
      "run(['secure'], { HMA_CHECK_COMMAND: 'x' });",
      "run(['secure'], { OPENA2A_TELEMETRY: 'off' });",
      "runWith(['secure'], { ...process.env });",
      "each('off');",
      "direct({ ...process.env, OPENA2A_TELEMETRY: 'off' });",
      "withOptions(['secure'], { cwd: '.' });",
      "taken({ cwd: '.', env: { NO_COLOR: '1' } });",
      "wrapped({ NO_COLOR: '1' });",
      "later('off');",
      "runHelper(['secure'], { home: '' });",
      "runHelper(['secure'], { home: '', env: { NO_COLOR: '1' } });",
      '',
    ].join('\n'));
    const found = turnsTelemetryOn(bad).map((f) => `${f.line} ${f.problem}`);
    expect(found).toEqual([
      `11 ${TURNED_ON}`,
      `12 ${NOT_LOCAL}`,
      ...[13, 14, 15, 16, 17, 18].map((line) => `${line} ${TURNED_ON}`),
      `19 ${NOT_LOCAL}`,
      ...[20, 21, 22].map((line) => `${line} ${TURNED_ON}`),
      `23 ${NOT_LOCAL}`,
    ]);
  });

  // A helper's return value: the environment is built in a function, and the
  // spawn takes what it returns. The finding stands at the spawn, or at the
  // call when the returned environment goes through a second helper.
  it('the rule follows the environment a helper returns to a spawn of the CLI (non-vacuity)', () => {
    const dir = tempDir('hma-963-return-');
    writeFileSync(path.join(dir, 'env-helper.ts'), [
      "export function unmarkedEnv() { const env = { ...process.env }; delete env.VITEST; return env; }",
      "export function quietEnv() { const env = { ...process.env, OPENA2A_TELEMETRY: 'off' }; delete env.VITEST; return env; }",
      '',
    ].join('\n'));
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      "import { unmarkedEnv, quietEnv } from './env-helper';",
      "const DEAD = 'http://127.0.0.1:9';",
      // Lines 3-9, the helpers: an object literal returned, a variable
      // returned, a helper that removes the markers from what another
      // returns (both name their variable `env`), an arrow function, two
      // return statements, a parameter in what is returned, and a helper
      // that spawns with the environment it is passed.
      "function on() { return { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD }; }",
      "function inherited() { const env = { ...process.env }; delete env.OPENA2A_TELEMETRY; return env; }",
      "function withoutMarkers() { const env = inherited(); for (const name of [...CI_MARKERS, ...TEST_RUNNER_MARKERS, 'NODE_ENV']) delete env[name]; return env; }",
      "const arrow = () => ({ ...process.env, OPENA2A_TELEMETRY: '1' });",
      "function either(flag) { if (flag) return { ...process.env, OPENA2A_TELEMETRY: 'yes', OPENA2A_TELEMETRY_URL: DEAD }; return { ...process.env, OPENA2A_TELEMETRY_URL: DEAD }; }",
      "function withSetting(setting) { return { ...process.env, OPENA2A_TELEMETRY: setting, OPENA2A_TELEMETRY_URL: DEAD }; }",
      "function run(args, base) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...base, OPENA2A_TELEMETRY_URL: DEAD } }); }",
      // Lines 10-20: a spawn that takes each return value, as `env` itself,
      // spread in, or through a variable; one from the imported helper; and
      // a return value passed on to the helper that spawns.
      "spawnSync(process.execPath, [CLI, 'secure'], { env: on() });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...on(), HOME: '' } });",
      "const held = on(); spawnSync(process.execPath, [CLI, 'secure'], { env: held });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: withoutMarkers() });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...withoutMarkers(), OPENA2A_TELEMETRY_URL: DEAD } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: arrow() });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: either(mode) });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: withSetting('on') });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: unmarkedEnv() });",
      "run(['secure'], withoutMarkers());",
      "run(['secure'], { ...inherited(), OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD });",
      // Not problems: an environment returned with the marker in place, one
      // with telemetry off set after it or inside the helper, and a child
      // that is not the CLI.
      "spawnSync(process.execPath, [CLI, 'secure'], { env: inherited() });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...withoutMarkers(), OPENA2A_TELEMETRY: 'off' } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...on(), OPENA2A_TELEMETRY: 'off' } });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: withSetting('off') });",
      "spawnSync(process.execPath, [CLI, 'secure'], { env: quietEnv() });",
      "run(['secure'], inherited());",
      "spawnSync(process.execPath, ['-e', 'fetch(url)'], { env: on() });",
      '',
    ].join('\n'));
    const found = turnsTelemetryOn(bad).map((f) => `${f.line} ${f.problem}`);
    expect(found).toEqual([
      ...[10, 11, 12].map((line) => `${line} ${TURNED_ON}`),
      `13 ${NOT_LOCAL}`,
      `14 ${TURNED_ON}`,
      `15 ${NOT_LOCAL}`,
      ...[16, 17].map((line) => `${line} ${TURNED_ON}`),
      `18 ${NOT_LOCAL}`,
      ...[19, 20].map((line) => `${line} ${TURNED_ON}`),
    ]);
  });

  // The helpers this suite has: `run` of a test file, which spreads its second
  // argument into the spawn's environment, and `runCli` of the outbound
  // capture helper, which spreads `opts.env` in after its own
  // OPENA2A_TELEMETRY=off.
  it('telemetry turned on through the helpers this suite spawns the CLI with is reported at the call', () => {
    const dir = tempDir('hma-963-helpers-');
    const source = readFileSync(path.join(REPO_ROOT, '__tests__', 'cli', 'usage-error-render.test.ts'), 'utf8').replace(/\n*$/, '\n');
    const lines = source.split('\n').length - 1;
    const local = path.join(dir, 'usage-error-render.test.ts');
    writeFileSync(local, [
      source.replace(/\n$/, ''),
      "run(['check', 'left-pad'], { OPENA2A_TELEMETRY: 'on' });",
      "run(['check', 'left-pad'], { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9' });",
      "run(['check', 'left-pad'], { HMA_CHECK_COMMAND: 'x' });",
      '',
    ].join('\n'));
    expect(turnsTelemetryOn(local).map((f) => `${f.line} ${f.problem}`)).toEqual([
      `${lines + 1} ${NOT_LOCAL}`,
      `${lines + 2} ${TURNED_ON}`,
    ]);

    const helper = path.relative(dir, path.join(REPO_ROOT, '__tests__', 'helpers', 'outbound-capture')).split(path.sep).join('/');
    const capture = path.join(dir, 'capture.test.ts');
    writeFileSync(capture, [
      `import { runCli } from '${helper.startsWith('.') ? helper : `./${helper}`}';`,
      "runCli(['secure', '.'], { runDir, registry, env: { OPENA2A_TELEMETRY: 'on' } });",
      "runCli(['secure', '.'], { runDir, registry, env: { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9' } });",
      "const options = { runDir, registry, env: { OPENA2A_TELEMETRY: '1' } }; runCli(['secure', '.'], options);",
      "function scanWith(env) { return runCli(['secure', '.'], { runDir, registry, env }); }",
      "scanWith({ OPENA2A_TELEMETRY: 'yes' });",
      // Not problems: no environment of the caller's, or one that leaves
      // telemetry as the helper set it.
      "runCli(['secure', '.'], { runDir, registry });",
      "runCli(['secure', '.'], { runDir, registry, env: { HMA_CLI_PREFIX: 'opena2a scan' } });",
      "scanWith({ NO_COLOR: '1' });",
      '',
    ].join('\n'));
    expect(turnsTelemetryOn(capture).map((f) => `${f.line} ${f.problem}`)).toEqual([
      `2 ${NOT_LOCAL}`,
      `3 ${TURNED_ON}`,
      `4 ${NOT_LOCAL}`,
      `6 ${NOT_LOCAL}`,
    ]);
  });

  // This file's own runs with telemetry on go through `run`, with the
  // environment `withoutMarkers()` returns or with OPENA2A_TELEMETRY=on in the
  // argument: three calls, each seen, and each kept on this machine.
  it('this file\'s own runs with telemetry on are seen through its helper, and pinned to a loopback address', () => {
    const self = path.join(REPO_ROOT, '__tests__', 'harness', 'suite-sends-no-telemetry.test.ts');
    const text = readFileSync(self, 'utf8').split('\n');
    const found = turnsTelemetryOn(self);
    expect(found.map((f) => f.problem)).toEqual([TURNED_ON, TURNED_ON, TURNED_ON]);
    expect(found.map((f) => text[f.line - 1].trim())).toEqual([
      "const r = run(['secure', project()], withoutMarkers());",
      "expect(run(['--version'], withoutMarkers()).stderr).toMatch(/Telemetry: on/);",
      "const r = run(['secure', project()], { ...inherited(), OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD });",
    ]);
  });
});

// ---------------------------------------------------------------------------
// Scripts: what a release or measurement script hands the CLI (#963).
// ---------------------------------------------------------------------------

/**
 * The scripts that name the CLI's entry file. They run from a maintainer's
 * shell as well as from CI, and a maintainer's shell carries no marker: the
 * corpus gate handed each fixture run the caller's environment, and a fixture
 * run sent a usage event; the release review built an environment that
 * replaces the caller's, so no marker reached its runs even in CI.
 */
function cliScripts(dir = path.join(REPO_ROOT, 'scripts')): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && /\.(?:[cm]?js|ts)$/.test(e.name))
    .map((e) => path.join(dir, e.name))
    .filter((f) => CLI_FILE.test(readFileSync(f, 'utf8')));
}

/** Whether `expr` is an OPENA2A_TELEMETRY value the SDK reads as off, spelled out in the file. */
function offValue(expr: ts.Expression | undefined, from: ts.Node): boolean {
  if (!expr) return false;
  let e = unwrap(expr);
  if (ts.isIdentifier(e)) e = declaredValue(e.text, from) ?? e;
  return ts.isStringLiteralLike(e) && OPT_OUT.has(e.text.trim().toLowerCase());
}

/**
 * An object literal a script builds as a child's environment: the value of an
 * `env` option, a variable named for one, or an object that spreads
 * `process.env` or sets PATH.
 */
function childEnvironment(obj: ts.ObjectLiteralExpression): boolean {
  const parent = obj.parent;
  if (ts.isPropertyAssignment(parent) && parent.initializer === obj && keyName(parent.name) === 'env') return true;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) && /^env$|Env$|_ENV$/.test(parent.name.text)) return true;
  return obj.properties.some((p) => (ts.isSpreadAssignment(p) && p.expression.getText() === 'process.env')
    || ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && keyName(p.name) === 'PATH'));
}

/**
 * Two problems: a child environment that does not set OPENA2A_TELEMETRY to
 * off in the object itself or in an object literal it spreads, and a spawn
 * of the CLI with no environment at all, which hands it the caller's. A
 * `--version` run is exempt, as in the suite scan above.
 */
function scanScript(file: string): Finding[] {
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
  const rel = path.relative(REPO_ROOT, file);
  const at = (node: ts.Node) => sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
  const findings: Finding[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node) && childEnvironment(node)
      && !offValue(envShape(node, node)?.values.get('OPENA2A_TELEMETRY'), node)) {
      findings.push({ file: rel, line: at(node), problem: 'builds a child environment without OPENA2A_TELEMETRY set to off' });
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText();
      const isSpawn = SPAWN_CALL.test(callee);
      const isExec = !isSpawn && EXEC_CALL.test(callee);
      if ((isSpawn || isExec) && namesCli(node.arguments.slice(0, isExec ? 1 : 2), node)
        && !(isSpawn && versionOnly(node.arguments[1], node))) {
        const options = node.arguments.slice(1).map((a) => objectAt(a, node)).find((o) => o !== undefined);
        const hasEnv = options?.properties.some((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))
          && keyName(p.name) === 'env');
        if (!hasEnv) {
          findings.push({ file: rel, line: at(node), problem: 'runs the CLI with the caller\'s environment and no telemetry choice' });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return findings;
}

describe('a script that runs the CLI turns usage telemetry off for it (#963)', () => {
  it('RED-ON-BASE: each child environment such a script builds sets OPENA2A_TELEMETRY=off, and each of its CLI spawns passes one', () => {
    const scripts = cliScripts();
    expect(scripts.map((f) => path.relative(REPO_ROOT, f))).toEqual(expect.arrayContaining([
      'scripts/release-artifact-review.mjs',
      'scripts/release-smoke-corpus.ts',
      'scripts/scan-soul-deep-series.mjs',
      'scripts/use-case-samples.mjs',
    ]));
    expect(scripts.flatMap(scanScript).map((f) => `${f.file}:${f.line} ${f.problem}`)).toEqual([]);
  });

  it('the script scan sees both problems and passes a script that names no CLI (non-vacuity)', () => {
    const dir = tempDir('hma-963-scripts-');
    writeFileSync(path.join(dir, 'runs-cli.mjs'), [
      "const CLI = path.join(ROOT, 'dist', 'cli.js');",
      "const inherited = { ...process.env, OPENA2A_CORPUS_DETERMINISTIC: '1' };",
      "function hermetic(args) { return spawnSync(process.execPath, args, { env: { PATH: process.env.PATH, HOME: '' } }); }",
      "spawnSync(process.execPath, [CLI, 'secure', '.']);",
      "const CHILD_ENV = { HOME: '', OPENA2A_TELEMETRY: 'on' };",
      // Not problems: off set in the object, in a literal it spreads, or
      // through a constant; a --version run; an options object.
      "const off = { ...process.env, OPENA2A_TELEMETRY: 'off' };",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { ...off, HOME: '' } });",
      "const OFF = 'off';",
      "execFileSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', OPENA2A_TELEMETRY: OFF } });",
      "spawnSync(process.execPath, [CLI, '--version']);",
      "const options = { encoding: 'utf8', timeout: 5 };",
      '',
    ].join('\n'));
    writeFileSync(path.join(dir, 'git-only.mjs'),
      "spawnSync('git', ['status'], { env: { ...process.env, GIT_DIR: '.git' } });\n");
    const scripts = cliScripts(dir);
    expect(scripts.map((f) => path.basename(f))).toEqual(['runs-cli.mjs']);
    expect(scanScript(scripts[0]).map((f) => `${f.line} ${f.problem}`).sort()).toEqual([
      '2 builds a child environment without OPENA2A_TELEMETRY set to off',
      '3 builds a child environment without OPENA2A_TELEMETRY set to off',
      '4 runs the CLI with the caller\'s environment and no telemetry choice',
      '5 builds a child environment without OPENA2A_TELEMETRY set to off',
    ]);
  });
});
