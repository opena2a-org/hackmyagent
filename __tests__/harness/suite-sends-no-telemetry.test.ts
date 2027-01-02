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
 *     through a variable and through a helper function the file declares
 *     (`env: cliEnv()`), and a marker counts only with a value the CLI reads
 *     as one (#999). A spawn that fails this fails the suite.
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
 * And one verdict for each spawn of the CLI: OFF, ON or UNKNOWN. OFF needs a
 * proof the spawning file spells out; an environment that comes from a
 * parameter, from a function the file does not declare, or from a spread
 * after the proof is UNKNOWN, and is never taken for a quiet one. A CLI
 * handed to a transport that starts it (an object with `command` and `args`)
 * is a spawn as well. Each spawn that is ON or UNKNOWN fails the suite unless
 * TELEMETRY_NOT_OFF lists its file and line with a reason, and a listed line
 * no such spawn is on fails it too.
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
import { MEASURES_THE_EVENT as GUARD_LETS_THROUGH } from '../helpers/telemetry-spawn-guard';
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

/** Each name a binding declares: its own, or every element of the pattern it is taken apart by, nested ones too. */
function bindingNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  return name.elements.flatMap((el) => (ts.isBindingElement(el) ? bindingNames(el.name) : []));
}

type Declaration = ts.VariableDeclaration | ts.ParameterDeclaration | ts.FunctionDeclaration | ts.ClassDeclaration;

/**
 * The declaration of `name` that `scope` itself holds, or undefined: a
 * variable or an element of a binding pattern in one of its statements, a
 * function or a class declared there, a parameter of the function `scope` is,
 * the variable of the `for` or the `catch` it is.
 */
function declarationIn(scope: ts.Node, name: string): Declaration | undefined {
  if (ts.isFunctionLike(scope)) return scope.parameters.find((p) => bindingNames(p.name).includes(name));
  if (ts.isCatchClause(scope)) {
    return scope.variableDeclaration && bindingNames(scope.variableDeclaration.name).includes(name)
      ? scope.variableDeclaration : undefined;
  }
  if (ts.isForStatement(scope) || ts.isForOfStatement(scope) || ts.isForInStatement(scope)) {
    const list = scope.initializer && ts.isVariableDeclarationList(scope.initializer) ? scope.initializer.declarations : [];
    return list.find((d) => bindingNames(d.name).includes(name));
  }
  let signature: ts.FunctionDeclaration | undefined;
  for (const st of statementsOf(scope)) {
    if (ts.isVariableStatement(st)) {
      const d = st.declarationList.declarations.find((x) => bindingNames(x.name).includes(name));
      if (d) return d;
    } else if (ts.isFunctionDeclaration(st) && st.name?.text === name) {
      if (st.body) return st;
      signature ??= st;
    } else if (ts.isClassDeclaration(st) && st.name?.text === name) return st;
  }
  return signature;
}

/**
 * The declaration the name `name` stands for where `from` is written, and the
 * scope that holds it: walking outward, the first scope that declares the
 * name decides, whatever it declares it as. A variable of the same name
 * further out is another variable.
 */
function nearestDeclaration(name: string, from: ts.Node): { declaration: Declaration; scope: ts.Node } | undefined {
  for (let scope: ts.Node | undefined = from.parent; scope; scope = scope.parent) {
    const declaration = declarationIn(scope, name);
    if (declaration) return { declaration, scope };
  }
  return undefined;
}

/**
 * Calls `visit` on each node under `scope` where the variable `name` that
 * `scope` declares can be written to. A function, a block or a loop inside it
 * that declares the name again holds another variable, and is left out.
 */
function withinDeclaration(scope: ts.Node, name: string, visit: (node: ts.Node) => void): void {
  const walk = (node: ts.Node): void => {
    if (node !== scope && declarationIn(node, name)) return;
    visit(node);
    ts.forEachChild(node, walk);
  };
  walk(scope);
}

/**
 * The initializer of the variable `name` where `from` is written, and the
 * scope that declares it. There are two readings. By declaration: the nearest
 * declaration of the name decides, and one that is not a plain variable (a
 * parameter, an element of a binding pattern, a loop variable) has no value
 * this file spells out. By name (`byName`), as this file read it before: the
 * first enclosing block with a variable statement of that name, a nearer
 * parameter of the same name notwithstanding. The reading by name is the one
 * a caller gets when it does not say. `scan` reports under either reading, so
 * a finding the reading by name gives is kept; `scanScript` reads by name
 * only, as it did before.
 */
function declaredAt(name: string, from: ts.Node, byName = true): { value?: ts.Expression; scope: ts.Node } | undefined {
  if (!byName) {
    const found = nearestDeclaration(name, from);
    if (!found) return undefined;
    const d = found.declaration;
    return { value: ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && d.initializer ? unwrap(d.initializer) : undefined, scope: found.scope };
  }
  for (let scope: ts.Node | undefined = from.parent; scope; scope = scope.parent) {
    for (const st of statementsOf(scope)) {
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === name) return { value: d.initializer && unwrap(d.initializer), scope };
      }
    }
  }
  return undefined;
}

/** The initializer of the variable `name` where `from` is written, or undefined; the two readings are those of `declaredAt`. */
function declaredValue(name: string, from: ts.Node, byName = true): ts.Expression | undefined {
  return declaredAt(name, from, byName)?.value;
}

/** An object literal, given inline or as a variable declared around `from`. */
function objectAt(expr: ts.Expression, from: ts.Node, byName = true): ts.ObjectLiteralExpression | undefined {
  const e = unwrap(expr);
  const value = ts.isIdentifier(e) ? declaredValue(e.text, from, byName) : e;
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
 *
 * With `byName`, which is what a caller gets when it does not say, a variable
 * is read as `declaredAt` reads by name, with assignments to the name anywhere
 * in the file, which is how this file read it before; the rest of a
 * destructuring of `process.env` is no object this reading follows. Without
 * it a variable is read at the declaration the name stands for here, the
 * assignments that count are those in the scope of that declaration, and the
 * rest of `process.env` carries the worker's environment.
 */
function envShape(expr: ts.Expression, from: ts.Node, depth = 0, byName = true): EnvShape | undefined {
  const e = unwrap(expr);
  const rest = !byName && ts.isIdentifier(e) ? restOfProcessEnv(e.text, from) : undefined;
  if (ts.isIdentifier(e) && rest) return withAssignments({ inherits: true, values: new Map() }, e.text, rest);
  const obj = objectAt(e, from, byName);
  if (!obj || depth > 3) return undefined;
  const shape: EnvShape = { inherits: false, values: new Map() };
  for (const p of obj.properties) {
    if (ts.isSpreadAssignment(p)) {
      const inner = envShape(p.expression, from, depth + 1, byName);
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
  return ts.isIdentifier(e) ? withAssignments(shape, e.text, assignmentScope(e.text, from, byName), byName) : shape;
}

/** Where the assignments to a variable are read: the scope that declares it, or with `byName` the whole file. */
function assignmentScope(variable: string, from: ts.Node, byName: boolean): ts.Node | undefined {
  return byName ? from.getSourceFile() : declaredAt(variable, from, false)?.scope;
}

/**
 * `shape` with the properties assigned later (`env.CI = 'true'`) to the
 * variable that `scope` declares: those written in that scope, less any
 * function or block inside it that declares the name again. With `everyName`
 * each assignment to the name under `scope` counts, whatever variable it is.
 */
function withAssignments(shape: EnvShape, variable: string, scope: ts.Node | undefined, everyName = false): EnvShape {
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
  };
  const everywhere = (node: ts.Node): void => {
    assigned(node);
    ts.forEachChild(node, everywhere);
  };
  if (scope && everyName) everywhere(scope);
  else if (scope) withinDeclaration(scope, variable, assigned);
  return shape;
}

/**
 * The scope that declares `name` as the rest of a destructuring of
 * `process.env` (`const { KEY, ...env } = process.env`), when that is what
 * the name stands for where `from` is written: the worker's environment less
 * some names, and its test-runner marker with it. The nearest declaration of
 * the name decides; when it is anything else (a variable of a function's own,
 * a parameter), the answer is undefined, whatever an outer scope declares.
 */
function restOfProcessEnv(name: string, from: ts.Node): ts.Node | undefined {
  const found = nearestDeclaration(name, from);
  const d = found?.declaration;
  return found && d && ts.isVariableDeclaration(d) && ts.isObjectBindingPattern(d.name)
    && d.initializer && unwrap(d.initializer).getText() === 'process.env'
    && d.name.elements.some((el) => el.dotDotDotToken && ts.isIdentifier(el.name) && el.name.text === name)
    ? found.scope : undefined;
}

/** `d` as a function a call can reach: `function f() {}` with a body, or `const f = () => {}`. */
function functionOf(d: Declaration): ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression | undefined {
  if (ts.isFunctionDeclaration(d)) return d.body ? d : undefined;
  const init = ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && d.initializer ? unwrap(d.initializer) : undefined;
  return init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) ? init : undefined;
}

/**
 * The function a call names, when the nearest declaration of the name around
 * `from` is one: `function f() {}` or `const f = () => {}`. A parameter or
 * another variable of that name stands for no function this file spells out.
 */
function declaredFunction(name: string, from: ts.Node): ts.FunctionLikeDeclaration | undefined {
  const found = nearestDeclaration(name, from);
  return found && functionOf(found.declaration);
}

/** Each expression a function returns, without entering the functions inside it. */
function returnedExpressions(fn: ts.FunctionLikeDeclaration): Array<{ expr: ts.Expression; at: ts.Node }> {
  if (ts.isArrowFunction(fn) && !ts.isBlock(fn.body)) return [{ expr: fn.body, at: fn.body }];
  const out: Array<{ expr: ts.Expression; at: ts.Node }> = [];
  const walk = (n: ts.Node): void => {
    if (ts.isReturnStatement(n) && n.expression) out.push({ expr: n.expression, at: n });
    if (n !== fn && ts.isFunctionLike(n)) return;
    ts.forEachChild(n, walk);
  };
  if (fn.body) walk(fn.body);
  return out;
}

/**
 * Every environment an `env` option can hold: the one `envShape` reads, or,
 * when the option is a call of a function this file declares (`env: cliEnv()`)
 * or a variable set from one (`const env = baseEnv()`), one per return of that
 * function (#963: a helper's return value was not read, so a spawn through it
 * passed whatever it built). Empty when the file does not say.
 */
function envShapes(expr: ts.Expression, from: ts.Node, depth = 0, byName = false): EnvShape[] {
  const e = unwrap(expr);
  const variable = ts.isIdentifier(e) ? e.text : undefined;
  const value = variable ? declaredValue(variable, from, byName) : e;
  const call = value && unwrap(value);
  if (call && ts.isCallExpression(call) && ts.isIdentifier(call.expression) && depth <= 3) {
    const fn = declaredFunction(call.expression.text, call);
    if (!fn) return [];
    return returnedExpressions(fn).flatMap((r) => envShapes(r.expr, r.at, depth + 1, byName))
      .map((shape) => (variable ? withAssignments(shape, variable, assignmentScope(variable, from, byName), byName) : shape));
  }
  const shape = envShape(e, from, 0, byName);
  return shape ? [shape] : [];
}

/** Whether `args` name the built CLI: by a name tests give it, by a declaration naming its entry file, or in a string. */
function namesCli(args: readonly ts.Expression[], from: ts.Node): boolean {
  let hit = false;
  const visit = (n: ts.Node): void => {
    if (hit) return;
    if (ts.isIdentifier(n)) {
      // Read by name: whatever the reading by declaration finds this finds
      // too, so no spawn this rule read before goes unread.
      const value = CLI_NAME.test(n.text) ? undefined : declaredValue(n.text, from, true);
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

  /**
   * The string `expr` is spelled as, under the two readings of `declaredAt`.
   * By declaration: what the nearest declaration of the name gives it. By
   * name, as this file read it before: what a variable of that name anywhere
   * in the file is declared with, the last one. Undefined where the reading
   * finds no string.
   */
  const valuesOf = (expr: ts.Expression): readonly (string | undefined)[] => {
    if (ts.isStringLiteralLike(expr)) return [expr.text];
    if (!ts.isIdentifier(expr)) return [undefined];
    const value = declaredValue(expr.text, expr, false);
    return [value && ts.isStringLiteralLike(value) ? value.text : undefined, constants.get(expr.text)];
  };

  /**
   * Whether one property of a replaced environment keeps the run from
   * sending. A value this file does not spell out is taken at its word; a
   * spelled-out one is read the way the CLI reads it (#999: `CI: ''`,
   * `CI: 'false'` and `VITEST: '0'` counted as markers, and the CLI reads none
   * of them as one). A value held in a constant has to keep the run from
   * sending under both readings of `valuesOf`.
   */
  const keepsOff = (name: string, expr: ts.Expression | undefined): boolean => {
    if (!KEEPS_OFF.has(name)) return false;
    const keeps = (value: string | undefined): boolean => {
      if (value === undefined) return true;
      if (name === 'OPENA2A_TELEMETRY') {
        const choice = value.trim().toLowerCase();
        return OPT_OUT.has(choice) || OPT_IN.has(choice);
      }
      return automationMarker({ [name]: value }) !== undefined;
    };
    return !expr || valuesOf(unwrap(expr)).every(keeps);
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
        // Each name is read by declaration and by name (`declaredAt`): a
        // bare environment under either reading is reported.
        const bareUnder = (byName: boolean): ts.Expression | undefined => {
          const options = node.arguments.slice(1).map((a) => objectAt(a, node, byName)).find((o) => o !== undefined);
          const env = options?.properties.find((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p))
            && keyName(p.name) === 'env');
          const handed = env && (ts.isPropertyAssignment(env) ? env.initializer : env.name);
          const bare = handed && envShapes(handed, node, 0, byName).find((shape) => !shape.inherits
            && ![...shape.values].some(([k, v]) => keepsOff(k, v)));
          return bare ? handed : undefined;
        };
        const given = bareUnder(false) ?? bareUnder(true);
        if (given) {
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
    // On under either reading of `valuesOf`, and on this machine only when
    // the address is a loopback one under both.
    const telemetry = props.get('OPENA2A_TELEMETRY');
    if (!telemetry || !valuesOf(telemetry).some((v) => v !== undefined && OPT_IN.has(v.trim().toLowerCase()))) continue;
    const url = props.get('OPENA2A_TELEMETRY_URL');
    if (!url || !valuesOf(url).every((v) => v !== undefined && LOOPBACK.test(v))) {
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

  // #963 — an environment built by a helper in the same file was not read, so
  // a spawn through it passed whatever the helper returned. Lines 2, 6, 9 and
  // 11 each spawn through a helper whose environment carries no marker.
  it('the scan follows an environment a helper function builds (non-vacuity)', () => {
    const dir = tempDir('hma-963-helper-');
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      "function bare() { return { PATH: '', HOME: '' }; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: bare() });",
      "const viaArrow = (home) => { const env = { PATH: '' }; env.HOME = home; return env; };",
      "function run() {",
      "  const env = viaArrow('/x');",
      "  return spawnSync(process.execPath, [CLI, 'secure', '.'], { env });",
      "}",
      "function either(flag) { if (flag) return { ...process.env }; return { PATH: '' }; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: either(true) });",
      "const viaConst = () => ({ PATH: '' });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: viaConst() });",
      // Not problems: a helper that spreads the worker's environment, one that
      // sets its own telemetry choice, the rest of process.env, a marker
      // assigned to the variable a helper returned, and a helper this file
      // does not declare.
      "function inheriting() { return { ...process.env, HOME: '' }; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: inheriting() });",
      "const offEnv = () => ({ PATH: '', OPENA2A_TELEMETRY: 'off' });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: offEnv() });",
      "function rest() { const { KEY: _k, ...env } = process.env; return env; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: rest() });",
      "const marked = bare(); marked.CI = 'true';",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: marked });",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: imported() });",
      // Line 21 declares `env` at the top as the rest of process.env. Line 22
      // is a problem: the function hands the spawn its own `env`, which
      // replaces the worker's. Line 23 is not: it hands the one of line 21.
      "const { KEY: _k, ...env } = process.env;",
      "function own() { const env = { PATH: '' }; return spawnSync(process.execPath, [CLI, 'secure', '.'], { env }); }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env });",
      '',
    ].join('\n'));
    const found = scan(bad);
    expect(found.every((f) => /^spawns the CLI with an environment that replaces/.test(f.problem))).toBe(true);
    expect(found.map((f) => f.line).sort((a, b) => a - b)).toEqual([2, 6, 9, 11, 22]);
  });

  // A marker counts for the variable the spawn is handed. One assigned to
  // another variable of the same name, in another function or in a function
  // inside that declares the name again, does not.
  it('the scan reads a marker assigned to the variable a spawn is handed, not to another of its name (non-vacuity)', () => {
    const dir = tempDir('hma-963-declaration-');
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      // Line 1 is a problem: its `env` gets no marker. Line 2 is not.
      "function a() { const env = { PATH: '' }; return spawnSync(process.execPath, [CLI, 'secure', '.'], { env }); }",
      "function b() { const env = { PATH: '' }; env.CI = 'true'; return spawnSync(process.execPath, [CLI, 'secure', '.'], { env }); }",
      // Line 5 is a problem: the marker of line 4 goes to the `top` that the
      // function declares for itself.
      "const top = { PATH: '' };",
      "function again() { const top = { PATH: '', HOME: '' }; top.CI = 'true'; return top; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: top });",
      // Line 8 is not a problem: the marker is assigned to the variable of
      // line 6, in a function that does not declare the name again.
      "const marked = { PATH: '' };",
      "function mark() { marked.CI = 'true'; }",
      "spawnSync(process.execPath, [CLI, 'secure', '.'], { env: marked });",
      // Line 10 stays a problem, as it was: the spawn is handed a parameter,
      // and the variable of that name further out carries no marker.
      "const handed = { PATH: '' };",
      "function through(handed) { return spawnSync(process.execPath, [CLI, 'secure', '.'], { env: handed }); }",
      '',
    ].join('\n'));
    const found = scan(bad);
    expect(found.every((f) => /^spawns the CLI with an environment that replaces/.test(f.problem))).toBe(true);
    expect(found.map((f) => f.line).sort((a, b) => a - b)).toEqual([1, 5, 10]);
  });

  // A value held in a constant is read at the declaration the name stands
  // for where it is written. Another constant of that name, in another
  // function, is another constant.
  it('the scan reads a constant at the declaration the name stands for, not at another of its name (non-vacuity)', () => {
    const dir = tempDir('hma-963-constant-');
    const bad = path.join(dir, 'bad.test.ts');
    writeFileSync(bad, [
      // Line 1 is a problem: its own FLAG is a value the CLI does not read as
      // a marker. Line 2 is not: its own FLAG is one.
      "function unmarked() { const FLAG = ''; return spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: FLAG } }); }",
      "function marked() { const FLAG = 'true'; return spawnSync(process.execPath, [CLI, 'secure', '.'], { env: { PATH: '', CI: FLAG } }); }",
      // Line 3 is a problem: its own TARGET is not a loopback address. Line 4
      // is not: its own TARGET is one.
      "function remote() { const TARGET = 'https://api.example.test/event'; return { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: TARGET }; }",
      "function local() { const TARGET = 'http://127.0.0.1:9'; return { OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: TARGET }; }",
      '',
    ].join('\n'));
    expect(scan(bad).map((f) => `${f.line} ${f.problem}`).sort()).toEqual([
      expect.stringMatching(/^1 spawns the CLI with an environment that replaces/),
      expect.stringMatching(/^3 turns usage telemetry on/),
    ]);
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
  '__tests__/docs/agents-md.test.ts',
  '__tests__/harness/suite-sends-no-telemetry.test.ts',
];

/**
 * The files the two rules below do not read, each with its reason. Those
 * rules read how a spawn is written, and so see only the spellings they know.
 * The guard vitest.setup.ts installs (__tests__/helpers/telemetry-spawn-guard.ts)
 * reads each child process as it starts, however it is written, and the file
 * listed here is its proof: it starts the CLI on purpose with environments
 * that leave telemetry on, each start refused before the process exists.
 *
 * The rule that was here before this list, `scan`, reads a listed file like
 * any other: beside every OPENA2A_TELEMETRY=on it spells out stands a
 * loopback address. And the guard lets a listed file start the CLI with
 * telemetry on only to a loopback address (MEASURES_THE_EVENT of the helper).
 */
const READ_AS_IT_RUNS: readonly { file: string; why: string }[] = [
  {
    file: '__tests__/harness/telemetry-spawn-guard.test.ts',
    why: 'The proof of the guard: each start it makes with telemetry on is refused as it happens, or goes to the discard port on this machine.',
  },
];

/** The test sources the two rules below read: every one but those of READ_AS_IT_RUNS. */
function sourcesOfTheNewRules(): string[] {
  return testSources().filter((f) => !READ_AS_IT_RUNS.some((e) => e.file === path.relative(REPO_ROOT, f).split(path.sep).join('/')));
}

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

/**
 * What the name `id` stands for where it is written, and the scope that
 * declares it: a variable's initializer, or, for a parameter of the helper
 * `call` reaches, the argument that call gives it. A parameter of any other
 * function stands for nothing this file spells out. The nearest declaration
 * of the name decides (`nearestDeclaration`).
 */
function declared(id: ts.Identifier, call?: Call): { read?: Read; scope: ts.Node } {
  const found = nearestDeclaration(id.text, id);
  if (!found) return { scope: id.getSourceFile() };
  const { declaration: d, scope } = found;
  if (ts.isParameter(d)) return { read: call && scope === call.fn ? call.args.get(id.text) : undefined, scope };
  // An element of a binding pattern, a loop variable, a function or a class
  // of that name: the nearest declaration, and nothing this file spells out.
  if (!ts.isVariableDeclaration(d) || !ts.isIdentifier(d.name)) return { scope };
  return { read: d.initializer && { expr: d.initializer, call }, scope };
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
function exportedFunction(sf: ts.SourceFile, name: string, depth = 0): Helper | undefined {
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
      if (el && target) return exportedFunction(target, (el.propertyName ?? el.name).text, depth + 1);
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
  // The nearest declaration of the name decides: a parameter or another
  // variable of that name is no function this file spells out, whatever a
  // scope further out or an import declares under the same name.
  const found = nearestDeclaration(callee.text, node);
  if (found) return functionOf(found.declaration);
  const sf = node.getSourceFile();
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const bindings = st.importClause?.namedBindings;
    const el = bindings && ts.isNamedImports(bindings) ? bindings.elements.find((x) => x.name.text === callee.text) : undefined;
    const target = el && moduleSource(sf, st.moduleSpecifier.text);
    if (el && target) return exportedFunction(target, (el.propertyName ?? el.name).text);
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
  if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
    || e.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
    return [...spelled({ expr: e.left, call: read.call }, depth + 1), ...spelled({ expr: e.right, call: read.call }, depth + 1)];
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
 * the variable's scope (a function or a block inside it that declares the
 * name again holds another variable, and is left out), because it may sit
 * under a condition; so is what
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
    withinDeclaration(scope, variable, (node) => {
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const name = memberOf(node.left, variable);
        if (name) put(name, { expr: node.right, call }, true);
      }
    });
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
  // `scope` declares `owner`; a function or a block inside it that declares
  // the name again deletes from another variable.
  withinDeclaration(scope, owner, (node) => {
    if (ts.isDeleteExpression(node)) {
      const target = unwrap(node.expression);
      if (memberOf(target, owner) === WORKER_MARKER) hit = true;
      if (ts.isElementAccessExpression(target) && target.expression.getText() === owner) {
        for (let p: ts.Node | undefined = node.parent; p; p = p.parent) {
          if (ts.isForOfStatement(p) && named.test(p.getText())) hit = true;
        }
      }
    }
  });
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

// ---------------------------------------------------------------------------
// One verdict for each spawn of the CLI (#963).
// ---------------------------------------------------------------------------

/**
 * What this file proves about the environment one spawn of the CLI is handed.
 * OFF: the file itself shows usage telemetry is off for the run. ON: the file
 * shows it is on. UNKNOWN: the file does not say, because part of the
 * environment comes from somewhere the file does not spell out. Only OFF
 * passes; an environment that was not read is never taken for a quiet one.
 */
type Verdict = 'OFF' | 'ON' | 'UNKNOWN';

const SPAWN_ON = 'spawns the CLI with usage telemetry on';
const SPAWN_UNKNOWN = 'spawns the CLI with an environment this file does not spell out, so it does not show usage telemetry is off';

interface Site { file: string; line: number; source: string; verdict: Verdict; problem: string }

/** One thing that happens to an environment as it is built, in the order it happens. */
type Step =
  | { kind: 'worker' }
  | { kind: 'unread'; what: string }
  | { kind: 'set'; name: string; value: ts.Expression; maybe?: boolean }
  | { kind: 'drop'; name: string | undefined; what: string; maybe?: boolean };

const MARKER_NAMES = new Set([...CI_MARKERS, ...TEST_RUNNER_MARKERS, 'NODE_ENV']);
/** More ways than this to build one environment are not followed: the environment counts as unread. */
const MAX_ROUTES = 32;

function short(node: ts.Node): string {
  const text = node.getText().replace(/\s+/g, ' ');
  return text.length > 48 ? `${text.slice(0, 45)}...` : text;
}

/**
 * What the file does to the variable `variable` that `scope` declares, after
 * it is declared: properties set, and properties deleted. Only `scope` is
 * read, less any function or block inside it that declares the name again,
 * which holds another variable. One that is not a statement of the
 * declaring block itself may or may not run (it stands under a condition, in
 * a loop or in a function), and is marked `maybe`: it can take a proof away,
 * and it cannot give one.
 */
function laterSteps(variable: string, scope: ts.Node): Step[] {
  const steps: Step[] = [];
  withinDeclaration(scope, variable, (node) => {
    const maybe = !(node.parent && ts.isExpressionStatement(node.parent) && node.parent.parent === scope);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const name = memberOf(node.left, variable);
      if (name) steps.push({ kind: 'set', name, value: node.right, maybe });
      else if (ts.isElementAccessExpression(node.left) && node.left.expression.getText() === variable) {
        steps.push({ kind: 'unread', what: short(node) });
      }
    }
    if (ts.isDeleteExpression(node)) {
      const target = unwrap(node.expression);
      const name = memberOf(target, variable);
      if (name) steps.push({ kind: 'drop', name, what: short(node), maybe });
      else if (ts.isElementAccessExpression(target) && target.expression.getText() === variable) {
        steps.push({ kind: 'drop', name: undefined, what: short(node) });
      }
    }
    if (ts.isCallExpression(node) && node.expression.getText() === 'Object.assign'
      && node.arguments[0]?.getText() === variable) {
      steps.push({ kind: 'unread', what: short(node) });
    }
  });
  return steps;
}

/**
 * Each way the file builds the environment `expr` stands for, as the steps
 * that build it. An object literal is read property by property, a variable
 * at its declaration with what the file sets on it and deletes from it later,
 * a call of a function the file declares at each thing it returns, and a
 * conditional at both arms. Anything else is one `unread` step: a parameter,
 * a property of one, a call of a function the file does not declare, a
 * computed key.
 */
function envRoutes(expr: ts.Expression, depth = 0): Step[][] {
  const e = unwrap(expr);
  const unread = (): Step[][] => [[{ kind: 'unread', what: short(e) }]];
  if (depth > 8) return unread();
  if (e.getText() === 'process.env') return [[{ kind: 'worker' }]];
  if (ts.isObjectLiteralExpression(e)) {
    let routes: Step[][] = [[]];
    for (const p of e.properties) {
      let next: Step[][];
      const key = ts.isPropertyAssignment(p) ? keyName(p.name) : undefined;
      if (ts.isSpreadAssignment(p)) next = envRoutes(p.expression, depth + 1);
      else if (ts.isPropertyAssignment(p) && key) next = [[{ kind: 'set', name: key, value: p.initializer }]];
      else if (ts.isShorthandPropertyAssignment(p)) next = [[{ kind: 'set', name: p.name.text, value: p.name }]];
      else next = [[{ kind: 'unread', what: short(p) }]];
      routes = routes.flatMap((r) => next.map((n) => [...r, ...n]));
      if (routes.length > MAX_ROUTES) return unread();
    }
    return routes;
  }
  if (ts.isConditionalExpression(e)) return [...envRoutes(e.whenTrue, depth + 1), ...envRoutes(e.whenFalse, depth + 1)];
  if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
    || e.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
    return [...envRoutes(e.left, depth + 1), ...envRoutes(e.right, depth + 1)];
  }
  if (ts.isIdentifier(e)) {
    const rest = restOfProcessEnv(e.text, e);
    const { read, scope } = declared(e);
    const base: Step[][] = rest ? [[{ kind: 'worker' }]] : read ? envRoutes(read.expr, depth + 1) : unread();
    const later = laterSteps(e.text, rest ?? scope);
    return base.map((r) => [...r, ...later]);
  }
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) {
    const fn = declaredFunction(e.expression.text, e);
    const returns = fn ? returnedExpressions(fn) : [];
    if (returns.length === 0) return unread();
    const routes = returns.flatMap((r) => envRoutes(r.expr, depth + 1));
    return routes.length > MAX_ROUTES ? unread() : routes;
  }
  return unread();
}

/**
 * `given.OPENA2A_TELEMETRY ?? 'off'`: a helper's own choice of off, which
 * only a caller that names OPENA2A_TELEMETRY replaces. A caller that names it
 * with a value the CLI reads as on is reported at its call by
 * `turnsTelemetryOn`.
 */
function offUnlessNamed(value: ts.Expression): boolean {
  const e = unwrap(value);
  if (!ts.isBinaryExpression(e) || e.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionToken) return false;
  const left = unwrap(e.left);
  const right = unwrap(e.right);
  const named = ts.isPropertyAccessExpression(left) ? left.name.text
    : ts.isElementAccessExpression(left) && ts.isStringLiteralLike(left.argumentExpression) ? left.argumentExpression.text
      : undefined;
  return named === 'OPENA2A_TELEMETRY' && ts.isStringLiteralLike(right) && OPT_OUT.has(right.text.trim().toLowerCase());
}

/**
 * The verdict of one way an environment is built. OFF needs a proof the file
 * spells out: OPENA2A_TELEMETRY set to a value the CLI reads as off with
 * nothing unread after it, or the worker's environment or a marker with a
 * value the CLI reads as one, with nothing unread anywhere and no choice the
 * file does not spell out. A value the CLI reads as on is ON. An environment
 * a child_process call is handed whole, read to the end, with no marker and no
 * choice, is ON as well: telemetry is on by default. All else is UNKNOWN,
 * a marker whose value the file does not spell out among it.
 */
function routeVerdict(steps: Step[], whole: boolean): { verdict: Verdict; why: string } {
  const markers = new Set<string>();
  let worker = false;
  let choice: 'none' | 'off' | 'unread' = 'none';
  let on = false;
  let unread: string | undefined;
  let unreadMarker: string | undefined;
  for (const step of steps) {
    if (step.kind === 'worker') {
      worker = true;
      markers.add(WORKER_MARKER);
    } else if (step.kind === 'unread') {
      unread = step.what;
    } else if (step.kind === 'drop') {
      if (step.name === undefined) {
        markers.clear();
        unread = step.what;
      } else if (step.name === 'OPENA2A_TELEMETRY') {
        choice = 'none';
        if (!step.maybe) on = false;
      } else {
        markers.delete(step.name);
      }
    } else if (step.name === 'OPENA2A_TELEMETRY') {
      const values = spelled({ expr: step.value });
      const read = values.map((v) => v?.trim().toLowerCase());
      if (offUnlessNamed(step.value) || read.every((v) => v !== undefined && OPT_OUT.has(v))) {
        // An opt-out that may not run proves nothing, and takes nothing away.
        if (!step.maybe) {
          choice = 'off';
          on = false;
          unread = undefined;
        }
      } else if (read.some((v) => v !== undefined && OPT_IN.has(v))) on = true;
      else if (read.some((v) => v === undefined)) choice = 'unread';
      else choice = 'none';
    } else if (MARKER_NAMES.has(step.name)) {
      const values = spelled({ expr: step.value });
      if (values.every((v) => v !== undefined && automationMarker({ [step.name]: v }) !== undefined)) {
        if (!step.maybe) markers.add(step.name);
      } else {
        markers.delete(step.name);
        if (values.some((v) => v === undefined)) unreadMarker = step.name;
      }
    }
  }
  if (on) return { verdict: 'ON', why: 'OPENA2A_TELEMETRY is given a value the CLI reads as on' };
  if (choice === 'off' && !unread) return { verdict: 'OFF', why: 'OPENA2A_TELEMETRY is off' };
  if (unread) return { verdict: 'UNKNOWN', why: `\`${unread}\` is not spelled out here` };
  if (choice === 'unread') return { verdict: 'UNKNOWN', why: 'the value of OPENA2A_TELEMETRY is not spelled out here' };
  if (markers.size > 0) return { verdict: 'OFF', why: 'a marker is carried' };
  if (unreadMarker) return { verdict: 'UNKNOWN', why: `the value of ${unreadMarker} is not spelled out here` };
  if (whole && !worker) return { verdict: 'ON', why: 'the environment replaces the worker\'s and carries no marker and no OPENA2A_TELEMETRY choice' };
  return { verdict: 'UNKNOWN', why: 'no marker and no OPENA2A_TELEMETRY choice is spelled out here' };
}

/** The worst verdict over each way the environment is built: ON before UNKNOWN before OFF. */
function envVerdict(env: ts.Expression, whole: boolean): { verdict: Verdict; why: string } {
  const all = envRoutes(env).map((steps) => routeVerdict(steps, whole));
  return all.find((v) => v.verdict === 'ON') ?? all.find((v) => v.verdict === 'UNKNOWN') ?? all[0]
    ?? { verdict: 'UNKNOWN', why: 'the environment is not spelled out here' };
}

/**
 * The `env` an options object gives, read property by property so a later
 * one replaces an earlier one: an expression, 'none' when the object is read
 * to the end and gives none, or 'unread' when the object, or a spread after
 * its last `env`, is not spelled out in the file.
 */
function envOption(options: ts.Expression, depth = 0): ts.Expression | 'none' | 'unread' {
  const literal = literalOf({ expr: options });
  if (!literal || depth > 4) return 'unread';
  let env: ts.Expression | 'none' | 'unread' = 'none';
  for (const p of literal.obj.properties) {
    if (ts.isSpreadAssignment(p)) {
      const inner = envOption(p.expression, depth + 1);
      if (inner !== 'none') env = inner;
    } else if (ts.isPropertyAssignment(p) && keyName(p.name) === 'env') env = p.initializer;
    else if (ts.isShorthandPropertyAssignment(p) && p.name.text === 'env') env = p.name;
    else if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p) && !ts.isMethodDeclaration(p)) env = 'unread';
    else if (ts.isPropertyAssignment(p) && !keyName(p.name)) env = 'unread';
  }
  return env;
}

/**
 * Each spawn of the CLI in a test source, with its verdict.
 *
 * A spawn is a child_process call that names the CLI, and an object literal
 * with both `command` and `args` that names the CLI in either, which is how a
 * test hands the CLI to a transport that starts it (StdioClientTransport). A
 * child_process call with no options, or with options the file reads to the
 * end that give no `env`, inherits the worker's environment and is OFF. A
 * transport builds its own environment when it is given none, which this file
 * does not read: no `env` there is UNKNOWN.
 */
function spawnVerdicts(file: string): Site[] {
  const sf = parsed(file);
  if (!sf) throw new Error(`cannot read ${file}`);
  const rel = path.relative(REPO_ROOT, file).split(path.sep).join('/');
  const lines = sf.text.split('\n');
  const sites: Site[] = [];
  const add = (node: ts.Node, v: { verdict: Verdict; why: string }): void => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart()).line + 1;
    const problem = v.verdict === 'OFF' ? '' : `${v.verdict === 'ON' ? SPAWN_ON : SPAWN_UNKNOWN}: ${v.why}`;
    sites.push({ file: rel, line, source: (lines[line - 1] ?? '').trim(), verdict: v.verdict, problem });
  };
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && spawnsCli(node)) {
      const isExec = !SPAWN_CALL.test(node.expression.getText());
      const isFn = (a: ts.Expression) => ts.isArrowFunction(a) || ts.isFunctionExpression(a);
      const rest = node.arguments.slice(1).filter((a) => !isFn(a));
      // spawn(command, args, options) or spawn(command, options); exec(command, options).
      const options = isExec ? rest[0]
        : rest[1] ?? (rest[0] && !ts.isArrayLiteralExpression(unwrap(rest[0])) && literalOf({ expr: rest[0] }) ? rest[0] : undefined);
      const env = options ? envOption(options) : 'none';
      if (env === 'none') add(node, { verdict: 'OFF', why: 'no env is given' });
      else if (env === 'unread') add(node, { verdict: 'UNKNOWN', why: `the options \`${short(options!)}\` are not spelled out here` });
      else add(node, envVerdict(env, true));
    } else if (ts.isObjectLiteralExpression(node)) {
      const value = (name: string): ts.Expression | undefined => {
        for (const p of node.properties) {
          if (ts.isPropertyAssignment(p) && keyName(p.name) === name) return p.initializer;
          if (ts.isShorthandPropertyAssignment(p) && p.name.text === name) return p.name;
        }
        return undefined;
      };
      const command = value('command');
      const args = value('args');
      if (command && args && namesCli([command, args], node)) {
        const env = envOption(node);
        if (env === 'none') add(node, { verdict: 'UNKNOWN', why: 'no env is given, and what starts the CLI builds its own' });
        else if (env === 'unread') add(node, { verdict: 'UNKNOWN', why: 'the object is not spelled out here' });
        else add(node, envVerdict(env, false));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return sites;
}

/**
 * The spawns of the CLI this suite keeps although their verdict is ON or
 * UNKNOWN: the file, the trimmed source line the spawn starts on, and why.
 * Any other spawn that is not OFF fails the suite, and so does an entry here
 * that matches no such spawn.
 */
const TELEMETRY_NOT_OFF: readonly { file: string; line: string; why: string }[] = [
  {
    file: '__tests__/cli/exit-event-emission.test.ts',
    line: 'const r = spawnSync(process.execPath, [CLI, ...args], {',
    why: 'It counts the usage events a run builds, so it turns telemetry on and pins OPENA2A_TELEMETRY_URL to a loopback address.',
  },
  {
    file: '__tests__/cli/telemetry-on-findings.test.ts',
    line: 'const run = spawnSync(process.execPath, [CLI, \'secure\', path.join(base, \'proj\'), ...mode], {',
    why: 'It reads what a run with telemetry on prints beside its findings, with OPENA2A_TELEMETRY_URL pinned to a loopback address.',
  },
  {
    file: '__tests__/cli/telemetry-on-findings.test.ts',
    line: 'const run = spawnSync(process.execPath, [CLI, \'secure\', path.join(base, \'proj\')], {',
    why: 'The same measurement for the run without a mode flag, with OPENA2A_TELEMETRY_URL pinned to a loopback address.',
  },
  {
    file: '__tests__/cli/telemetry-disclosure-not-anonymous.test.ts',
    line: 'const res = spawnSync(process.execPath, [CLI_PATH, ...args], {',
    why: 'It reads what --help and --version disclose with telemetry on, off and unset, with OPENA2A_TELEMETRY_URL pinned to a loopback address where it is not off.',
  },
  {
    file: '__tests__/cli/version-stream-split.test.ts',
    line: 'const res = spawnSync(process.execPath, [CLI_PATH, flag], {',
    why: 'It reads the Telemetry line --version and --help print when telemetry is on, with OPENA2A_TELEMETRY_URL pinned to a loopback address.',
  },
  {
    file: '__tests__/harness/suite-sends-no-telemetry.test.ts',
    line: 'const r = spawnSync(process.execPath, [CLI, ...args], {',
    why: 'The `run` helper of this file: its callers hand it the environment with and without the markers to show the instrument sees an event, and it pins OPENA2A_TELEMETRY_URL to the discard port after whatever they pass.',
  },
  {
    file: '__tests__/harness/suite-sends-no-telemetry.test.ts',
    line: 'const r = spawnSync(process.execPath, [CLI, \'telemetry\', \'status\'], {',
    why: 'It reads what `telemetry status` prints under DO_NOT_TRACK with every marker removed, with OPENA2A_TELEMETRY_URL pinned to the discard port.',
  },
  {
    file: '__tests__/mcp/stdio-confinement-witness.test.ts',
    line: 'const transport = new StdioClientTransport({',
    why: 'The witness starts the server the way a host does, through the transport and with the environment a host hands it, and is kept as it is.',
  },
  {
    file: '__tests__/mcp/stdio-egress-witness.test.ts',
    line: 'const transport = new StdioClientTransport({',
    why: 'The witness measures what the run as shipped sends through a logging proxy, so no opt-out is added to its environment.',
  },
  {
    file: '__tests__/nanomind-core/daemon-lifecycle-spawn-path.test.ts',
    line: 'expect(resolveDaemonCommand(baseDir, \'/opt/node/bin/node\')).toEqual({',
    why: 'An expected value compared with what resolveDaemonCommand returns: the test starts no process.',
  },
  {
    file: '__tests__/helpers/collection-fixture/replaced-env.fixture.ts',
    line: 'spawnSync(process.execPath, [CLI, \'-V\'], { encoding: \'utf8\', timeout: 60_000, env: REPLACED_ENV });',
    why: 'A fixture another test loads to show work started with a replaced environment while a file is collected; the run is -V, which exits before a usage event is built.',
  },
  {
    file: '__tests__/cli/telemetry-off-under-automation-says-why.test.ts',
    line: 'const r = spawnSync(process.execPath, [CLI, ...args], { encoding: \'utf8\', timeout: 60_000, env });',
    why: 'It reads the reason the CLI prints when a marker alone keeps telemetry off, so it sets CI and takes OPENA2A_TELEMETRY out of the environment.',
  },
  {
    file: '__tests__/cli/fresh-install-walkthrough-1111.test.ts',
    line: 'const r = spawnSync(process.execPath, [CLI, ...args], { encoding: \'utf8\', timeout: 120_000, env });',
    why: 'The walkthrough runs the CLI as a fresh install has it, with OPENA2A_TELEMETRY taken out of the environment; the worker\'s test-runner marker stays in it.',
  },
  {
    file: '__tests__/nanomind-core/onnx-runtime-telemetry-off.test.ts',
    line: 'const res = spawnSync(process.execPath, [CLI, \'secure\', target, \'--json\'], {',
    why: 'It measures the model runtime\'s own telemetry with the CI markers removed, and leaves the environment of that measurement as it is; the worker\'s test-runner marker stays in it.',
  },
];

/** The spawns that are not OFF and not listed, and the listed entries no such spawn matches. */
function notOff(sites: readonly Site[], list: typeof TELEMETRY_NOT_OFF): { unlisted: string[]; unmatched: string[] } {
  const found = sites.filter((s) => s.verdict !== 'OFF');
  const listed = (s: Site) => list.some((e) => e.file === s.file && e.line === s.source);
  return {
    unlisted: found.filter((s) => !listed(s)).map((s) => `${s.file}:${s.line} ${s.problem} | ${s.source}`),
    unmatched: list.filter((e) => !found.some((s) => e.file === s.file && e.line === s.source))
      .map((e) => `${e.file} has no spawn of the CLI that is ON or UNKNOWN on the line: ${e.line}`),
  };
}

describe('a file left to the guard is still read by the rule that was here before (#963)', () => {
  it('each listed file exists, says why, is one the guard lets through only to a loopback address, and passes the earlier rule', () => {
    const all = testSources().map((f) => path.relative(REPO_ROOT, f).split(path.sep).join('/'));
    expect(READ_AS_IT_RUNS.map((e) => e.file)).toEqual([...new Set(READ_AS_IT_RUNS.map((e) => e.file))]);
    expect(READ_AS_IT_RUNS.length).toBeLessThanOrEqual(1);
    for (const entry of READ_AS_IT_RUNS) {
      expect(all, entry.file).toContain(entry.file);
      expect(entry.why.trim().length, entry.file).toBeGreaterThan(20);
      expect(GUARD_LETS_THROUGH.map((e) => e.file), entry.file).toContain(entry.file);
      expect(scan(path.join(REPO_ROOT, entry.file)).map((f) => `${f.file}:${f.line} ${f.problem}`)).toEqual([]);
    }
    // Only the two rules this change adds leave a listed file out.
    expect(all.length - sourcesOfTheNewRules().length).toBe(READ_AS_IT_RUNS.length);
  });

  it('the earlier rule reports a listed file that turns telemetry on without a loopback address beside it (non-vacuity)', () => {
    const dir = tempDir('hma-963-listed-');
    const copy = path.join(dir, path.basename(READ_AS_IT_RUNS[0].file));
    writeFileSync(copy, `${readFileSync(path.join(REPO_ROOT, READ_AS_IT_RUNS[0].file), 'utf8')}\nconst bare = { OPENA2A_TELEMETRY: 'on' };\n`);
    expect(scan(copy).map((f) => f.problem)).toEqual([
      'turns usage telemetry on without OPENA2A_TELEMETRY_URL set to a loopback address in the same object',
    ]);
  });
});

describe('each spawn of the CLI is shown to have usage telemetry off, or is listed (#963)', () => {
  it('a spawn of the CLI that is not shown to be off, and is not listed, fails here; so does a listed line no such spawn is on', () => {
    const { unlisted, unmatched } = notOff(sourcesOfTheNewRules().flatMap(spawnVerdicts), TELEMETRY_NOT_OFF);
    expect(unlisted).toEqual([]);
    expect(unmatched).toEqual([]);
  });

  // One table for every kind of place an environment reaches a spawn of the
  // CLI: each row is one line of a test file and the verdict it must get, or
  // '-' for a line that is no spawn of the CLI.
  it('each kind of environment a spawn of the CLI is handed gets its verdict: OFF, ON or UNKNOWN (non-vacuity)', () => {
    const rows: readonly (readonly [Verdict | '-', string])[] = [
      ['-', "const DEAD = 'http://127.0.0.1:9';"],
      ['-', "function cliEnv() { return { ...process.env, HOME: '' }; }"],
      ['-', "function bare() { return { PATH: '', HOME: '' }; }"],
      ['-', "function either(flag) { if (flag) return { ...process.env }; return opts.env; }"],
      ['-', "const { KEY: _k, ...restEnv } = process.env;"],
      ['-', "const offEnv = { PATH: '', OPENA2A_TELEMETRY: 'off' };"],
      // OFF: the worker's environment (no env, no options, the options read to
      // the end, process.env itself, a spread of it, the rest of it, a helper
      // of this file that returns it), a marker the CLI reads, and a spelled
      // opt-out, also after a spread the file does not spell out.
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure', '.']);"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure', '.'], { encoding: 'utf8', timeout: 5 });"],
      ['OFF', "execSync(`node ${CLI} secure .`);"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: process.env });"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, HOME: '' } });"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: restEnv });"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: cliEnv() });"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: { PATH: '', CI: 'true' } });"],
      ['OFF', "spawnSync(process.execPath, [CLI, 'secure'], { env: { PATH: '', OPENA2A_TELEMETRY: 'off' } });"],
      ['OFF', "const set = { PATH: '' }; set.OPENA2A_TELEMETRY = 'off'; spawnSync(process.execPath, [CLI, 'secure'], { env: set });"],
      ['OFF', "function quiet(args, extra) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, ...extra, OPENA2A_TELEMETRY: 'off' } }); }"],
      ['OFF', "function byDefault(args, given = {}) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, ...given, OPENA2A_TELEMETRY: given.OPENA2A_TELEMETRY ?? 'off' } }); }"],
      ['OFF', "new StdioClientTransport({ command: process.execPath, args: [CLI, 'mcp-serve'], env: { PATH: '', OPENA2A_TELEMETRY: 'off' } });"],
      ['OFF', "new StdioClientTransport({ command: process.execPath, args: [CLI, 'mcp-serve'], env: { ...process.env, HOME: '' } });"],
      // OFF: the rest of process.env with the opt-out assigned in the scope
      // that declares it, and a variable whose name a function inside
      // declares again for a variable of its own.
      ['OFF', "function restOff() { const { A: _a, ...mine } = process.env; mine.OPENA2A_TELEMETRY = 'off'; return spawnSync(process.execPath, [CLI, 'secure'], { env: mine }); }"],
      ['OFF', "const kept = { ...process.env, OPENA2A_TELEMETRY: 'off' }; function again() { const kept = {}; kept.OPENA2A_TELEMETRY = 'on'; return kept; } spawnSync(process.execPath, [CLI, 'secure'], { env: kept });"],
      // UNKNOWN: part of the environment comes from somewhere this file does
      // not spell out. A parameter spread in after the worker's environment,
      // a property of a parameter, a function the file does not declare, the
      // options themselves, a spread in the options, a spread after the
      // opt-out, a value of OPENA2A_TELEMETRY that is a parameter, names
      // deleted by a computed key, a helper with one return that is unread,
      // and a marker whose value is not spelled out.
      ['UNKNOWN', "function run(args, extra) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, ...extra } }); }"],
      ['UNKNOWN', "function runWith(args, opts) { return spawnSync(process.execPath, [CLI, ...args], { env: opts.env }); }"],
      ['UNKNOWN', "spawnSync(process.execPath, [CLI, 'secure'], { env: imported() });"],
      ['UNKNOWN', "function passed(args, options) { return spawnSync(process.execPath, [CLI, ...args], options); }"],
      ['UNKNOWN', "function spread(args, options) { return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', ...options }); }"],
      ['UNKNOWN', "function after(args, extra) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, OPENA2A_TELEMETRY: 'off', ...extra } }); }"],
      ['UNKNOWN', "function each(setting) { return spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: setting } }); }"],
      ['UNKNOWN', "const stripped = { ...process.env }; for (const name of NAMES) delete stripped[name]; spawnSync(process.execPath, [CLI, 'secure'], { env: stripped });"],
      ['UNKNOWN', "spawnSync(process.execPath, [CLI, 'secure'], { env: either(mode) });"],
      ['UNKNOWN', "function marked(value) { return spawnSync(process.execPath, [CLI, 'secure'], { env: { PATH: '', CI: value } }); }"],
      ['UNKNOWN', "execFile(process.execPath, [CLI, 'secure'], { env: given }, () => {});"],
      // UNKNOWN: the nearest declaration of the name is not one this file
      // spells out, whatever the top of the file declares under that name: a
      // parameter called as a function, and an element of a binding pattern.
      ['UNKNOWN', "function called(cliEnv) { return spawnSync(process.execPath, [CLI, 'secure'], { env: cliEnv() }); }"],
      ['UNKNOWN', "function element(opts) { const { offEnv } = opts; return spawnSync(process.execPath, [CLI, 'secure'], { env: offEnv }); }"],
      // UNKNOWN: the CLI handed to a transport that starts it. With no env the
      // transport builds its own; with one, the same proof is asked for.
      ['UNKNOWN', "new StdioClientTransport({ command: process.execPath, args: [CLI, 'mcp-serve'], env: { PATH: '' } });"],
      ['UNKNOWN', "new StdioClientTransport({ command: process.execPath, args: [CLI, 'mcp-serve'] });"],
      ['UNKNOWN', "const command = process.execPath; const transport = new StdioClientTransport({ command, args: [BUILT_CLI, 'mcp-serve', '--root', root], cwd });"],
      ['UNKNOWN', "function session(cliPath, home) { return new StdioClientTransport({ command: process.execPath, args: [cliPath, 'mcp-serve'], env: { PATH: process.env.PATH ?? '', HOME: home } }); }"],
      ['UNKNOWN', "const params = { command: BIN, args: ['mcp-serve'], env: opts.env };"],
      // ON: a value the CLI reads as on, wherever it is spelled, also under a
      // condition that a later branch seems to undo, and an environment a
      // child_process call is handed whole with no marker and no choice, or
      // with a choice of off that may not run.
      ['ON', "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DEAD } });"],
      ['ON', "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: mode ? '1' : 'off', OPENA2A_TELEMETRY_URL: DEAD } });"],
      ['ON', "function onWith(extra) { return spawnSync(process.execPath, [CLI, 'secure'], { env: { ...extra, OPENA2A_TELEMETRY: 'yes', OPENA2A_TELEMETRY_URL: DEAD } }); }"],
      ['ON', "const picked = { ...process.env }; if (mode === 'off') picked.OPENA2A_TELEMETRY = 'off'; else if (mode === 'on') picked.OPENA2A_TELEMETRY = 'on'; else delete picked.OPENA2A_TELEMETRY; spawnSync(process.execPath, [CLI, 'secure'], { env: picked });"],
      ['ON', "const perhaps = { PATH: '' }; if (mode) perhaps.OPENA2A_TELEMETRY = 'off'; spawnSync(process.execPath, [CLI, 'secure'], { env: perhaps });"],
      ['ON', "spawnSync(process.execPath, [CLI, 'secure'], { env: { PATH: '', HOME: '' } });"],
      ['ON', "spawnSync(process.execPath, [CLI, 'secure'], { env: bare() });"],
      // ON: a function's own variable, named as the rest of process.env is
      // at the top of the file. The line under it takes the marker out of
      // another variable of that name, and the spawn handed the one at the
      // top stays OFF.
      ['ON', "function own() { const restEnv = { PATH: '' }; return spawnSync(process.execPath, [CLI, 'secure'], { env: restEnv }); }"],
      ['-', "function less() { const restEnv = { ...process.env }; delete restEnv.VITEST; return restEnv; }"],
      ['ON', "new StdioClientTransport({ command: process.execPath, args: [CLI, 'mcp-serve'], env: { PATH: '', OPENA2A_TELEMETRY: 'true', OPENA2A_TELEMETRY_URL: DEAD } });"],
      // No spawn of the CLI: another child, and another server.
      ['-', "spawnSync(process.execPath, ['-e', 'fetch(url)'], { env: opts.env });"],
      ['-', "new StdioClientTransport({ command: 'npx', args: ['some-server'], env: { PATH: '' } });"],
    ];
    const dir = tempDir('hma-963-verdict-');
    const file = path.join(dir, 'table.test.ts');
    writeFileSync(file, `${rows.map(([, line]) => line).join('\n')}\n`);
    const sites = spawnVerdicts(file);
    expect(sites.map((s) => `${s.line} ${s.verdict}`))
      .toEqual(rows.flatMap(([verdict], i) => (verdict === '-' ? [] : [`${i + 1} ${verdict}`])));
    // Each verdict that is not OFF has its own words, and OFF has none.
    for (const s of sites) {
      const words = s.verdict === 'ON' ? SPAWN_ON : s.verdict === 'UNKNOWN' ? SPAWN_UNKNOWN : '';
      expect(s.problem.startsWith(words) && (words !== '' || s.problem === ''), `${s.line} ${s.problem}`).toBe(true);
      expect(s.source).toBe(rows[s.line - 1][1]);
    }
    // With an empty list each ON and UNKNOWN row is reported, and no OFF row.
    expect(notOff(sites, []).unlisted.length).toBe(rows.filter(([verdict]) => verdict === 'ON' || verdict === 'UNKNOWN').length);
  });

  it('a listed line takes only its own spawn off the report, and a listed line no ON or UNKNOWN spawn is on fails', () => {
    const dir = tempDir('hma-963-list-');
    const file = path.join(dir, 'listed.test.ts');
    const unknown = "function run(args, extra) { return spawnSync(process.execPath, [CLI, ...args], { env: { ...process.env, ...extra } }); }";
    const on = "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'on' } });";
    const off = "spawnSync(process.execPath, [CLI, 'secure'], { env: { ...process.env, OPENA2A_TELEMETRY: 'off' } });";
    writeFileSync(file, `${[unknown, on, off].join('\n')}\n`);
    const rel = path.relative(REPO_ROOT, file).split(path.sep).join('/');
    const sites = spawnVerdicts(file);
    const entry = (line: string) => ({ file: rel, line, why: 'a test of the list' });

    const none = notOff(sites, []);
    expect(none.unlisted.map((u) => u.slice(0, u.indexOf(':', rel.length + 1)))).toEqual([`${rel}:1 ${SPAWN_UNKNOWN}`, `${rel}:2 ${SPAWN_ON}`]);
    expect(none.unmatched).toEqual([]);

    const one = notOff(sites, [entry(unknown)]);
    expect(one.unlisted).toHaveLength(1);
    expect(one.unlisted[0].startsWith(`${rel}:2 ${SPAWN_ON}`)).toBe(true);
    expect(one.unmatched).toEqual([]);

    expect(notOff(sites, [entry(unknown), entry(on)])).toEqual({ unlisted: [], unmatched: [] });
    // A line that is not in the file, a line whose spawn is OFF, and the
    // right line under another file's name: each is an entry that matches
    // nothing, and each fails.
    expect(notOff(sites, [entry(unknown), entry(on), entry("spawnSync(process.execPath, [CLI, 'gone']);")]).unmatched).toHaveLength(1);
    expect(notOff(sites, [entry(unknown), entry(on), entry(off)]).unmatched).toHaveLength(1);
    const elsewhere = notOff(sites, [{ ...entry(unknown), file: 'elsewhere.test.ts' }, entry(on)]);
    expect(elsewhere.unmatched).toHaveLength(1);
    expect(elsewhere.unlisted).toHaveLength(1);
  });

  it('the list has one entry for each line, and each entry says why', () => {
    const keys = TELEMETRY_NOT_OFF.map((e) => `${e.file} | ${e.line}`);
    expect(keys).toEqual([...new Set(keys)]);
    for (const e of TELEMETRY_NOT_OFF) expect(e.why.trim().length, keys[TELEMETRY_NOT_OFF.indexOf(e)]).toBeGreaterThan(20);
  });
});

describe('no test spawns the CLI with usage telemetry on, but the files that measure the event (#963)', () => {
  it('a spawn of the CLI with usage telemetry turned on, outside the files that measure the event, fails here', () => {
    const findings = sourcesOfTheNewRules().flatMap(turnsTelemetryOn)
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

  // The rule answers for the declaration a name stands for where the spawn
  // is written, and reads what is assigned to that variable only.
  it('the rule reads the declaration a spawn is handed, not another of its name (non-vacuity)', () => {
    const dir = tempDir('hma-963-on-declaration-');
    const file = path.join(dir, 'named.test.ts');
    writeFileSync(file, [
      "function quiet() { return { ...process.env, OPENA2A_TELEMETRY: 'off' }; }",
      // Line 2 is a problem: `quiet` is the function's parameter, not the
      // helper of line 1, so nothing shows the opt-out beside the marker
      // that is taken out.
      "function viaParameter(quiet) { const env = { ...quiet() }; delete env.VITEST; return spawnSync(process.execPath, [CLI, 'secure'], { env }); }",
      // Line 3 is not: the helper of line 1 is what the name stands for.
      "function viaHelper() { const env = { ...quiet() }; delete env.VITEST; return spawnSync(process.execPath, [CLI, 'secure'], { env }); }",
      // Lines 4 and 5 are not: telemetry is turned on, and the marker taken
      // out, for the variable a function inside declares under the same name.
      "const mine = { ...process.env }; function on() { const mine = {}; mine.OPENA2A_TELEMETRY = 'on'; return mine; } spawnSync(process.execPath, [CLI, 'secure'], { env: mine });",
      "const whole = { ...process.env }; function less() { const whole = {}; delete whole.VITEST; return whole; } spawnSync(process.execPath, [CLI, 'secure'], { env: whole });",
      // Lines 6 and 7 are problems: the same two, done to the variable the
      // spawn is handed, in a function that does not declare the name again.
      "const shared = { ...process.env }; function turnOn() { shared.OPENA2A_TELEMETRY = 'on'; } spawnSync(process.execPath, [CLI, 'secure'], { env: shared });",
      "const stripped = { ...process.env }; function strip() { delete stripped.VITEST; } spawnSync(process.execPath, [CLI, 'secure'], { env: stripped });",
      '',
    ].join('\n'));
    expect(turnsTelemetryOn(file).map((f) => `${f.line} ${f.problem}`)).toEqual([
      `2 ${NOT_LOCAL}`,
      `6 ${NOT_LOCAL}`,
      `7 ${NOT_LOCAL}`,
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
  // argument, and one spawn takes `withoutMarkers()` itself: each is seen, and
  // each kept on this machine.
  it('this file\'s own runs with telemetry on are seen through its helper, and pinned to a loopback address', () => {
    const self = path.join(REPO_ROOT, '__tests__', 'harness', 'suite-sends-no-telemetry.test.ts');
    const text = readFileSync(self, 'utf8').split('\n');
    const found = turnsTelemetryOn(self);
    expect(found.map((f) => f.problem).filter((p) => p !== TURNED_ON)).toEqual([]);
    expect(found.map((f) => text[f.line - 1].trim())).toEqual([
      "const r = run(['secure', project()], withoutMarkers());",
      "expect(run(['--version'], withoutMarkers()).stderr).toMatch(/Telemetry: on/);",
      "const r = run(['secure', project()], { ...inherited(), OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD });",
      // The DO_NOT_TRACK cells: the same helper, with the markers removed or
      // OPENA2A_TELEMETRY=on beside the variable under test.
      "const r = run(['secure', project()], { ...withoutMarkers(), DO_NOT_TRACK: '1' });",
      "const r = run(['secure', project()], {",
      "const r = run(['secure', project()], { ...withoutMarkers(), DO_NOT_TRACK: '0' });",
      "const r = run(['secure', project()], {",
      "const plain = run(['--version'], { ...withoutMarkers(), DO_NOT_TRACK: '1' });",
      "const optedIn = run(['--version'], {",
      "expect(run(['--version'], { ...withoutMarkers(), DO_NOT_TRACK: '0' }).stderr).toMatch(/Telemetry: on/);",
      'env: {',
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

  // What the scan reports for a script that spreads the rest of process.env,
  // as it did before this file read a test's spawns more closely: an opt-out
  // assigned to the rest variable afterwards, under a condition or not, is
  // not read, and neither is one spread in or chosen under a condition.
  it('a child environment that spreads the rest of process.env is reported, whether an opt-out is assigned to it afterwards or set under a condition', () => {
    const dir = tempDir('hma-963-scripts-rest-');
    const spawnWith = (env: string): string => `return spawnSync(process.execPath, [CLI, 'secure', '.'], { env: ${env} }); }`;
    writeFileSync(path.join(dir, 'spreads-rest.mjs'), [
      "const CLI = path.join(ROOT, 'dist', 'cli.js');",
      `function bare() { const { A: _a, ...rest } = process.env; ${spawnWith("{ ...rest, HOME: '' }")}`,
      `function assigned() { const { B: _b, ...rest } = process.env; rest.OPENA2A_TELEMETRY = 'off'; ${spawnWith("{ ...rest, HOME: '' }")}`,
      `function underCondition(quiet) { const { C: _c, ...rest } = process.env; if (quiet) rest.OPENA2A_TELEMETRY = 'off'; ${spawnWith("{ ...rest, HOME: '' }")}`,
      `function inOneArm(quiet) { const { D: _d, ...rest } = process.env; if (quiet) { rest.OPENA2A_TELEMETRY = 'off'; } else { rest.HOME = ''; } ${spawnWith('{ ...rest }')}`,
      `function spreadUnderCondition(quiet) { const { E: _e, ...rest } = process.env; ${spawnWith("{ ...rest, ...(quiet ? { OPENA2A_TELEMETRY: 'off' } : {}) }")}`,
      `function chosenUnderCondition(quiet) { const { F: _f, ...rest } = process.env; ${spawnWith("{ ...rest, OPENA2A_TELEMETRY: quiet ? 'off' : 'on' }")}`,
      "const { G: _g, ...rest } = process.env; rest.OPENA2A_TELEMETRY = 'off';",
      `function atTheTop() { ${spawnWith("{ ...rest, HOME: '' }")}`,
      // Not a problem, here as on the lines above: off spelled out in the
      // object itself, after the spread.
      `function spelledOut() { const { H: _h, ...rest } = process.env; ${spawnWith("{ ...rest, OPENA2A_TELEMETRY: 'off' }")}`,
      '',
    ].join('\n'));
    const scripts = cliScripts(dir);
    expect(scripts.map((f) => path.basename(f))).toEqual(['spreads-rest.mjs']);
    expect(scanScript(scripts[0]).map((f) => `${f.line} ${f.problem}`)).toEqual(
      [2, 3, 4, 5, 6, 7, 9].map((line) => `${line} builds a child environment without OPENA2A_TELEMETRY set to off`),
    );
  });
});
