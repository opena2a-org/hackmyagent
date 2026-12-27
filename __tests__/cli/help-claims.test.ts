/**
 * A help line is a claim, and two help texts never make different claims
 * about one command.
 *
 * Two claims are held here, over every help text and every printed line of
 * the program rather than over a list of them:
 *
 * 1. `attack --local` tests no agent. The attack command's own help says so
 *    ("--local does NOT test an agent"), while the main help listed it as
 *    "Red-team with N payloads" and a next-step line after a clean scan
 *    labelled it "Red-team test". No line that names `--local` may call it a
 *    red-team or a test.
 *
 * 2. Static and semantic checks are cited apart. The sum of the layers stays
 *    in `check-metadata --json` (`totalChecks`) for programs; no help or
 *    summary line prints it as "N checks".
 *
 * Two instruments, because neither sees everything:
 *
 *  - the real Commander program from src/cli.ts, walked over every registered
 *    command (hidden and nested ones included) and rendered, so a help line
 *    is read as a user reads it;
 *  - every string and template literal under src/, with the check counts
 *    filled in, so a summary line printed on a branch no test runs is read
 *    too.
 *
 * A new command, a new help line or a new printed line is covered without
 * being named here.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import ts from 'typescript';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import * as path from 'node:path';
import { Command } from 'commander';
import { getCheckCounts } from '../../src/hardening/taxonomy';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = path.join(__dirname, '..', '..');
const SRC_ROOT = path.join(REPO_ROOT, 'src');
const COUNTS = getCheckCounts();

// ── The two rules, as functions of one line ─────────────────────────────

/** `--local` as a whole flag. Only the attack command registers one. */
const NAMES_LOCAL = /(?<![\w-])--local(?![\w-])/;

/** Words that say `--local` is NOT a test. Taken out before the claim is looked for. */
const DENIALS = [
  /\b(?:does|do|did)\s+not\s+test\b/gi,
  /\btests?\s+no\s+agents?\b/gi,
  /\bno\s+agent\s+is\s+tested\b/gi,
  /\bnot\s+a\s+(?:red[- ]?team|test)\b/gi,
];

/** Words that call something a red-team or a test. */
const CLAIMS = /\bred[- ]?team|\b(?:pen[- ]?)?test(?:s|ed|ing)?\b/i;

/** True when a line names `--local` and calls it a red-team or a test. */
function callsLocalATest(line: string): boolean {
  if (!NAMES_LOCAL.test(line)) return false;
  let rest = line;
  for (const denial of DENIALS) rest = rest.replace(denial, ' ');
  return CLAIMS.test(rest);
}

/** True when a line prints `total` as a count of checks: "N checks", "N security checks", "N check IDs". */
function printsTotalAsChecks(line: string, total: number): boolean {
  return new RegExp(`(?<![\\d.,])${total}(?![\\d.,]*\\d)\\s+(?:[A-Za-z-]+\\s+){0,2}checks?\\b`, 'i').test(line);
}

interface Offence {
  where: string;
  rule: 'local-called-a-test' | 'total-as-checks';
  line: string;
}

/** Every line of `text` that breaks a rule, each reported once. `where` names the place of line `index`. */
function offencesIn(where: (index: number) => string, text: string, total: number): Offence[] {
  const out = new Map<string, Offence>();
  text.split('\n').forEach((raw, index) => {
    const line = raw.trim();
    if (line === '') return;
    const found: Offence[] = [];
    if (callsLocalATest(line)) found.push({ where: where(index), rule: 'local-called-a-test', line });
    if (printsTotalAsChecks(line, total)) found.push({ where: where(index), rule: 'total-as-checks', line });
    // A help text is rendered twice (see renderHelp); one line is one offence.
    for (const offence of found) {
      const key = `${offence.rule}\0${offence.line}`;
      if (!out.has(key)) out.set(key, offence);
    }
  });
  return [...out.values()];
}

const show = (offences: Offence[]): string =>
  offences.map((o) => `  [${o.rule}] ${o.where}: ${o.line}`).join('\n');

// ── Instrument 1: every help text, rendered ─────────────────────────────

interface Walked {
  /** argv path from the root, e.g. ['eval', 'oracle']; [] for the root. */
  path: string[];
  command: Command;
  help: string;
}

let root: Command | undefined;
let walked: Walked[] = [];

const saved = {
  argv: process.argv,
  exit: process.exit,
  home: process.env.HOME,
  telemetry: process.env.OPENA2A_TELEMETRY,
  stdoutWrite: process.stdout.write,
  stderrWrite: process.stderr.write,
  showHelpAfterError: Command.prototype.showHelpAfterError,
};

/** Commands whose printed help came from the built CLI; see `renderHelp`. */
const printedByBuiltCli: string[] = [];

/**
 * `--help` of one command from the built CLI. For a command whose help block
 * loads a built module by its `.js` name, which only exists beside the build.
 */
function builtCliHelp(argvPath: string[]): string {
  assertDistFresh();
  const res = spawnSync(process.execPath, [BUILT_CLI, ...argvPath, '--help'], {
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('help-claims-spawn-home-') },
  });
  if (res.status !== 0 || !res.stdout.includes('Usage:')) {
    throw new Error(`${argvPath.join(' ')} --help did not print help from the built CLI (exit ${res.status}): ${res.stderr}`);
  }
  return res.stdout;
}

/**
 * A command's help, twice over: once at a width nothing wraps at, so a claim
 * is never split across two lines, and once as `--help` prints it, which adds
 * the blocks registered with `addHelpText`.
 */
function renderHelp(command: Command, argvPath: string[]): string {
  const helper = command.createHelp();
  helper.helpWidth = 100_000;
  const unwrapped = helper.formatHelp(command, helper);

  const chunks: string[] = [];
  const swallow = process.stdout.write;
  process.stdout.write = ((chunk: string | Uint8Array) => {
    chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stdout.write;
  let printed: string;
  try {
    command.outputHelp();
    printed = chunks.join('');
  } catch {
    // The block could not be built from source. Read it from the build
    // instead of leaving it unread.
    printedByBuiltCli.push(argvPath.join(' '));
    printed = builtCliHelp(argvPath);
  } finally {
    process.stdout.write = swallow;
  }
  return `${unwrapped}\n${printed}`;
}

function walk(command: Command, crumbs: string[]): Walked[] {
  const self: Walked = { path: crumbs, command, help: renderHelp(command, crumbs) };
  return [self, ...command.commands.flatMap((c) => walk(c as Command, [...crumbs, c.name()]))];
}

beforeAll(async () => {
  // src/cli.ts does not export its program. `showHelpAfterError` is called
  // once there, on the root, right after construction; that call hands the
  // root over. The entry code is made inert for the import: a two-entry argv
  // prints help instead of dispatching, `process.exit` does nothing, and the
  // streams are swallowed.
  const captured: Command[] = [];
  Command.prototype.showHelpAfterError = function (this: Command, ...args: [(string | boolean)?]) {
    captured.push(this);
    return saved.showHelpAfterError.apply(this, args);
  };
  process.argv = [process.argv[0], 'cli.ts'];
  process.exit = (() => undefined as never) as typeof process.exit;
  process.env.HOME = tempDir('help-claims-home-');
  process.env.OPENA2A_TELEMETRY = 'off';
  process.stdout.write = (() => true) as typeof process.stdout.write;
  process.stderr.write = (() => true) as typeof process.stderr.write;

  await import('../../src/cli');

  // `telemetry` is the one command registered after the entry code's first
  // `await`; once it is there, registration is complete.
  const complete = () => captured[0]?.commands.some((c) => c.name() === 'telemetry') ?? false;
  for (let waited = 0; !complete() && waited < 10_000; waited += 25) {
    await new Promise((r) => setTimeout(r, 25));
  }
  // Let the entry code's own help print land while the streams are swallowed.
  await new Promise((r) => setTimeout(r, 250));

  root = captured[0];
  walked = root ? walk(root, []) : [];
}, 120_000);

afterAll(() => {
  process.argv = saved.argv;
  process.exit = saved.exit;
  if (saved.home === undefined) delete process.env.HOME;
  else process.env.HOME = saved.home;
  if (saved.telemetry === undefined) delete process.env.OPENA2A_TELEMETRY;
  else process.env.OPENA2A_TELEMETRY = saved.telemetry;
  process.stdout.write = saved.stdoutWrite;
  process.stderr.write = saved.stderrWrite;
  Command.prototype.showHelpAfterError = saved.showHelpAfterError;
});

const label = (w: Walked): string => (w.path.length === 0 ? '--help' : `${w.path.join(' ')} --help`);
const helpOf = (...argvPath: string[]): string =>
  walked.find((w) => w.path.join(' ') === argvPath.join(' '))?.help ?? '';

// ── Instrument 2: every string the source can print, counts filled in ────

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(full));
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts') && !entry.name.endsWith('.test.ts')) out.push(full);
  }
  return out;
}

interface SourceScan {
  offences: Offence[];
  /** String and template literals read. */
  literals: number;
  /** `${…}` spans that resolved to a check count. */
  resolved: number;
}

/**
 * Reads every string and template literal of one source text. A `${…}` that
 * is a check count (a property of `getCheckCounts()`, a constant bound to
 * one, or a sum or difference of them) is replaced by its number, so
 * `${CHECK_COUNTS.total} checks` reads as a user would see it; any other
 * `${…}` is left as a mark that holds no digit.
 */
function scanSource(where: string, text: string, counts: Record<string, number>): SourceScan {
  const source = ts.createSourceFile(where, text, ts.ScriptTarget.Latest, true);
  const countObjects = new Set<string>();
  const countNumbers = new Map<string, number>();

  const isCountsCall = (e: ts.Expression): boolean =>
    ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'getCheckCounts';
  const valueOf = (e: ts.Expression): number | undefined => {
    if (ts.isParenthesizedExpression(e)) return valueOf(e.expression);
    if (ts.isIdentifier(e)) return countNumbers.get(e.text);
    if (ts.isPropertyAccessExpression(e)
      && ((ts.isIdentifier(e.expression) && countObjects.has(e.expression.text)) || isCountsCall(e.expression))) {
      return counts[e.name.text];
    }
    if (ts.isBinaryExpression(e)) {
      const left = valueOf(e.left);
      const right = valueOf(e.right);
      if (left === undefined || right === undefined) return undefined;
      if (e.operatorToken.kind === ts.SyntaxKind.PlusToken) return left + right;
      if (e.operatorToken.kind === ts.SyntaxKind.MinusToken) return left - right;
    }
    return undefined;
  };

  // Names bound to the counts. Twice, so a constant declared from another
  // constant resolves whatever the order.
  for (let pass = 0; pass < 2; pass++) {
    (function bind(node: ts.Node): void {
      if (ts.isVariableDeclaration(node) && node.initializer) {
        if (ts.isIdentifier(node.name)) {
          if (isCountsCall(node.initializer)) countObjects.add(node.name.text);
          else {
            const value = valueOf(node.initializer);
            if (value !== undefined) countNumbers.set(node.name.text, value);
          }
        } else if (ts.isObjectBindingPattern(node.name)
          && (isCountsCall(node.initializer)
            || (ts.isIdentifier(node.initializer) && countObjects.has(node.initializer.text)))) {
          for (const element of node.name.elements) {
            const property = element.propertyName ?? element.name;
            if (ts.isIdentifier(property) && ts.isIdentifier(element.name) && counts[property.text] !== undefined) {
              countNumbers.set(element.name.text, counts[property.text]);
            }
          }
        }
      }
      ts.forEachChild(node, bind);
    })(source);
  }

  const scan: SourceScan = { offences: [], literals: 0, resolved: 0 };
  const read = (node: ts.Node, rendered: string): void => {
    scan.literals++;
    const { line } = source.getLineAndCharacterOfPosition(node.getStart());
    // A line break inside a template literal is a line break in the file; one
    // written as `\n` in a quoted string is not.
    const spansLines = !ts.isStringLiteral(node);
    scan.offences.push(...offencesIn((index) => `${where}:${line + 1 + (spansLines ? index : 0)}`, rendered, counts.total));
  };
  (function visit(node: ts.Node): void {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      read(node, node.text);
    } else if (ts.isTemplateExpression(node)) {
      let rendered = node.head.text;
      for (const span of node.templateSpans) {
        const value = valueOf(span.expression);
        if (value !== undefined) scan.resolved++;
        rendered += `${value ?? '‹…›'}${span.literal.text}`;
      }
      read(node, rendered);
    }
    ts.forEachChild(node, visit);
  })(source);
  return scan;
}

// ── The lines this change replaced, kept as the measure of the rules ────

const OLD_ATTACK_EXAMPLE = '  $ hackmyagent attack --local                 Red-team with 164 payloads';
const OLD_NEXT_STEP = '  Red-team test:        hackmyagent attack --local';

describe('the two rules read a line the way a person does', () => {
  it('a line that calls --local a red-team or a test is caught, and a denial is not', () => {
    expect(callsLocalATest(OLD_ATTACK_EXAMPLE)).toBe(true);
    expect(callsLocalATest(OLD_NEXT_STEP)).toBe(true);
    expect(callsLocalATest('  $ hackmyagent attack --local    Test your agent offline')).toBe(true);
    expect(callsLocalATest('  --local    Pen-testing without a network')).toBe(true);

    expect(callsLocalATest('--local does NOT test an agent. It generates and parses payloads against a')).toBe(false);
    expect(callsLocalATest('  $ hackmyagent attack --local   Generates and parses payloads against a simulated response; tests no agent')).toBe(false);
    expect(callsLocalATest('  --local    Generate payloads only — no agent is contacted, so no risk score is reported')).toBe(false);
    // A denial does not excuse a claim made beside it.
    expect(callsLocalATest('--local does not test an agent; it is a red-team of the prompt')).toBe(true);
    // Another flag is not this flag, and a line that names no --local is not about it.
    expect(callsLocalATest('  --local-only    Red-team from a local file')).toBe(false);
    expect(callsLocalATest('  $ hackmyagent attack https://api.example.com   Red-team an agent at its endpoint')).toBe(false);
  });

  it('a line that prints the total as a count of checks is caught, and the parts are not', () => {
    const { total, static: staticChecks, semantic } = COUNTS;
    expect(printsTotalAsChecks(`  $ hackmyagent secure    Full project scan (${total} checks)`, total)).toBe(true);
    expect(printsTotalAsChecks(`Performs ${total} security checks across 81 categories:`, total)).toBe(true);
    expect(printsTotalAsChecks(`    hackmyagent_scan       — ${total} checks + structural analysis (read-only)`, total)).toBe(true);
    expect(printsTotalAsChecks(`  All ${total} check IDs:  hackmyagent check-metadata --json`, total)).toBe(true);

    expect(printsTotalAsChecks(`Full project scan (${staticChecks} static checks, ${semantic} semantic checks)`, total)).toBe(false);
    // The total inside a longer number is another number.
    expect(printsTotalAsChecks(`${total}0 checks`, total)).toBe(false);
    expect(printsTotalAsChecks(`1${total} checks`, total)).toBe(false);
    expect(printsTotalAsChecks(`1,${total} checks`, total)).toBe(false);
  });

  it('the source reading resolves a count however it is spelled, and reads the old next-step line', () => {
    const planted = [
      'const C = getCheckCounts();',
      'const T = C.total;',
      'const { total: renamed } = getCheckCounts();',
      'console.log(`a: ${T} checks`);',
      'console.log(`b: ${C.total} security checks across ${C.totalCategories} categories`);',
      'console.log(`c: ${getCheckCounts().total} checks`);',
      'console.log(`d: ${renamed} checks`);',
      'console.log(`e: ${C.static + C.semantic + C.structural} checks`);',
      'console.log(`f: ${C.static} static checks, ${C.semantic} semantic checks`);',
      'console.log(`g: ${findings.length} checks`);',
      'console.log(`  ${colors.cyan}Red-team test:${RESET()}        ${CLI_PREFIX} attack --local`);',
      '// a comment may say that attack --local was once called a red-team test',
    ].join('\n');
    const scan = scanSource('planted.ts', planted, { ...COUNTS });
    expect(scan.offences.map((o) => `${o.where} ${o.rule} ${o.line.slice(0, 2)}`)).toEqual([
      'planted.ts:4 total-as-checks a:',
      'planted.ts:5 total-as-checks b:',
      'planted.ts:6 total-as-checks c:',
      'planted.ts:7 total-as-checks d:',
      'planted.ts:8 total-as-checks e:',
      'planted.ts:11 local-called-a-test ‹…',
    ]);
    // A template literal reports the line the words are on, not the line it opens on.
    const block = scanSource('block.ts', 'const C = getCheckCounts();\nconst help = `Examples:\n  first\n  ${C.total} checks\n`;', { ...COUNTS });
    expect(block.offences.map((o) => o.where)).toEqual(['block.ts:4']);
  });
});

describe('no help text contradicts the attack command about --local', () => {
  it('the walk reaches the real program: root, hidden and nested commands, and the blocks added around help', () => {
    // Non-vacuity for every assertion below: over an empty walk they all hold.
    expect(root, 'src/cli.ts no longer constructs its program the way this capture expects').toBeDefined();
    const names = walked.map((w) => w.path.join(' '));
    expect(names.length).toBeGreaterThan(25);
    expect(names).toContain(''); // the root
    expect(names).toContain('attack');
    expect(names).toContain('secure-openclaw'); // hidden
    expect(names).toContain('eval oracle'); // nested
    expect(names).toContain('telemetry'); // registered after the first await
    expect(walked.every((w) => w.help.includes('Usage:'))).toBe(true);
    // Blocks added with addHelpText are read, not only the description.
    expect(helpOf()).toContain('Quick start:');
    expect(helpOf()).toContain('Telemetry:');
    // A help block that only the build can render was read from the build,
    // and it is the exception: the rest was rendered from the source.
    expect(printedByBuiltCli.length).toBeLessThan(walked.length / 10);
  });

  it('the attack command keeps its statement', () => {
    expect(helpOf('attack')).toContain('--local does NOT test an agent. It generates and parses payloads against a');
  });

  it('no help text calls --local a red-team or a test of an agent', () => {
    const offences = walked.flatMap((w) => offencesIn(() => label(w), w.help, COUNTS.total))
      .filter((o) => o.rule === 'local-called-a-test');
    expect(offences, `a help line calls --local a red-team or a test, which the attack command's help denies:\n${show(offences)}`).toEqual([]);
  });

  it('the main help says what --local does in the attack command\'s words, and shows a run against an endpoint', () => {
    // The program's own examples. The main help also lists every command with
    // its description, so the rendered text holds the attack command's
    // examples too; those are read by the rule above.
    const examples = root!.description().split('\n').filter((l) => /^\s*\$ \S+ attack\b/.test(l));
    expect(examples.every((l) => helpOf().includes(l))).toBe(true);
    const local = examples.filter((l) => NAMES_LOCAL.test(l));
    expect(local).toHaveLength(1);
    expect(local[0]).toMatch(/Generates and parses payloads against a simulated response; tests no agent$/);

    // The endpoint form is one the attack command's own examples document.
    const endpoint = examples.filter((l) => !NAMES_LOCAL.test(l));
    expect(endpoint).toHaveLength(1);
    const run = /\$ \S+ (attack https?:\/\/\S+)/.exec(endpoint[0]);
    expect(run, `no endpoint run on: ${endpoint[0]}`).not.toBeNull();
    const documented = helpOf('attack').split('\n').map((l) => /\$ \S+ (attack https?:\/\/\S+)/.exec(l)?.[1]);
    expect(documented).toContain(run![1]);
  });
});

describe('static and semantic checks are cited apart, never as one total', () => {
  it('no help text prints the total as "N checks"', () => {
    const offences = walked.flatMap((w) => offencesIn(() => label(w), w.help, COUNTS.total))
      .filter((o) => o.rule === 'total-as-checks');
    expect(offences, `a help line prints the total (${COUNTS.total}) as a count of checks; name static and semantic apart:\n${show(offences)}`).toEqual([]);
  });

  it('no line the source can print calls --local a test or prints the total as "N checks"', () => {
    const files = sourceFiles(SRC_ROOT);
    const scans = files.map((file) =>
      scanSource(path.relative(REPO_ROOT, file), readFileSync(file, 'utf8'), { ...COUNTS }));
    // Non-vacuity: the reading saw the source and filled counts in.
    expect(files.length).toBeGreaterThan(100);
    expect(scans.reduce((n, s) => n + s.literals, 0)).toBeGreaterThan(10_000);
    expect(scans.reduce((n, s) => n + s.resolved, 0)).toBeGreaterThanOrEqual(8);

    const offences = scans.flatMap((s) => s.offences);
    expect(offences, `a printed line breaks a help claim:\n${show(offences)}`).toEqual([]);
  });

  it('where the total stood, help now names the static and the semantic checks, from the counts check-metadata reports', () => {
    const { static: staticChecks, semantic, staticCategories } = COUNTS;
    const both = `${staticChecks} static checks, ${semantic} semantic checks`;
    const main = helpOf();
    expect(main).toContain(`Security scanner for AI agents. ${both}, `);
    expect(main).toContain(`Full project scan (${both})`);
    expect(main).toContain(`Scan current directory (${both})`);
    expect(helpOf('check')).toContain(`(${staticChecks} static checks and ${semantic} NanoMind semantic checks)`);
    expect(helpOf('secure')).toContain(
      `Performs ${staticChecks} static checks across ${staticCategories} categories and ${semantic} semantic checks:`,
    );
    // The parts differ from the sum, so the rule above cannot pass by the
    // total happening to equal one of them.
    expect(staticChecks).toBeLessThan(COUNTS.total);
    expect(semantic).toBeGreaterThan(0);
  });
});
