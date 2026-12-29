/**
 * Writes the "Commands" section of AGENTS.md from the CLI's own definitions.
 *
 *   npm run agents-md              rewrite the section in AGENTS.md
 *   npm run agents-md -- --check   exit 1 when the section is out of date
 *   npm run agents-md -- --json    print the command definitions it read
 *
 * The commands, their arguments, their options and the first sentence of their
 * descriptions are read from the Commander program that src/cli.ts builds. What
 * a command reads, writes and sends is not in those definitions, so it is
 * written by hand in COMMAND_FACTS below. A command with no entry there, and an
 * entry for a command that is gone, are errors.
 *
 * One statement about the network is not written by hand. A command that takes
 * `--contribute` also sends when the developer's stored setting is on and no
 * flag is given, so its Network cell gets that sentence from here, and an
 * entry that words the condition itself is an error.
 *
 * __tests__/docs/agents-md.test.ts runs the same comparison in the suite.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const ROOT = path.resolve(__dirname, '..');
const AGENTS_MD = path.join(ROOT, 'AGENTS.md');
const HEADING = '## Commands';

export interface CommandDef {
  /** The name as typed after `hackmyagent`, such as `secure` or `nanomind status`. */
  name: string;
  /** The arguments as the help shows them, such as `[directory]`. */
  args: string[];
  /** The option flags without the short form, such as `--output <file>`. */
  options: string[];
  description: string;
  /** Registered, and left out of `hackmyagent --help`. */
  hidden: boolean;
}

export interface CliDef {
  globalOptions: string[];
  commands: CommandDef[];
}

export interface CommandFacts {
  reads: string;
  writes: string;
  /**
   * What it sends and fetches. For a command that takes `--contribute` this is
   * what it sends besides its contribution, and may be empty: `networkCell`
   * adds the contribution.
   */
  network: string;
}

const SETTING = '`contribute.enabled`';
/** Ends the Network cell of every command that takes `--contribute`. */
const CONTRIBUTES = `With \`--contribute\`, or with no flag when ${SETTING} is on: sends scan data to the Registry`;

/**
 * The classifier model: where it is fetched from, and the state in which it
 * is not fetched. Every command whose scan runs the classifier says this.
 */
const MODEL_DOWNLOAD = 'the classifier model from huggingface.co on first use, unless its files are already on disk (in `~/.nanomind/models`, or in the folder `NANOMIND_MODEL_DIR` names)';
/** A request that stays on the machine. */
const LOCAL_DAEMON = 'a NanoMind daemon on this machine when one is running';
/** `check` and `secure` look for the daemon before they scan, and start one that is installed. */
const DAEMON_STARTED = `asks ${LOCAL_DAEMON} (it first starts one that is installed and stopped)`;

/** Written from the code each command runs; docs/what-leaves-your-machine.md has every request. */
export const COMMAND_FACTS: Record<string, CommandFacts> = {
  check: {
    reads: 'The local path, or the package, repository or URL it downloads',
    writes: 'Nothing in the target; a download goes to a temporary folder that is removed',
    network: `Yes for a remote target: the Registry lookup and the download (from npm, PyPI, GitHub or the URL), and for a \`@publisher/skill\` target DNS TXT lookups unless \`--offline\`. Its scan, of a local target too, downloads ${MODEL_DOWNLOAD}, and ${DAEMON_STARTED}. With ${SETTING} on it also sends scan data to the Registry, for a local target too`,
  },
  secure: {
    reads: 'The directory; with `--scan-history` its git commits; whether AI runtime folders exist in the home directory',
    writes: 'Nothing in the project without `--fix` (changes files, after a backup outside the project) or `--output`',
    network: `Without \`--static-only\`: downloads ${MODEL_DOWNLOAD}; ${DAEMON_STARTED}; sends one health request to \`NANOMIND_URL\` when that is set. \`--deep\` and \`--scan-depth deep\` send files to a model provider when one is set up. With no provider chosen, their simulation asks a NanoMind daemon or Ollama on this machine first, when one is running. \`--publish\`, \`--registry-report\`, \`--version-id\` and \`--ci-publish\` send results to the Registry`,
  },
  scan: {
    reads: 'No local files',
    writes: 'Nothing',
    network: 'Yes: connects to the target host',
  },
  rollback: {
    reads: 'The backup store of the directory',
    writes: 'Restores the files the last fix changed and removes the ones it created',
    network: 'No',
  },
  backups: {
    reads: 'The backup stores',
    writes: 'Nothing',
    network: 'No',
  },
  attack: {
    reads: 'The `--payload-file`, when given',
    writes: 'Only the `--output` file',
    network: 'Yes: sends attack payloads to the target. `--local` contacts none. `--publish`, `--registry-report` and `--version-id` send results to the Registry',
  },
  'fix-all': {
    reads: 'The directory',
    writes: 'Changes files in the directory: credentials, signatures, skill pins. Only the credential step takes a backup. `--dry-run` and `--scan-only` change nothing',
    network: 'No',
  },
  'mcp-serve': {
    reads: 'Only the directories given with `--root`',
    writes: 'Nothing in those directories',
    network: 'No, and it sends no usage event',
  },
  'init-mcp': {
    reads: 'The directory, to see which assistant it is set up for',
    writes: 'The MCP configuration file of that assistant, in the directory',
    network: 'No',
  },
  'scan-text': {
    reads: 'One file, or standard input for `-`',
    writes: 'Nothing',
    network: 'No',
  },
  'scan-soul': {
    reads: 'The governance file of the directory',
    writes: 'Nothing in the directory',
    network: `\`--deep\` downloads ${MODEL_DOWNLOAD}. It does so whether or not a model provider is set up, and no option of this command skips that download. \`--deep\` also asks ${LOCAL_DAEMON}, and sends that file to a model provider when one is set up. \`--publish\` sends results to the Registry`,
  },
  'harden-soul': {
    reads: 'The governance file of the directory',
    writes: 'Creates or extends the governance file, after a backup outside the project; `--dry-run` changes nothing',
    network: 'No',
  },
  trust: {
    reads: 'The `--audit` file, and with `--grant` the `--atx` file, when given',
    writes: 'Nothing',
    network: 'Yes: sends the package names to the Registry. With `--grant` it first asks the Secretless broker on this machine, over a local socket',
  },
  'check-metadata': {
    reads: 'The built-in list of checks; with `--directory` that directory',
    writes: 'Nothing in the directory',
    network: 'Only with `--directory` and a model provider set up (such as `ANTHROPIC_API_KEY`): it then sends files to that provider as `secure --deep` does',
  },
  explain: {
    reads: 'The built-in explanations',
    writes: 'Nothing',
    network: 'Asks a NanoMind daemon for the explanation, and sends it the finding id, when one answers: at `http://127.0.0.1:47200` on this machine, or at the address in `NANOMIND_URL` when that is set',
  },
  'red-team': {
    reads: 'One file',
    writes: 'Nothing without `--export-training`',
    network: 'No: it generates payloads and sends none',
  },
  wild: {
    reads: 'No local files',
    writes: 'Only the `--output` file',
    network: 'Yes: requests pages from the URL, or from agentpwn.com when none is given',
  },
  detect: {
    reads: 'The process list, AI tool configuration in the home directory, and the directory',
    writes: 'Only the `--export-csv` file',
    network: '',
  },
  'create-skill': {
    reads: 'No local files',
    writes: 'A new skill folder and, without `--no-sign`, a signing identity under `~/.opena2a`',
    network: 'No',
  },
  'nanomind setup': {
    reads: 'Whether the `nanomind-analyst` installer is on the PATH',
    writes: 'Whatever that installer writes; without it, only prints a command',
    network: 'The installer downloads model files; without it, no',
  },
  'nanomind status': {
    reads: 'The state of the NanoMind daemon',
    writes: 'Nothing',
    network: 'Only that daemon, on this machine',
  },
  'eval oracle': {
    reads: 'The `--oracle-dir` directory',
    writes: 'Only the `--output` file',
    network: 'It runs `secure --static-only` on each fixture that is not of the `arp-input` surface, and each of those runs sends what `secure` sends: its own usage event, and scan data when `contribute.enabled` is on',
  },
  telemetry: {
    reads: 'The usage telemetry setting',
    writes: '`on` and `off` store the setting',
    network: 'No',
  },
};

/** The parts of a Commander command this script reads. */
interface CommanderCommand {
  name(): string;
  description(): string;
  commands: CommanderCommand[];
  options: { long?: string; flags: string }[];
  registeredArguments: { name(): string; required: boolean; variadic: boolean }[];
  _hidden?: boolean;
}

/** `-o, --output <file>` as `--output <file>`; a flag with no long form stays as it is. */
function longFlag(flags: string): string {
  return flags.replace(/^-\w,\s*/, '');
}

function commandDefs(parent: CommanderCommand, prefix = '', parentHidden = false): CommandDef[] {
  return parent.commands.flatMap((command) => {
    const name = `${prefix}${command.name()}`;
    const hidden = parentHidden || command._hidden === true;
    if (command.commands.length > 0) return commandDefs(command, `${name} `, hidden);
    return [{
      name,
      args: command.registeredArguments.map((a) => {
        const shown = `${a.name()}${a.variadic ? '...' : ''}`;
        return a.required ? `<${shown}>` : `[${shown}]`;
      }),
      options: command.options.map((o) => longFlag(o.flags)),
      description: command.description(),
      hidden,
    }];
  });
}

/**
 * Loads src/cli.ts and returns the program it would have parsed the command
 * line with. No command runs: Commander's `parseAsync` is replaced by one that
 * hands the program over. The CLI's start-up writes a few state files, so it is
 * given an empty home directory and temporary directory, removed afterwards.
 */
export async function readCli(): Promise<CliDef> {
  const { Command } = await import('commander');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'hma-agents-md-'));
  for (const name of ['XDG_CONFIG_HOME', 'OPENA2A_HOME', 'NANOMIND_EVENT_CHAIN_PATH', 'HMA_CLI_PREFIX']) {
    delete process.env[name];
  }
  Object.assign(process.env, { HOME: home, USERPROFILE: home, TMPDIR: home, TEMP: home, TMP: home, OPENA2A_TELEMETRY: 'off' });
  process.argv = [process.argv[0], path.join(ROOT, 'src', 'cli.ts'), 'help'];
  try {
    const program = await new Promise<CommanderCommand>((resolve, reject) => {
      Command.prototype.parseAsync = async function (this: InstanceType<typeof Command>) {
        resolve(this as unknown as CommanderCommand);
        return this;
      };
      import('../src/cli').catch(reject);
    });
    return { globalOptions: program.options.map((o) => longFlag(o.flags)), commands: commandDefs(program) };
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

/** The first sentence of the first line, with a spaced dash written as a colon. */
function summary(description: string): string {
  const line = description.split('\n')[0].replace(/\s+[\u2013\u2014]\s+/g, ': ');
  return line.split(/\.\s/)[0].replace(/\.$/, '');
}

function cell(text: string): string {
  return text.replace(/\|/g, '\\|');
}

function code(text: string): string {
  return `\`${text}\``;
}

/**
 * The Network cell of a command. Whether a command takes `--contribute` is
 * read from its definition, and the sentence about it is added here, so no
 * entry can give the flag as the only condition: the stored setting sends too.
 */
function networkCell(command: CommandDef, written: string): string {
  const refuse = (why: string): never => {
    throw new Error(`scripts/agents-md.ts: the network entry of "${command.name}" ${why}`);
  };
  if (/--(no-)?contribute\b/.test(written)) {
    refuse('names `--contribute`: the generator writes that sentence for a command that takes the flag');
  }
  if (!command.options.includes('--contribute')) {
    return written === '' ? refuse('is empty') : written;
  }
  if (/^(No|Only)\b/.test(written)) {
    refuse(`begins with "${written.split(/\s/)[0]}", and the command takes \`--contribute\`: say what else it sends, or leave it empty`);
  }
  return [written, CONTRIBUTES].filter(Boolean).join('. ');
}

/** `a`, `b` and `c`, with the last word given. */
function listOf(names: string[], last: 'and' | 'or'): string {
  const shown = names.map(code);
  return shown.length < 2 ? shown.join('') : `${shown.slice(0, -1).join(', ')} ${last} ${shown[shown.length - 1]}`;
}

/** The whole section, heading included, ending in one newline. */
export function renderSection(cli: CliDef, facts: Record<string, CommandFacts> = COMMAND_FACTS): string {
  const listed = cli.commands.filter((c) => !c.hidden);
  const hidden = cli.commands.filter((c) => c.hidden);
  const missing = listed.filter((c) => !Object.hasOwn(facts, c.name)).map((c) => c.name);
  const gone = Object.keys(facts).filter((name) => !listed.some((c) => c.name === name));
  if (missing.length > 0 || gone.length > 0) {
    throw new Error([
      ...missing.map((name) => `scripts/agents-md.ts: COMMAND_FACTS has no entry for the command "${name}"`),
      ...gone.map((name) => `scripts/agents-md.ts: COMMAND_FACTS has an entry for "${name}", which is not a listed command`),
    ].join('\n'));
  }

  const row = (...cells: string[]): string => `| ${cells.map(cell).join(' | ')} |`;
  const network = new Map(listed.map((c) => [c.name, networkCell(c, facts[c.name].network)]));
  const behaviour = listed.map((c) => {
    const { reads, writes } = facts[c.name];
    return row(code([c.name, ...c.args].join(' ')), summary(c.description), reads, writes, network.get(c.name)!);
  });
  // The sentence above the table names the commands whose cells name the setting, and no other.
  const underSetting = listed.filter((c) => network.get(c.name)!.includes(SETTING)).map((c) => c.name);
  const stoppable = listed.filter((c) => c.options.includes('--no-contribute')).map((c) => c.name);
  const options = listed.filter((c) => c.options.length > 0).map((c) => row(code(c.name), c.options.map(code).join(', ')));
  const names = (commands: CommandDef[]): string => commands.map((c) => code(c.name)).join(', ') || 'none';

  return `${HEADING}

This section is generated from the command definitions in \`src/cli.ts\` by \`npm run agents-md\`. It lists ${listed.length} commands. \`hackmyagent <command> --help\` explains each option.

These hold for every row:

- **Registry** is the OpenA2A Registry, \`https://api.oa2a.org\` by default.
- Each command except \`mcp-serve\` and \`telemetry\` sends the Registry one usage event. Its fields are \`tool\` and \`version\` (the tool's name and version), \`event\` (command or error), \`name\` (the command name, and after a colon the type name of an error it stopped on), \`success\`, \`duration_ms\` (how long it took), \`platform\`, \`node_major\` (the Node.js major version) and \`install_id\`. It holds no path and no file content. \`OPENA2A_TELEMETRY=off\` turns it off, and it is off under CI.
- ${listOf(underSetting, 'and')} also send scan data to the Registry, with no flag, when the developer has turned on ${SETTING} in \`~/.opena2a/config.json\`. \`--no-contribute\` stops that for one run of ${listOf(stoppable, 'or')}.
- The tool keeps small state files of its own under \`~/.config/opena2a\`, \`~/.opena2a\` and \`~/.nanomind\`.
- Every request, field by field: [docs/what-leaves-your-machine.md](docs/what-leaves-your-machine.md).

| Command | What it does | Reads | Writes | Network |
| --- | --- | --- | --- | --- |
${behaviour.join('\n')}

The options of each command:

| Command | Options |
| --- | --- |
${options.join('\n')}

Options of the program itself: ${cli.globalOptions.map(code).join(', ')}. Commands with no options: ${names(listed.filter((c) => c.options.length === 0))}. Registered but not listed by \`hackmyagent --help\`: ${names(hidden)}.
`;
}

/** `document` with its Commands section replaced: from the heading to the next `## ` heading. */
export function withSection(document: string, section: string): string {
  const start = document.indexOf(`\n${HEADING}\n`);
  if (start === -1) throw new Error(`AGENTS.md has no "${HEADING}" heading`);
  const next = document.indexOf('\n## ', start + HEADING.length + 1);
  const rest = next === -1 ? '' : document.slice(next);
  return `${document.slice(0, start + 1)}${section}${rest}`;
}

async function main(args: string[]): Promise<number> {
  const unknown = args.filter((a) => a !== '--check' && a !== '--json');
  if (unknown.length > 0) {
    console.error(`unknown argument: ${unknown[0]}\nusage: npm run agents-md [-- --check | --json]`);
    return 2;
  }
  const cli = await readCli();
  if (args.includes('--json')) {
    fs.writeSync(1, `${JSON.stringify(cli)}\n`);
    return 0;
  }
  const current = fs.readFileSync(AGENTS_MD, 'utf8');
  const expected = withSection(current, renderSection(cli));
  if (current === expected) {
    console.log('AGENTS.md: the Commands section matches the CLI');
    return 0;
  }
  if (args.includes('--check')) {
    console.error('AGENTS.md: the Commands section does not match the CLI. Run: npm run agents-md');
    return 1;
  }
  fs.writeFileSync(AGENTS_MD, expected);
  console.log('AGENTS.md: the Commands section was rewritten');
  return 0;
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(error instanceof Error ? error.message : error);
      process.exit(1);
    },
  );
}
