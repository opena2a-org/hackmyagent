/**
 * Why `check` could not fetch a target, said in plain words for the `--json`
 * document.
 *
 * The raw error message of a failed download starts with the command line, so
 * it holds the temporary folder the download went to, and it carries whatever
 * the tool printed. It stays on stderr. What the document names is read from
 * the error object's own fields: the child's `killed`, `signal` and `code`,
 * the code line npm prints for itself, the `fatal:` line git prints for a
 * connection it could not make, the `code` of a request that threw, or a
 * status number. Every sentence built here is made of fixed words and of a
 * code or number checked against a fixed form, so no path and no line of the
 * tool's output reaches it.
 */

export type FetchedEcosystem = 'npm' | 'github' | 'pypi';

export interface FetchSource {
  /** The `type` member of the document, as the scan document of the arm names it. */
  type: 'npm-package' | 'github-repo' | 'pypi-package';
  /** The name of the source in a sentence. */
  label: string;
  /** What a target of this source is called in a sentence. */
  noun: 'Package' | 'Repository';
  /** What does the fetching, as the subject of a sentence. */
  tool: string;
  /** What is asked for the target, as the subject of a sentence. */
  host: string;
  /** The time limit the arm gives its child process, when it has one. */
  timeoutSeconds?: number;
  /** Whose lines the child's stderr holds. */
  lines?: 'npm' | 'git';
  /** The heading npm's lines start with, when it is not npm's default (read by the caller). */
  npmHeading?: string;
  /** git's own lines said it gave up on the connection (read by the caller). */
  connectionTimedOut?: boolean;
}

export const FETCH_SOURCES: Readonly<Record<FetchedEcosystem, Readonly<FetchSource>>> = {
  npm: { type: 'npm-package', label: 'npm', noun: 'Package', tool: 'npm pack', host: 'the registry', timeoutSeconds: 60, lines: 'npm' },
  github: { type: 'github-repo', label: 'GitHub', noun: 'Repository', tool: 'git clone', host: 'GitHub', timeoutSeconds: 120, lines: 'git' },
  pypi: { type: 'pypi-package', label: 'PyPI', noun: 'Package', tool: 'the download', host: 'PyPI' },
};

/** Codes of a connection that was never made or did not last. */
const UNREACHABLE_CODES: ReadonlySet<string> = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ECONNABORTED', 'ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL', 'ENETUNREACH', 'ENETDOWN',
  'EHOSTUNREACH', 'EHOSTDOWN', 'EPIPE', 'UND_ERR_SOCKET', 'UND_ERR_CLOSED',
]);

/** Codes of a connection or an answer that was waited for too long. */
const TIMEOUT_CODES: ReadonlySet<string> = new Set([
  'ETIMEDOUT', 'ESOCKETTIMEDOUT', 'ERR_SOCKET_TIMEOUT', 'EIDLETIMEOUT',
  'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT',
]);

/** The form of a code that may be named in a sentence. */
const CODE_FORM = /^[A-Z][A-Z0-9_]{1,63}$/;
const SIGNAL_FORM = /^SIG[A-Z0-9]{2,12}$/;

/**
 * The heading npm starts each of its lines with unless its `heading` setting
 * names another.
 */
export const NPM_DEFAULT_HEADING = 'npm';

/**
 * The colour and style sequences npm puts around the heading, the level and
 * the title of a line when its `color` setting is `always`: the child's
 * stderr is a pipe, and that setting colours a pipe too.
 */
const SGR = /\x1b\[[0-9;:]*m/g;

/**
 * What follows the heading on npm's own code line: the level (`error`, on
 * npm 10.5 and older `ERR!`), the title `code`, and the code.
 */
const NPM_CODE_AFTER_HEADING = /^(?:error|ERR!) code ([A-Za-z0-9_]{1,64})$/;

/** A line that ends as npm's code line does, whatever it starts with. */
const NPM_CODE_LINE_END = /(?:^| )(?:error|ERR!) code [A-Za-z0-9_]{1,64}$/;

/** A line of npm as its words stand: no colour sequences, no trailing blanks. */
function plainLine(raw: string): string {
  return raw.replace(SGR, '').replace(/[ \t\r]+$/, '');
}

/**
 * git's line for a connection it could not make. Only a `fatal:` line is
 * read: what the remote server sends is printed behind `remote:`.
 */
const GIT_UNREACHABLE_LINE = /^fatal: [^\n]*(?:Could not resolve host|Failed to connect to|Couldn't connect to server|Connection refused|Network is unreachable|No route to host)/m;

function field(value: unknown, name: string): unknown {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>)[name] : undefined;
}

/**
 * The code npm gave for its own failure, read from the stderr of the failed
 * `npm` child; `undefined` when it printed no code line.
 *
 * npm's code line is a whole line: its heading, the level, the title `code`
 * and the code, each part between colour sequences when npm colours its
 * lines (`npm error code E404`, on npm 10.5 and older `npm ERR! code E404`).
 * The line is read with the colour sequences taken out, and it has to start
 * with `heading`, so the same words inside a line npm quotes (a response
 * body, a stack trace) follow a second prefix and are not read.
 *
 * `E404` here is how `check` knows that npm does not have a package. It was
 * read from `404` or `Not Found` anywhere in the error message, which starts
 * with the command line: a package name or a folder holding `404` made a
 * registry that could not be reached read as "not found".
 */
export function npmErrorCode(stderr: unknown, heading: string = NPM_DEFAULT_HEADING): string | undefined {
  if (typeof stderr !== 'string') return undefined;
  const head = heading.replace(SGR, '');
  for (const raw of stderr.split('\n')) {
    const line = plainLine(raw);
    let rest: string;
    if (head === '') {
      // With an empty heading npm 10.6 and newer still print the blank that
      // follows it; older npm prints neither.
      rest = line.startsWith(' ') ? line.slice(1) : line;
    } else if (line.startsWith(`${head} `)) {
      rest = line.slice(head.length + 1);
    } else {
      continue;
    }
    const code = NPM_CODE_AFTER_HEADING.exec(rest)?.[1];
    if (code !== undefined) return code;
  }
  return undefined;
}

/** What a failed `npm` child said of itself. */
export interface NpmFailureReading {
  /** The code of npm's own code line; `undefined` when it printed none. */
  code: string | undefined;
  /** The heading the code line was read under. */
  heading: string;
}

/**
 * Reads npm's code line whatever heading npm was set to print.
 *
 * The line is read under npm's default heading first. When no line reads that
 * way and some line still ends as a code line does, npm's `heading` setting
 * names another heading: `askHeading` asks npm for it (the setting can come
 * from the environment or from any of npm's own files, and only npm reads
 * them all), and the line is read again under that heading. A heading that
 * cannot be learned leaves the code unread, which `check` reports as a
 * package that could not be fetched.
 */
export async function readNpmFailure(stderr: unknown, askHeading: () => Promise<string>): Promise<NpmFailureReading> {
  const underDefault = npmErrorCode(stderr);
  if (underDefault !== undefined || typeof stderr !== 'string') return { code: underDefault, heading: NPM_DEFAULT_HEADING };
  if (!stderr.split('\n').some((raw) => NPM_CODE_LINE_END.test(plainLine(raw)))) return { code: undefined, heading: NPM_DEFAULT_HEADING };
  let heading: string;
  try {
    heading = await askHeading();
  } catch {
    return { code: undefined, heading: NPM_DEFAULT_HEADING };
  }
  return { code: npmErrorCode(stderr, heading), heading };
}

/**
 * The cause of a fetch that did not complete, as the end of the sentence
 * `<Package> "<name>" could not be fetched from <source>: <cause>.`
 *
 * `err` is what the arm caught (an `execFile` rejection, a `fetch` that
 * threw) or `{ status }` for an answer that was not a success.
 */
export function fetchFailureCause(err: unknown, source: Readonly<FetchSource>): string {
  const status = field(err, 'status');
  if (typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599) {
    return `${source.host} answered ${status}`;
  }

  // The child's own end: `execFile` sets `killed` when its time limit ended
  // the child, and `signal` when a signal did.
  const signal = field(err, 'signal');
  if (field(err, 'killed') === true && source.timeoutSeconds !== undefined) {
    return `timed out after ${source.timeoutSeconds} seconds`;
  }
  if (typeof signal === 'string' && SIGNAL_FORM.test(signal)) {
    return `${source.tool} was stopped by ${signal}`;
  }
  if (source.connectionTimedOut === true) return 'the connection timed out';

  // A request that threw carries the code on its cause; a child that could
  // not be started carries it on the error itself, with the `spawn` call.
  const code = field(err, 'code');
  const causeCode = field(field(err, 'cause'), 'code');
  for (const c of [code, causeCode]) {
    if (typeof c !== 'string') continue;
    if (UNREACHABLE_CODES.has(c)) return `${source.host} could not be reached`;
    if (TIMEOUT_CODES.has(c)) return `the request to ${source.host} timed out`;
  }
  const syscall = field(err, 'syscall');
  if (typeof code === 'string' && CODE_FORM.test(code) && typeof syscall === 'string' && syscall.startsWith('spawn')) {
    return `${source.tool} could not be started (${code})`;
  }
  if (code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return `${source.tool} wrote more output than is read`;

  const stderr = field(err, 'stderr');
  if (source.lines === 'npm') {
    const npmCode = npmErrorCode(stderr, source.npmHeading);
    if (npmCode !== undefined) {
      if (UNREACHABLE_CODES.has(npmCode)) return `${source.host} could not be reached`;
      if (TIMEOUT_CODES.has(npmCode)) return `the request to ${source.host} timed out`;
      const answered = /^E([1-5]\d\d)$/.exec(npmCode);
      if (answered) return `${source.host} answered ${answered[1]}`;
      if (CODE_FORM.test(npmCode)) return `npm reported ${npmCode}`;
    }
  }
  if (source.lines === 'git' && typeof stderr === 'string' && GIT_UNREACHABLE_LINE.test(stderr)) {
    return `${source.host} could not be reached`;
  }

  if (typeof code === 'number' && Number.isInteger(code)) return `${source.tool} exited with code ${code}`;
  return `${source.tool} did not complete`;
}
