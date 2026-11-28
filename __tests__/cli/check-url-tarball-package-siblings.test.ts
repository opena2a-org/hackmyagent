/**
 * #918 — `check <url>` on a tarball whose extraction holds `package/` and
 * other entries beside it.
 *
 * `checkRawUrl` scans the single directory an archive extracts to, and the
 * whole extraction when there is more than one entry. A tarball written with
 * pax headers that an earlier tool unpacked as plain members carries such
 * entries next to `package/`: a `pax_global_header` file, a `PaxHeader/` or
 * `PaxHeaders.<n>/` directory, an AppleDouble `._package`. Today every one of
 * them is read, and so is every other file or directory beside `package/`.
 *
 * These cells hold what is reported today, with no flag, no setting and no
 * ignore file of the person running the check. Each kind of entry beside
 * `package/` is counted among the files examined, and a credential planted in
 * one the credential rules read is reported at critical, in that file; one
 * planted inside `package/` itself is reported at critical too. The name of
 * each entry is chosen by whoever wrote the archive, so there is one cell for
 * each name. A change to which directory the scan starts from must leave every
 * cell here as it is.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import * as http from 'node:http';
import * as zlib from 'node:zlib';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes, type TarMember } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

// Synthetic, assembled at runtime so no whole credential literal sits in the tree.
const PLANTED = ['sk', 'proj', 'Q7vT2mX9kL4pR8sW1nB6yH3jD5fG0cZaE2uI7oK9wMxN4bV1'].join('-');
const CREDENTIAL_JS = `const OPENAI_API_KEY = "${PLANTED}";\nmodule.exports = { OPENAI_API_KEY };\n`;

const PACKAGE: Array<[string, string]> = [
  ['package/package.json', '{ "name": "fx918", "version": "1.0.0", "main": "lib/index.js" }\n'],
  ['package/lib/index.js', 'module.exports = (n) => `hi ${n}`;\n'],
];

function file(name: string, content: string): TarMember {
  return { name, kind: 'file', data: Buffer.from(content, 'utf-8') };
}

function archive(extra: TarMember[], packageFiles: Array<[string, string]> = PACKAGE): Buffer {
  return zlib.gzipSync(tarBytes([
    { name: 'package/', kind: 'directory' },
    ...packageFiles.map(([name, content]) => file(name, content)),
    ...extra,
  ]));
}

/** One planted credential beside `package/`, at the path each cell names. */
interface SiblingCase {
  title: string;
  members: TarMember[];
  /**
   * The `file` the critical credential finding carries today. Absent where
   * the credential rules do not read the file today: the cell then holds that
   * it is still examined.
   */
  reportedAs?: string;
}

const SIBLINGS: SiblingCase[] = [
  {
    title: 'a pax_global_header file beside package/',
    members: [file('pax_global_header', CREDENTIAL_JS)],
  },
  {
    title: 'a file in a PaxHeader/ directory beside package/',
    members: [{ name: 'PaxHeader/', kind: 'directory' }, file('PaxHeader/config.js', CREDENTIAL_JS)],
    reportedAs: 'PaxHeader/config.js',
  },
  {
    title: 'a file in a PaxHeaders.<n>/ directory beside package/',
    members: [{ name: 'PaxHeaders.4242/', kind: 'directory' }, file('PaxHeaders.4242/config.js', CREDENTIAL_JS)],
    reportedAs: 'PaxHeaders.4242/config.js',
  },
  {
    title: 'an AppleDouble ._package file beside package/',
    members: [file('._package', CREDENTIAL_JS)],
  },
  {
    title: 'a plain file beside package/',
    members: [file('config.js', CREDENTIAL_JS)],
    reportedAs: 'config.js',
  },
  {
    title: 'a file in a plain directory beside package/',
    members: [{ name: 'extra/', kind: 'directory' }, file('extra/config.js', CREDENTIAL_JS)],
    reportedAs: 'extra/config.js',
  },
  {
    title: 'a file in a hidden directory beside package/',
    members: [{ name: '.extra/', kind: 'directory' }, file('.extra/config.js', CREDENTIAL_JS)],
  },
  {
    title: 'a dotenv file beside package/',
    members: [file('.env', `OPENAI_API_KEY=${PLANTED}\n`)],
    reportedAs: '.env',
  },
];

const fileCount = (members: TarMember[]) => members.filter((m) => m.kind === 'file').length;

const served = new Map<string, Buffer>();
served.set('/control.tar.gz', archive([]));
SIBLINGS.forEach((c, i) => served.set(`/sibling-${i}.tar.gz`, archive(c.members)));
served.set('/inside-package.tar.gz', archive(
  [file('pax_global_header', '52 comment=0123456789abcdef0123456789abcdef01234567\n'), { name: 'PaxHeader/', kind: 'directory' }],
  [...PACKAGE, ['package/lib/config.js', CREDENTIAL_JS]],
));

let server: http.Server | undefined;
let base = '';

beforeAll(async () => {
  server = http.createServer((req, res) => {
    const bytes = served.get(req.url ?? '');
    if (!bytes) { res.statusCode = 404; res.end(); return; }
    res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': bytes.length });
    res.end(req.method === 'HEAD' ? undefined : bytes);
  });
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (address && typeof address === 'object') base = `http://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
});

/**
 * Async on purpose: the archives are served from THIS process, and
 * `spawnSync` would block the event loop that answers the child's download.
 */
function check(target: string): Promise<{ status: number | null; body: any; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'check', target, '--no-registry', '--json'], {
      env: {
        ...process.env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: tempDir('hma-home-'),
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const killer = setTimeout(() => child.kill('SIGKILL'), 240_000);
    child.on('error', (e) => { clearTimeout(killer); reject(e); });
    child.on('close', (status) => {
      clearTimeout(killer);
      let body: any;
      try {
        body = JSON.parse(stdout.slice(stdout.indexOf('{')));
      } catch {
        reject(new Error(`no JSON from check ${target} (exit ${status}): ${stderr.slice(0, 400)}`));
        return;
      }
      resolve({ status, body, stderr });
    });
  });
}

const failed = (body: any) =>
  ((body.findings ?? []) as any[]).filter((f) => f.passed === false).map((f) => `${f.checkId} ${f.severity} ${f.file ?? ''}`).sort();

let controlExamined: Promise<number> | undefined;

/** Files examined for the archive with `package/` alone. */
function examinedWithoutSiblings(): Promise<number> {
  controlExamined ??= check(`${base}/control.tar.gz`).then((run) => {
    const examined = run.body.coverage?.examined;
    expect(typeof examined, run.stderr.slice(0, 400)).toBe('number');
    return examined as number;
  });
  return controlExamined;
}

describe('#918 check <url> reads every entry beside package/ in a tarball', () => {
  SIBLINGS.forEach((c, i) => {
    const claim = c.reportedAs ? 'examines it and reports its credential at critical' : 'examines it';
    it(`${c.title}: ${claim}`, async () => {
      const [run, baseline] = await Promise.all([check(`${base}/sibling-${i}.tar.gz`), examinedWithoutSiblings()]);
      const all = failed(run.body);
      expect(run.body.coverage?.measured, run.stderr.slice(0, 400)).toBe(true);
      expect(run.body.coverage?.examined, all.join('\n')).toBe(baseline + fileCount(c.members));
      if (c.reportedAs) {
        const credential = ((run.body.findings ?? []) as any[]).filter(
          (f) => f.passed === false && f.file === c.reportedAs && f.severity === 'critical',
        );
        expect(credential.length, all.join('\n')).toBeGreaterThan(0);
        expect(run.status, run.stderr.slice(0, 400)).toBe(1);
      }
    }, 300_000);
  });

  it('reports a credential inside package/ at critical when pax entries sit beside it', async () => {
    const run = await check(`${base}/inside-package.tar.gz`);
    const all = failed(run.body);
    const credential = ((run.body.findings ?? []) as any[]).filter(
      (f) => f.passed === false && typeof f.file === 'string'
        && (f.file === 'lib/config.js' || f.file === 'package/lib/config.js')
        && f.severity === 'critical',
    );
    expect(credential.length, all.join('\n')).toBeGreaterThan(0);
    expect(run.status, run.stderr.slice(0, 400)).toBe(1);
  }, 300_000);
});
