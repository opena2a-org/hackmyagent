/**
 * #914 — the pinned size and sha256 of each classifier file describe the file
 * at the pinned model commit.
 *
 * `MODEL_FILES` is the only copy of those values, and every other test reads
 * it, so a mistyped sha256 or size passes them all and shows up only when a
 * user's download fails with "sha256 does not match the pinned value".
 *
 * This test compares the pins with a record of the model repository at the
 * pinned commit, kept under `__tests__/fixtures/model-pinned-commit/<commit>/`,
 * so it runs on every `npm test`, offline, with no variable to set:
 *
 *   tree.json          the model repository's file listing at that commit, as
 *                      the model host returns it. For a file stored in Git LFS
 *                      the listing carries the file's sha256 and size (`lfs`).
 *   tokenizer.json     the one pinned file not stored in LFS, whose listing
 *                      entry carries only its git blob id and size. Its bytes
 *                      are kept and hashed here.
 *
 * The commit is the one the classifier's own download requests, so moving to
 * a new model without recording it fails here, as does a pin that disagrees
 * with the record. To record a commit, save the output of
 *   https://huggingface.co/api/models/opena2a/nanomind-security-classifier/tree/<commit>
 * as tree.json, and save the file fetched from
 *   https://huggingface.co/opena2a/nanomind-security-classifier/resolve/<commit>/tokenizer.json
 * as tokenizer.json.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { TMEClassifier, MODEL_FILES } from '../../src/nanomind-core/inference/tme-classifier';
import { tempDir } from '../helpers/temp-dir';

const MODEL_REPO_PATH = '/opena2a/nanomind-security-classifier/resolve/';
const RECORDS = join(__dirname, '..', 'fixtures', 'model-pinned-commit');

interface TreeEntry {
  type: string;
  path: string;
  /** The git blob id. */
  oid: string;
  size: number;
  lfs?: { oid: string; size: number };
}

/** The git blob id of `bytes`, as `git hash-object` computes it. */
function gitBlobId(bytes: Buffer): string {
  return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
}

/**
 * The commit the classifier downloads from, read from the URL its own download
 * path requests. The transport is replaced, so nothing leaves this process.
 */
async function pinnedCommit(): Promise<string> {
  const urls: string[] = [];
  vi.spyOn(TMEClassifier as any, 'downloadFile').mockImplementation(async (url: unknown) => {
    urls.push(String(url));
    throw new Error('network disabled in this test');
  });
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  await TMEClassifier.downloadModel(tempDir('hma-model-revision-'));
  expect(urls.length, 'the download requested no file').toBeGreaterThan(0);
  const { pathname } = new URL(urls[0]);
  expect(pathname.startsWith(MODEL_REPO_PATH), pathname).toBe(true);
  const commit = pathname.slice(MODEL_REPO_PATH.length).split('/')[0];
  expect(commit).toMatch(/^[0-9a-f]{40}$/);
  return commit;
}

describe('classifier pins match the files at the pinned commit', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('each pinned file has the size and sha256 the model repository records at that commit', async () => {
    const commit = await pinnedCommit();
    const dir = join(RECORDS, commit);
    expect(existsSync(join(dir, 'tree.json')), `no record of the model repository at ${commit} in ${RECORDS}`).toBe(true);
    const tree = JSON.parse(readFileSync(join(dir, 'tree.json'), 'utf8')) as TreeEntry[];

    const recorded = MODEL_FILES.map(f => {
      const entry = tree.find(e => e.type === 'file' && e.path === f.name);
      expect(entry, `${f.name} is not in the model repository at ${commit}`).toBeDefined();
      if (entry!.lfs) {
        return { name: f.name, sha256: entry!.lfs.oid, bytes: entry!.lfs.size };
      }
      // Not in LFS: the listing names only the git blob, so the bytes are
      // kept, and must be that blob before their sha256 counts.
      const stored = join(dir, f.name);
      expect(existsSync(stored), `${f.name} is not in LFS, and ${stored} is missing`).toBe(true);
      const bytes = readFileSync(stored);
      expect(gitBlobId(bytes), `${stored} is not the ${f.name} blob at ${commit}`).toBe(entry!.oid);
      expect(bytes.length).toBe(entry!.size);
      return { name: f.name, sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length };
    });

    expect(MODEL_FILES.map(f => ({ ...f }))).toEqual(recorded);
  });
});
