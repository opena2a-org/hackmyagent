---
type: added
issue: 587
---
#### SHELL-EXFIL-001 reads scp, sftp, nc/ncat and `python -c` uploads of a credential file (#587)

- `secure` reported a shell script that sent a credential file to a remote host only when
  the command was `curl` or `wget`. SHELL-EXFIL-001 now also fires, at critical, when a
  `.sh`/`.bash`/`.zsh` line sends one of the same credential files to a literal host with:
  - `scp <file> [user@]host:` or `scp <file> scp://host/`;
  - an sftp `put`/`reput`/`mput` fed by `echo … |`, `printf … |` or a `<<<` here-string;
  - `nc`, `ncat` or `netcat` connecting to `host port`, with the file as stdin (`< file`,
    or an earlier pipeline stage such as `cat file |`);
  - `python -c` code that opens the file for reading and names a literal URL or a socket
    connection to a literal host.
- The finding names the credential file, the destination and the line, as it does for curl.
