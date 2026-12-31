---
type: changed
---
#### A shared scan of a local folder no longer names the folder or project, and a one-off `--contribute` creates no device token

- `secure`, `scan-soul` and `detect` shared a scan under the name in the folder's `package.json`, or the folder's own name, with its version and ecosystem. The shared scan now has no `package` field. It still holds the tool and its version, the scan time and duration, the check counts by severity, the score and the verdict, and for `secure` the exit code and the checks that were suppressed or out of scope. `--publish` and `--registry-report` still name the package.
- `--contribute` on a run without the stored setting queued the scan and could create `~/.opena2a/contributor-salt` and a token made from it, the same on every later run. It now sends that one scan in one request, with a fixed word in place of the token, and writes no salt, queue entry or retry. With the setting on, the token is kept as before.
- The `--contribute` help text and the sharing tip now list what is sent.
