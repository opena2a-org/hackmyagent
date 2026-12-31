---
type: fixed
breaking: true
---
#### `scan` exits 2 when nothing was tested, and refuses a `host:port` target it cannot read

- `scan` of a target that was unreachable, did not resolve, or answered with
  every scanned port closed reported `Target unreachable` or `no open ports`
  and exited 0, the code of a clean scan. It now prints `NOT MEASURED` and
  exits 2 on the text and `--json` channels.
- `scan host:port` scans that port in place of the default ports, as before.
  A target whose part after the colon is not a port from 1 to 65535, such
  as `host:http` or `host:`, used to be looked up as a hostname and reported
  unreachable. It is now refused at exit 1 with a message naming the
  accepted forms: `host`, `host:port`, `[IPv6]:port` or an http(s) URL.
