---
type: fixed
issue: 1111
breaking: true
---
#### Breaking: `wild` stops and exits 1 when the target gives no response (#1111)

- `wild` against a closed port, an unknown host, a host that never answers or
  a path that is not a URL fetched every attack page anyway, one `--delay`
  apart: about 25 seconds on a closed port and minutes on a silent host. It
  then scored the empty result 100/100 (strong) and exited 0.
- When none of `robots.txt`, `llms.txt` and `sitemap.xml` gets an HTTP
  response, `wild` now stops before the attack pages, prints
  `Could not reach <url>: ... got a response (<reason>); nothing was scanned`
  and exits 1, with or without `--json`. `wild http://127.0.0.1:9 --timeout 2000`
  returns in about a second. A target that answers, even with 404, is
  scanned as before.
