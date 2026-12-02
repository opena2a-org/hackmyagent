---
type: fixed
issue: 999
---
#### UNICODE-STEGO-004 and UNICODE-STEGO-003 read all of plane 14, U+E0000-U+EFFFF (#999)

- UNICODE-STEGO-004 read U+E0000-U+E01FF. It now reports every plane-14 code point, including the unassigned U+E0200-U+EFFFF, at the same HIGH severity. Its description, message and guidance name U+E0000-U+EFFFF.
- The UNICODE-STEGO-004 Fix command, `LC_ALL=C grep -nbo "$(printf '\363[\240-\257][\200-\277][\200-\277]')" <file>`, lists every one of those code points with its line and byte offset.
- UNICODE-STEGO-003 counts U+E0200-U+EFFFF as invisible when it counts the visible characters of an `eval()` or `Function()` string, like the rest of plane 14.
- A minified bundle that holds a code point in U+E0200-U+EFFFF is reported, wherever in the file it sits.
- Paths and other scanned text already printed these code points escaped; `a` + U+E0200 + `b` prints as `a\u{e0200}b`.
- Both ranges only gain code points and no severity changes.
