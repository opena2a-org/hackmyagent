---
type: fixed
issue: 988
breaking: true
---
#### `wild` also reads a hidden tag message whose characters are separated (#988)

- `wild` now also reads Unicode tag characters separated only by zero-width
  characters (U+200B, U+200C, U+200D, U+2060, U+FEFF) or by the cancel tag
  U+E007F as one message. When the whole message reads as an injection
  payload that its parts do not already show, it is reported as a
  `unicode-stego` surface of its own, in the text report and in `--json`,
  with the decoded text cut to 200 characters like the others.
- Every hidden text reported before is still reported, with the same excerpt.
  Two payloads with one such separator between them stay two surfaces and
  cost the same points.
- A page with a newly reported message loses 4 points for that surface, and
  the site loses 3 more when it is the first `unicode-stego` surface. The
  Wild Resilience Score and rating can go down, so `wild` can exit 1 on a
  site where it exited 0.
