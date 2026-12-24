---
type: fixed
issue: 988
---
#### `wild` reads a hidden tag-character message as a whole across zero-width characters and U+E007F (#988)

- `wild` now decodes Unicode tag characters (U+E0020 to U+E007E) that have
  zero-width characters (U+200B, U+200C, U+200D, U+2060 or U+FEFF) or U+E007F
  between them as one message. When the message reads as an injection payload,
  it is recorded as one `unicode-stego` surface with the whole text, cut to 200
  characters like every other surface.
- A payload written in zero-width characters is recorded as before, also when
  it sits between tag characters.
- A site carrying such a message loses the points of a `unicode-stego` surface,
  so its Wild Resilience Score, rating and exit code can change.
