---
type: fixed
issue: 999
---
#### The NanoMind steganography analyzer's UNICODE-STEGO-004 finding names the plane-14 characters it counts (#999)

- The analyzer's UNICODE-STEGO-004 finding was titled "Tag Character
  Encoding" and said "Unicode tag characters detected - these encode hidden
  ASCII data" for every character it counted in U+E0000-U+E01EF. That range
  also holds the Variation Selectors Supplement and unassigned code points.
  The finding is now titled "Invisible Plane-14 Characters Detected", the
  title the check has everywhere else, and its description, message and
  evidence name the Unicode Tags block, the Variation Selectors Supplement
  and unassigned plane-14 code points. The characters it counts and its
  severity are unchanged.
