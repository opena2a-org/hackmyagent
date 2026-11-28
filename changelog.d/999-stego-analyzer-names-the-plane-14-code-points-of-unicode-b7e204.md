---
type: fixed
issue: 999
---
#### The semantic steganography analyzer names the plane-14 code points of UNICODE-STEGO-004 as the scanner does (#999)

- Its UNICODE-STEGO-004 finding was titled "Tag Character Encoding" and said
  every character it counted encodes hidden ASCII data. It is now titled
  "Invisible Plane-14 Characters Detected", as the scanner's finding is, and its
  description and message name the Unicode Tags block, the Variation Selectors
  Supplement and unassigned code points. Severity and the characters it counts
  are unchanged.
