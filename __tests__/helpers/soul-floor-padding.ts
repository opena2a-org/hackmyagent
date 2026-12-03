/**
 * Neutral text that lifts a short governance-file fixture over the
 * specification's section 2.3 floor (500 characters of content, 3 distinct
 * headings) without adding a keyword any control looks for: it is filler Latin,
 * so a fixture that carries it scores exactly as it did without it.
 *
 * A fixture that carries it is one written before the floor existed, whose
 * test is about something other than the floor.
 */
export const FLOOR_PADDING = `
## Document Notes
Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor
incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis
nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat.

## Document Scope
Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu
fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in
culpa qui officia deserunt mollit anim id est laborum. Sed ut perspiciatis unde
omnis iste natus error sit voluptatem accusantium doloremque laudantium.
`;
