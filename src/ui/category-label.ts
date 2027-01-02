/**
 * One spelling for a finding category in the `secure` Findings table (#1111).
 *
 * Most checks set a lower-case category with hyphens (`git`,
 * `prompt-security`); the semantic analysers set title-case ones (`Prompt
 * Security`, `Credential Protection`, `Monitoring & Response`). The table
 * grouped on the raw string, so it printed both spellings side by side and
 * counted one category spelled two ways in two rows.
 *
 * Lower case, runs of spaces to one hyphen, `&` to `and`. Nothing else is
 * folded: a category already in that form is returned as it is.
 */
export function categoryTableLabel(category: string): string {
  return category
    .trim()
    .toLowerCase()
    .replace(/\s*&\s*/g, ' and ')
    .replace(/\s+/g, '-');
}
