/**
 * One spelling for a finding category in the text report (#1111).
 *
 * Most checks set a kebab-case category (`git`, `prompt-security`), but the
 * semantic adapter and the NanoMind analysers set title-case ones (`Credential
 * Protection`, `Prompt Security`). The `secure` Findings table grouped on the
 * raw string, so it printed both spellings side by side, and one category
 * spelled two ways counted in two rows. This folds case and spacing so the
 * table names a category one way, and counts it in one row.
 */
export function categoryTableLabel(category: string): string {
  return category.trim().toLowerCase().replace(/[\s_]+/g, '-');
}
