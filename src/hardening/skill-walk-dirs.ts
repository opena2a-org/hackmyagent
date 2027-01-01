/**
 * Dot-directories `findSkillFiles` enters BY NAME. Every other dot-directory —
 * `.git`, `.venv`, `.cache`, `.hackmyagent-backup` — stays skipped, and so does
 * `node_modules`.
 *
 * `.claude` is here because that is where skills actually live on disk:
 * `.claude/skills/<name>/SKILL.md`. Until HMA-07 the walk skipped every
 * dot-directory except the three OpenClaw ones, so a reverse-shell SKILL.md at
 * `.claude/skills/x/SKILL.md` received NO SKILL-* check while the byte-identical
 * twin at `skills/x/SKILL.md` was reported CRITICAL. That is a false clean on
 * the most common layout, not a coverage gap at the margin.
 *
 * Named entries, not "every dot-directory": widening the walk to all of them
 * puts the scanner inside `.git` objects and `.venv` site-packages, which is
 * cost with no skill in it.
 *
 * In a file of its own because `fix-all --with-aim` writes `installed_hash` into
 * the skill files the scanner reads, and no others.
 */
export const SKILL_WALK_DOT_DIRS: ReadonlySet<string> = new Set([
  '.openclaw',
  '.moltbot',
  '.clawdbot',
  '.claude',
]);
