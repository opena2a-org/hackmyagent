/**
 * The assistant table: one record per assistant, one file per record.
 *
 * Which files an assistant reads, which key its MCP server map is under and
 * how its process is named are facts about that assistant. They are written
 * once, in this folder, and every reader and writer takes them from here:
 * `detect`, the `secure` file discovery, the classifier, the governance file
 * list, the external probe paths and `init-mcp`. No file outside this folder
 * spells one of these paths as a string; that is held by
 * __tests__/assistants/assistant-table-contract.test.ts.
 *
 * Each record says where its facts come from. A fact moved here from an
 * earlier list with no recorded source is marked `unverified`.
 *
 * To add an assistant: add its file, add it to `ASSISTANTS`, and add
 * `test-fixtures/assistants/<id>/tree.json`.
 *
 * Dependency-free on purpose: `init-mcp` imports this at CLI startup.
 */

import type { Assistant } from './types';
import { CLAUDE_CODE } from './claude-code';
import { CLAUDE_DESKTOP } from './claude-desktop';
import { CURSOR } from './cursor';
import { VSCODE } from './vscode';
import { GITHUB_COPILOT } from './github-copilot';
import { WINDSURF } from './windsurf';
import { AIDER } from './aider';
import { CONTINUE } from './continue';
import { CLINE } from './cline';
import { AMAZON_Q } from './amazon-q';
import { TABNINE } from './tabnine';
import { SOURCEGRAPH_CODY } from './sourcegraph-cody';
import { SUPERMAVEN } from './supermaven';
import { AUGMENT_CODE } from './augment-code';

export * from './types';
export * from './claude-code';
export * from './claude-desktop';
export * from './cursor';
export * from './vscode';
export * from './github-copilot';
export * from './windsurf';
export * from './aider';
export * from './continue';
export * from './cline';
export * from './amazon-q';
export * from './tabnine';
export * from './sourcegraph-cody';
export * from './supermaven';
export * from './augment-code';

/**
 * Every assistant. The order is the order `detect` matches processes and
 * lists home configs in, and the order `init-mcp` picks a target in.
 */
export const ASSISTANTS: readonly Assistant[] = [
  CLAUDE_CODE,
  CLAUDE_DESKTOP,
  CURSOR,
  VSCODE,
  GITHUB_COPILOT,
  WINDSURF,
  AIDER,
  CONTINUE,
  CLINE,
  AMAZON_Q,
  TABNINE,
  SOURCEGRAPH_CODY,
  SUPERMAVEN,
  AUGMENT_CODE,
];

/**
 * Every assistant, in the order `detect` probes a project's instruction and
 * settings files in. The credential finding and the broad-permission finding
 * cite the first file that carries one, so this order is part of what a run
 * reports and is kept apart from the order of `ASSISTANTS`: Cursor's files
 * come before Claude Code's, as in the list `detect` had before this table,
 * and every other record follows in table order.
 * Held by __tests__/scanner/detect-ai-config-probe-order.test.ts.
 */
export const ASSISTANTS_IN_CONFIG_PROBE_ORDER: readonly Assistant[] = [
  CURSOR,
  CLAUDE_CODE,
  ...ASSISTANTS.filter((a) => a !== CURSOR && a !== CLAUDE_CODE),
];

/** The record with this id. Throws rather than returning one nobody named. */
export function assistant(id: string): Assistant {
  const found = ASSISTANTS.find((a) => a.id === id);
  if (!found) throw new Error(`No assistant with id ${id}`);
  return found;
}

/** The instruction and settings files of one assistant, in the order `detect` probes them. */
export function assistantProjectFiles(a: Assistant): string[] {
  return a.detectFileOrder ?? [...a.instructionFiles, ...a.settingsFiles];
}

/** Every instruction file of every assistant, project-relative. */
export const ASSISTANT_INSTRUCTION_FILES: readonly string[] = [
  ...new Set(ASSISTANTS.flatMap((a) => a.instructionFiles)),
];

/** The instruction files that sit at the project root, by name. */
export const ASSISTANT_ROOT_INSTRUCTION_FILES: readonly string[] =
  ASSISTANT_INSTRUCTION_FILES.filter((f) => !f.includes('/'));

/** Every project MCP config path of every assistant, project-relative. */
export const ASSISTANT_PROJECT_MCP_FILES: readonly string[] = [
  ...new Set(ASSISTANTS.flatMap((a) => a.projectMcpConfigs.map((c) => c.path))),
];

/** Every top-level key some assistant keeps its MCP server map under. */
export const ASSISTANT_MCP_KEYS: readonly string[] = [
  ...new Set(
    ASSISTANTS.flatMap((a) => [...a.projectMcpConfigs, ...a.homeMcpConfigs].map((c) => c.key)),
  ),
];
