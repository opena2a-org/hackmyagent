import { UNVERIFIED, type Assistant, type AssistantMcpConfig } from './types';

export const CURSOR_INSTRUCTION_FILE = '.cursorrules';
/** The same relative path under the project and under the home folder. */
export const CURSOR_MCP_FILE = '.cursor/mcp.json';
export const CURSOR_CONFIG_FILE = '.cursor/config.json';
/** A folder. */
export const CURSOR_RULES_DIR = '.cursor/rules';

const PROJECT_MCP: AssistantMcpConfig = { path: CURSOR_MCP_FILE, key: 'mcpServers', format: 'json', source: UNVERIFIED };

export const CURSOR: Assistant = {
  id: 'cursor',
  name: 'Cursor',
  processPatterns: [/Cursor\.app/i, /cursor-agent/i],
  instructionFiles: [CURSOR_INSTRUCTION_FILE],
  projectMcpConfigs: [PROJECT_MCP],
  homeMcpConfigs: [
    { path: CURSOR_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Cursor (global)', source: UNVERIFIED },
  ],
  settingsFiles: [CURSOR_CONFIG_FILE, CURSOR_RULES_DIR],
  initMcpTarget: PROJECT_MCP,
  source: UNVERIFIED,
};
