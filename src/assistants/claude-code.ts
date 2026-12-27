import { UNVERIFIED, type Assistant, type AssistantMcpConfig } from './types';

export const CLAUDE_INSTRUCTION_FILE = 'CLAUDE.md';
export const CLAUDE_PROJECT_MCP_FILE = '.mcp.json';
/** The folder Claude Code keeps its project and home settings in. */
export const CLAUDE_DIR = '.claude';
export const CLAUDE_SETTINGS_FILE = '.claude/settings.json';
export const CLAUDE_LOCAL_SETTINGS_FILE = '.claude/settings.local.json';
export const CLAUDE_HOME_MCP_FILE = '.claude/mcp_servers.json';
export const CLAUDE_HOME_STATE_FILE = '.claude.json';

const PROJECT_MCP: AssistantMcpConfig = {
  path: CLAUDE_PROJECT_MCP_FILE,
  key: 'mcpServers',
  format: 'json',
  // Recorded in this repository under #757.
  source: 'measured with `claude mcp list` at Claude Code 2.1.273',
};

export const CLAUDE_CODE: Assistant = {
  id: 'claude-code',
  name: 'Claude Code',
  processPatterns: [/@anthropic-ai\/claude-code/i, /\bclaude\s*$/im, /\bclaude\s+/i],
  instructionFiles: [CLAUDE_INSTRUCTION_FILE],
  projectMcpConfigs: [PROJECT_MCP],
  homeMcpConfigs: [
    { path: CLAUDE_HOME_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Claude Code (global)', source: UNVERIFIED },
    // The user-scope servers are under `mcpServers`; the file's other top-level
    // keys are settings and per-project state, so the root is not a server map.
    { path: CLAUDE_HOME_STATE_FILE, key: 'mcpServers', format: 'json', label: 'Claude Code (user)', rootIsServerMap: false, source: UNVERIFIED },
  ],
  settingsFiles: [CLAUDE_SETTINGS_FILE, CLAUDE_LOCAL_SETTINGS_FILE],
  // `detect` has always probed the settings files before the instruction file.
  detectFileOrder: [CLAUDE_SETTINGS_FILE, CLAUDE_LOCAL_SETTINGS_FILE, CLAUDE_INSTRUCTION_FILE],
  initMcpTarget: PROJECT_MCP,
  source: UNVERIFIED,
};
