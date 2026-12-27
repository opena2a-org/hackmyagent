import { UNVERIFIED, type Assistant } from './types';

export const CLAUDE_DESKTOP_MAC_MCP_FILE = 'Library/Application Support/Claude/claude_desktop_config.json';
export const CLAUDE_DESKTOP_LINUX_MCP_FILE = '.config/Claude/claude_desktop_config.json';
/** Relative to `%APPDATA%`. */
export const CLAUDE_DESKTOP_WINDOWS_MCP_FILE = 'Claude/claude_desktop_config.json';

export const CLAUDE_DESKTOP: Assistant = {
  id: 'claude-desktop',
  name: 'Claude Desktop',
  processPatterns: [],
  instructionFiles: [],
  projectMcpConfigs: [],
  // The first two carry no `os`: `detect` has always read both on every system.
  homeMcpConfigs: [
    { path: CLAUDE_DESKTOP_MAC_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Claude Desktop', source: UNVERIFIED },
    { path: CLAUDE_DESKTOP_LINUX_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Claude Desktop', source: UNVERIFIED },
    { path: CLAUDE_DESKTOP_WINDOWS_MCP_FILE, key: 'mcpServers', format: 'json', label: 'Claude Desktop', os: 'win32', source: UNVERIFIED },
  ],
  settingsFiles: [],
  source: UNVERIFIED,
};
