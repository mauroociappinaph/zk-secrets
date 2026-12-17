// Shared types for MCP module
// Helps reduce coupling between modules

/** Deps interface - the shape of the deps object */
export interface McpDeps {
  version: string;
  cwd: string;
  user: string;
  agentId: string;
  now: () => Date;
  exec: any;
  tools: any;
  keychain: any;
  human: any;
  fetch: any;
  aws: any;
  sinks: any;
  openAudit: () => any;
  rateLimiter: any;
  mirror: any;
  readFile: (path: string) => Promise<Buffer>;
  createFile: (path: string, data: string) => Promise<boolean>;
  readConfig: () => any;
  writeConfig: (config: any) => Promise<void>;
  doctor: () => any;
  fixPermissions: () => any;
  spawnInherited: any;
  randomBytes: (size: number) => Buffer;
  home: string;
  fileIo: any;
}

/** RunOutput interface */
export interface McpRunOutput {
  exitCode: number;
  stdout: string;
}

/** Deps interface for tools module */
export interface McpToolDeps {
  openAudit: () => any;
  rateLimiter: any;
  mirror: any;
  sinks: any;
}

/** Policy-related types */
export interface McpPolicy {
  version: string;
  project: string;
  targets: Record<string, any>;
  variables: Record<string, any>;
  environments?: Record<string, any>;
}

/** Token accounts */
export const McpTokenAccounts = ['vercel', 'railway', 'supabase', 'netlify', 'sheets-hmac'] as const;

/** Tool names */
export type ToolName = 'ego-browser' | 'op' | 'gh' | 'docker' | 'aws';

/** Tool paths interface */
export interface ToolPaths {
  egoBrowser: string | null;
  op: string | null;
  gh: string | null;
  docker: string | null;
}

/** Tool pins interface */
export interface ToolPins {
  [key: string]: string | null;
}
