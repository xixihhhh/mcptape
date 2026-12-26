export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: unknown;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export type JsonRpcMessage = JsonRpcRequest | JsonRpcResponse;

export type FramingMode = 'ndjson' | 'content-length';

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  [key: string]: unknown;
}

export interface McpServerConfig {
  name: string;
  source: string;
  transport: 'stdio' | 'http';
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  url?: string;
  headers?: Record<string, string>;
  disabled?: boolean;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityFinding {
  id: string;
  ruleId: string;
  severity: Severity;
  category:
    | 'prompt-injection'
    | 'invisible-unicode'
    | 'exfiltration'
    | 'credential-forwarding'
    | 'broad-exec'
    | 'supply-chain'
    | 'schema-bloat'
    | 'rug-pull';
  serverName: string;
  toolName?: string;
  title: string;
  message: string;
  evidence?: string;
  remediation: string;
}

export interface ToolTokenBreakdown {
  name: string;
  descriptionTokens: number;
  schemaTokens: number;
  totalTokens: number;
  bytes: number;
  sha256: string;
  findings: SecurityFinding[];
  annotations?: McpToolAnnotations;
}

export interface ServerAuditResult {
  serverName: string;
  source: string;
  transport: 'stdio' | 'http';
  commandSummary: string;
  status: 'ok' | 'offline' | 'error' | 'timeout';
  error?: string;
  protocolVersion?: string;
  serverInfo?: { name?: string; version?: string };
  probeLatencyMs: number;
  toolCount: number;
  staticTokens: number;
  windowPercent: number;
  tools: ToolTokenBreakdown[];
  findings: SecurityFinding[];
  rawTools?: McpToolDefinition[];
}

export interface AuditReport {
  version: string;
  generatedAt: string;
  contextWindow: number;
  mode: 'live' | 'offline' | 'demo';
  servers: ServerAuditResult[];
  totals: {
    serverCount: number;
    okServers: number;
    errorServers: number;
    toolCount: number;
    staticTokens: number;
    windowPercent: number;
    findingsBySeverity: Record<Severity, number>;
    totalFindings: number;
    riskScore: number;
    riskGrade: 'A' | 'B' | 'C' | 'D' | 'F';
  };
}

export interface LockedToolEntry {
  name: string;
  sha256: string;
  descriptionHash: string;
  schemaHash: string;
  descriptionPreview: string;
  estTokens: number;
  propertyKeys: string[];
  requiredKeys: string[];
  riskSeverity: Severity | 'none';
}

export interface LockedServerEntry {
  serverName: string;
  commandSummary?: string;
  lockedAt: string;
  toolCount: number;
  totalTokens: number;
  tools: Record<string, LockedToolEntry>;
}

export interface McpTapeLockfile {
  schemaVersion: 1;
  generatedBy: string;
  updatedAt: string;
  servers: Record<string, LockedServerEntry>;
}

export interface SchemaDiffItem {
  serverName: string;
  toolName: string;
  change: 'added' | 'removed' | 'modified';
  previousHash?: string;
  currentHash?: string;
  descriptionChanged?: boolean;
  schemaChanged?: boolean;
  previousDescriptionPreview?: string;
  currentDescriptionPreview?: string;
  addedProperties?: string[];
  removedProperties?: string[];
  tokenDelta: number;
  newFindings: SecurityFinding[];
}

export interface SchemaDiffResult {
  hasDrift: boolean;
  hasSecurityRegression: boolean;
  totalTokenDelta: number;
  items: SchemaDiffItem[];
}

export type TapeRecordKind =
  | 'session_start'
  | 'session_end'
  | 'rpc_request'
  | 'rpc_response'
  | 'rpc_notification'
  | 'policy_block'
  | 'lock_violation'
  | 'stderr';

export interface TapeRecord {
  seq: number;
  timestamp: string;
  sessionId: string;
  serverName: string;
  kind: TapeRecordKind;
  direction: 'client->server' | 'server->client' | 'proxy->client' | 'stderr' | 'meta';
  id?: JsonRpcId;
  method?: string;
  toolName?: string;
  latencyMs?: number;
  reqBytes?: number;
  resBytes?: number;
  estReqTokens?: number;
  estResTokens?: number;
  isError?: boolean;
  blocked?: boolean;
  blockReason?: string;
  redacted?: boolean;
  redactionCount?: number;
  securityFindings?: SecurityFinding[];
  stderrLines?: string[];
  payload?: unknown;
  meta?: Record<string, unknown>;
}

export interface TapeIndexEntry {
  id: string;
  filePath: string;
  serverName: string;
  transport: 'stdio' | 'http';
  startedAt: string;
  endedAt?: string;
  requestCount: number;
  toolCallCount: number;
  errorCount: number;
  blockedCount: number;
  findingCount: number;
  staticTokens: number;
  runtimeTokens: number;
  totalTokens: number;
  sizeBytes: number;
}

export interface TapeIndexFile {
  version: 1;
  updatedAt: string;
  tapes: TapeIndexEntry[];
}

export interface FirewallPolicy {
  readOnly: boolean;
  allow: string[];
  deny: string[];
}

export type LockEnforcementMode = 'block' | 'strip' | 'warn';
