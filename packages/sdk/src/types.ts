export type CapabilityEffect = "read" | "write" | "irreversible";

export type SigningAlgorithm = "Ed25519" | "ECDSA-P256";

export interface JsonSchemaObject {
  type: "object";
  properties?: Record<string, Record<string, unknown>>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface AgentCapability {
  name: string;
  description: string;
  effect: CapabilityEffect;
  inputSchema: JsonSchemaObject;
  allowedSlyDataFields?: string[];
}

export interface AgentCard {
  id: string;
  name: string;
  role: string;
  version: string;
  description: string;
  origin: string;
  manifestUrl: string;
  networkName: string;
  runtimeContext: "worker" | "iframe" | "tab" | "main";
  publicKeyJwk: JsonWebKey;
  fingerprint: string;
  capabilities: AgentCapability[];
  issuedAt: string;
  expiresAt?: string;
}

export interface SignedAgentCard {
  card: AgentCard;
  algorithm: SigningAlgorithm;
  signature: string;
}

export interface AgentIdentity {
  algorithm: SigningAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
  fingerprint: string;
}

export interface ScopedPermission {
  id: string;
  callerOrigin: string;
  agentId: string;
  capability: string;
  effect: CapabilityEffect;
  allowedSlyDataFields: string[];
  maxCalls: number;
  usedCalls: number;
  grantedAt: string;
  expiresAt: string;
}

export interface SlyDataFilterResult {
  forwarded: Record<string, unknown>;
  redacted: string[];
}

export interface RpcRequest {
  jsonrpc: "2.0";
  id: string;
  method: "oaw.invoke";
  params: {
    targetAgentId: string;
    capability: string;
    arguments: Record<string, unknown>;
    slyData?: Record<string, unknown>;
    callerOrigin: string;
    callerAgentId: string;
    nonce: string;
    timestamp: number;
  };
}

export interface SignedExecutionReceiptBody {
  receiptId: string;
  taskId: string;
  agentId: string;
  agentName: string;
  capability: string;
  effect: CapabilityEffect;
  callerOrigin: string;
  callerAgentId: string;
  inputHash: string;
  outputHash: string;
  slyDataForwarded: string[];
  slyDataRedacted: string[];
  consentDecision: "auto-read" | "user-approved" | "user-declined" | "policy-denied";
  status: "succeeded" | "denied" | "failed";
  executedAt: string;
  signerFingerprint: string;
}

export interface SignedExecutionReceipt {
  body: SignedExecutionReceiptBody;
  algorithm: SigningAlgorithm;
  signature: string;
  publicKeyJwk: JsonWebKey;
}

export interface RpcErrorObject {
  code:
    | "PERMISSION_DENIED"
    | "REPLAY_DETECTED"
    | "UNKNOWN_AGENT"
    | "UNKNOWN_CAPABILITY"
    | "INVALID_SIGNATURE"
    | "INVALID_REQUEST"
    | "RPC_TIMEOUT"
    | "EXECUTION_ERROR";
  message: string;
  data?: Record<string, unknown>;
}

export interface RpcResponse {
  jsonrpc: "2.0";
  id: string;
  result?: {
    output: unknown;
    receipt: SignedExecutionReceipt;
  };
  error?: RpcErrorObject;
}

export interface OawManifestNetworkEntry {
  name: string;
  front_man: string;
  hocon: string;
  description?: string;
  tags?: string[];
  sample_queries?: string[];
}

export interface OawManifest {
  brand?: string;
  networks?: OawManifestNetworkEntry[];
  llm_router?: {
    base_url?: string;
    byok_router?: string;
    mock?: boolean;
    publisher_funded?: boolean;
  };
  allowed_peers?: string[];
  peer_policy?: {
    mode?: string;
    deny_origins?: string[];
    note?: string;
  };
  actions?: {
    version?: number;
    module?: string;
    bridge?: string;
    agentTools?: Array<string | { name: string }>;
  };
  [key: string]: unknown;
}

export interface OawNetworkTool {
  name: string;
  function?: {
    description?: string;
    parameters?: Record<string, unknown>;
  };
  description?: string;
  instructions?: string;
  tools?: Array<string | { url?: string; tools?: string[]; [key: string]: unknown }>;
  class?: string;
  toolbox?: string;
  allow?: {
    sly_data?: unknown;
    to_downstream?: { sly_data?: unknown };
    to_upstream?: { sly_data?: unknown };
    from_downstream?: { sly_data?: unknown };
  };
  [key: string]: unknown;
}

export interface OawNetwork {
  metadata?: {
    description?: string;
    sample_queries?: string[];
  };
  llm_config?: {
    model_name?: string;
  };
  max_steps?: number;
  link_slots?: Record<string, unknown> | string[];
  links?: Record<string, string>;
  tools?: OawNetworkTool[];
  [key: string]: unknown;
}

export interface OawLinks {
  version?: number;
  networks?: Record<string, Record<string, string>>;
}

export type CheckStatus = "pass" | "warn" | "fail" | "info";

export interface ConformanceCheckResult {
  code: string;
  id: string;
  title: string;
  spec: string;
  status: CheckStatus;
  detail: string;
}

export interface ArtifactSnapshot {
  url: string;
  status: number;
  corsHeader: string | null;
  sha256: string | null;
  bytes: number;
  error?: string;
}

export interface ConformanceReport {
  siteUrl: string;
  checkedAt: string;
  overall: "pass" | "warn" | "fail";
  passedCount: number;
  warnCount: number;
  failCount: number;
  checks: ConformanceCheckResult[];
  artifacts: {
    manifest?: ArtifactSnapshot;
    network?: ArtifactSnapshot;
    links?: ArtifactSnapshot;
    agentCard?: ArtifactSnapshot;
  };
  manifest?: OawManifest;
  network?: OawNetwork;
  agentCard?: SignedAgentCard | AgentCard;
}
