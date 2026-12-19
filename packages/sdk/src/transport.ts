import {
  canonicalJson,
  randomNonce,
  sha256Hex,
  signAgentCard,
  signExecutionReceipt,
  verifyAgentCard,
  verifyExecutionReceipt,
} from "./crypto.js";
import { filterSlyData, PermissionManager, ReplayGuard } from "./permissions.js";
import type {
  AgentCapability,
  AgentCard,
  AgentIdentity,
  RpcErrorObject,
  RpcRequest,
  RpcResponse,
  SignedAgentCard,
  SignedExecutionReceipt,
} from "./types.js";

export type MeshEnvelope =
  | { kind: "oaw.discover"; requestId: string; fromOrigin: string }
  | { kind: "oaw.announce"; signedCard: SignedAgentCard }
  | { kind: "oaw.rpc.request"; request: RpcRequest }
  | { kind: "oaw.rpc.response"; response: RpcResponse };

export interface MeshTransportAdapter {
  post(message: MeshEnvelope): void;
  subscribe(listener: (message: MeshEnvelope, sourceOrigin?: string) => void): () => void;
  close?(): void;
}

export function createBroadcastChannelAdapter(channelName = "oaw-meshpage-v1"): MeshTransportAdapter {
  const channel = new BroadcastChannel(channelName);
  const listeners = new Set<(msg: MeshEnvelope, origin?: string) => void>();
  channel.onmessage = (event: MessageEvent<MeshEnvelope>) => {
    for (const fn of listeners) {
      fn(event.data, typeof location !== "undefined" ? location.origin : "browser://local");
    }
  };
  return {
    post(message: MeshEnvelope) {
      channel.postMessage(message);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    close() {
      channel.close();
      listeners.clear();
    },
  };
}

export function createMessagePortAdapter(port: MessagePort | Worker): MeshTransportAdapter {
  const listeners = new Set<(msg: MeshEnvelope, origin?: string) => void>();
  const handler = (event: MessageEvent<MeshEnvelope>) => {
    for (const fn of listeners) {
      fn(event.data, typeof location !== "undefined" ? location.origin : "worker://local");
    }
  };
  port.addEventListener("message", handler as EventListener);
  if ("start" in port && typeof port.start === "function") {
    port.start();
  }
  return {
    post(message: MeshEnvelope) {
      port.postMessage(message);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
        port.removeEventListener("message", handler as EventListener);
      };
    },
  };
}

export function createInMemoryBus(): {
  attach(origin?: string): MeshTransportAdapter;
} {
  const endpoints = new Set<{
    origin: string;
    listeners: Set<(msg: MeshEnvelope, sourceOrigin?: string) => void>;
  }>();

  return {
    attach(origin = "https://mesh.local"): MeshTransportAdapter {
      const endpoint = { origin, listeners: new Set<(msg: MeshEnvelope, sourceOrigin?: string) => void>() };
      endpoints.add(endpoint);
      return {
        post(message: MeshEnvelope) {
          for (const target of endpoints) {
            if (target === endpoint) continue;
            for (const fn of target.listeners) {
              queueMicrotask(() => fn(structuredClone(message), endpoint.origin));
            }
          }
        },
        subscribe(listener) {
          endpoint.listeners.add(listener);
          return () => endpoint.listeners.delete(listener);
        },
        close() {
          endpoints.delete(endpoint);
          endpoint.listeners.clear();
        },
      };
    },
  };
}

export type CapabilityHandler = (
  args: Record<string, unknown>,
  context: {
    callerOrigin: string;
    callerAgentId: string;
    slyData: Record<string, unknown>;
  },
) => Promise<unknown> | unknown;

export interface ConsentPromptInfo {
  callerOrigin: string;
  callerAgentId: string;
  agentId: string;
  capability: AgentCapability;
  args: Record<string, unknown>;
  slyDataKeys: string[];
}

export interface MicroAgentHostOptions {
  identity: AgentIdentity;
  card: Omit<AgentCard, "publicKeyJwk" | "fingerprint" | "issuedAt">;
  adapter: MeshTransportAdapter;
  handlers: Record<string, CapabilityHandler>;
  permissions?: PermissionManager;
  replayGuard?: ReplayGuard;
  onConsentRequired?: (info: ConsentPromptInfo) => Promise<boolean>;
  onReceiptIssued?: (receipt: SignedExecutionReceipt) => void;
}

export class MicroAgentHost {
  readonly identity: AgentIdentity;
  readonly permissions: PermissionManager;
  readonly replayGuard: ReplayGuard;
  private readonly adapter: MeshTransportAdapter;
  private readonly handlers: Record<string, CapabilityHandler>;
  private readonly onConsentRequired?: (info: ConsentPromptInfo) => Promise<boolean>;
  private readonly onReceiptIssued?: (receipt: SignedExecutionReceipt) => void;
  private signedCardPromise: Promise<SignedAgentCard>;
  private unsubscribe?: () => void;

  constructor(options: MicroAgentHostOptions) {
    this.identity = options.identity;
    this.adapter = options.adapter;
    this.handlers = options.handlers;
    this.permissions = options.permissions ?? new PermissionManager();
    this.replayGuard = options.replayGuard ?? new ReplayGuard();
    this.onConsentRequired = options.onConsentRequired;
    this.onReceiptIssued = options.onReceiptIssued;

    const fullCard: AgentCard = {
      ...options.card,
      publicKeyJwk: options.identity.publicKeyJwk,
      fingerprint: options.identity.fingerprint,
      issuedAt: new Date().toISOString(),
    };
    this.signedCardPromise = signAgentCard(options.identity, fullCard);
  }

  async start(): Promise<SignedAgentCard> {
    const signedCard = await this.signedCardPromise;
    this.unsubscribe = this.adapter.subscribe((msg) => {
      void this.handleMessage(msg, signedCard);
    });
    this.adapter.post({ kind: "oaw.announce", signedCard });
    return signedCard;
  }

  stop(): void {
    this.unsubscribe?.();
    this.adapter.close?.();
  }

  async getSignedCard(): Promise<SignedAgentCard> {
    return this.signedCardPromise;
  }

  private async handleMessage(msg: MeshEnvelope, signedCard: SignedAgentCard): Promise<void> {
    if (msg.kind === "oaw.discover") {
      this.adapter.post({ kind: "oaw.announce", signedCard });
      return;
    }
    if (msg.kind !== "oaw.rpc.request") return;

    const req = msg.request;
    if (req.params.targetAgentId !== signedCard.card.id) return;

    const respondError = (error: RpcErrorObject): void => {
      this.adapter.post({
        kind: "oaw.rpc.response",
        response: { jsonrpc: "2.0", id: req.id, error },
      });
    };

    const replay = this.replayGuard.checkAndRecord(req.params.nonce, req.params.timestamp);
    if (!replay.ok) {
      respondError({ code: "REPLAY_DETECTED", message: replay.reason ?? "Replay detected." });
      return;
    }

    const cap = signedCard.card.capabilities.find((c) => c.name === req.params.capability);
    const handler = this.handlers[req.params.capability];
    if (!cap || !handler) {
      respondError({
        code: "UNKNOWN_CAPABILITY",
        message: `Agent "${signedCard.card.id}" does not expose capability "${req.params.capability}".`,
      });
      return;
    }

    let consentDecision: "auto-read" | "user-approved" | "user-declined" | "policy-denied" = "auto-read";
    let allowedSlyFields = cap.allowedSlyDataFields ?? [];

    if (cap.effect !== "read") {
      const grantCheck = this.permissions.consume(
        req.params.callerOrigin,
        signedCard.card.id,
        cap.name,
      );
      if (grantCheck.allowed && grantCheck.permission) {
        consentDecision = "user-approved";
        allowedSlyFields = grantCheck.permission.allowedSlyDataFields;
      } else if (this.onConsentRequired) {
        const approved = await this.onConsentRequired({
          callerOrigin: req.params.callerOrigin,
          callerAgentId: req.params.callerAgentId,
          agentId: signedCard.card.id,
          capability: cap,
          args: req.params.arguments,
          slyDataKeys: Object.keys(req.params.slyData ?? {}),
        });
        if (!approved) {
          consentDecision = "user-declined";
          const inputHash = await sha256Hex(canonicalJson(req.params.arguments));
          const outputHash = await sha256Hex("declined");
          const receipt = await signExecutionReceipt(this.identity, {
            receiptId: `rcpt_${randomNonce(8)}`,
            taskId: req.id,
            agentId: signedCard.card.id,
            agentName: signedCard.card.name,
            capability: cap.name,
            effect: cap.effect,
            callerOrigin: req.params.callerOrigin,
            callerAgentId: req.params.callerAgentId,
            inputHash,
            outputHash,
            slyDataForwarded: [],
            slyDataRedacted: Object.keys(req.params.slyData ?? {}),
            consentDecision,
            status: "denied",
            executedAt: new Date().toISOString(),
            signerFingerprint: this.identity.fingerprint,
          });
          this.onReceiptIssued?.(receipt);
          respondError({
            code: "PERMISSION_DENIED",
            message: `User declined ${signedCard.card.id}.${cap.name} (${cap.effect}).`,
            data: { receipt },
          });
          return;
        }
        consentDecision = "user-approved";
      } else {
        consentDecision = "policy-denied";
        respondError({
          code: "PERMISSION_DENIED",
          message: grantCheck.reason ?? `Scope denied for ${signedCard.card.id}.${cap.name}.`,
        });
        return;
      }
    }

    const filtered = filterSlyData(req.params.slyData, allowedSlyFields);
    const inputHash = await sha256Hex(canonicalJson({ args: req.params.arguments, slyData: filtered.forwarded }));

    try {
      const output = await handler(req.params.arguments, {
        callerOrigin: req.params.callerOrigin,
        callerAgentId: req.params.callerAgentId,
        slyData: filtered.forwarded,
      });
      const outputHash = await sha256Hex(canonicalJson(output));
      const receipt = await signExecutionReceipt(this.identity, {
        receiptId: `rcpt_${randomNonce(8)}`,
        taskId: req.id,
        agentId: signedCard.card.id,
        agentName: signedCard.card.name,
        capability: cap.name,
        effect: cap.effect,
        callerOrigin: req.params.callerOrigin,
        callerAgentId: req.params.callerAgentId,
        inputHash,
        outputHash,
        slyDataForwarded: Object.keys(filtered.forwarded),
        slyDataRedacted: filtered.redacted,
        consentDecision,
        status: "succeeded",
        executedAt: new Date().toISOString(),
        signerFingerprint: this.identity.fingerprint,
      });
      this.onReceiptIssued?.(receipt);
      this.adapter.post({
        kind: "oaw.rpc.response",
        response: {
          jsonrpc: "2.0",
          id: req.id,
          result: { output, receipt },
        },
      });
    } catch (err) {
      respondError({
        code: "EXECUTION_ERROR",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
}

export class MeshClient {
  private readonly peers = new Map<string, SignedAgentCard>();
  private readonly pending = new Map<
    string,
    {
      resolve: (res: RpcResponse) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  private readonly adapters: MeshTransportAdapter[] = [];
  private readonly unsubscribers: Array<() => void> = [];
  private readonly peerListeners = new Set<(peers: SignedAgentCard[]) => void>();
  readonly callerOrigin: string;
  readonly callerAgentId: string;

  constructor(options: { callerOrigin: string; callerAgentId: string }) {
    this.callerOrigin = options.callerOrigin;
    this.callerAgentId = options.callerAgentId;
  }

  attachAdapter(adapter: MeshTransportAdapter): void {
    this.adapters.push(adapter);
    const unsub = adapter.subscribe((msg) => {
      void this.onMessage(msg);
    });
    this.unsubscribers.push(unsub);
  }

  onPeersChange(listener: (peers: SignedAgentCard[]) => void): () => void {
    this.peerListeners.add(listener);
    listener(this.listPeers());
    return () => this.peerListeners.delete(listener);
  }

  listPeers(): SignedAgentCard[] {
    return Array.from(this.peers.values());
  }

  discover(): void {
    const requestId = `disc_${randomNonce(6)}`;
    for (const adapter of this.adapters) {
      adapter.post({ kind: "oaw.discover", requestId, fromOrigin: this.callerOrigin });
    }
  }

  async invoke(params: {
    targetAgentId: string;
    capability: string;
    arguments: Record<string, unknown>;
    slyData?: Record<string, unknown>;
    timeoutMs?: number;
    nonce?: string;
    timestamp?: number;
  }): Promise<{
    output: unknown;
    receipt: SignedExecutionReceipt;
    receiptVerified: boolean;
  }> {
    const id = `rpc_${randomNonce(8)}`;
    const request: RpcRequest = {
      jsonrpc: "2.0",
      id,
      method: "oaw.invoke",
      params: {
        targetAgentId: params.targetAgentId,
        capability: params.capability,
        arguments: params.arguments,
        slyData: params.slyData,
        callerOrigin: this.callerOrigin,
        callerAgentId: this.callerAgentId,
        nonce: params.nonce ?? randomNonce(16),
        timestamp: params.timestamp ?? Date.now(),
      },
    };

    const timeoutMs = params.timeoutMs ?? 6000;
    const response = await new Promise<RpcResponse>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve({
          jsonrpc: "2.0",
          id,
          error: {
            code: "RPC_TIMEOUT",
            message: `Invocation ${params.targetAgentId}.${params.capability} timed out after ${timeoutMs}ms.`,
          },
        });
      }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      for (const adapter of this.adapters) {
        adapter.post({ kind: "oaw.rpc.request", request });
      }
    });

    if (response.error) {
      const err = new Error(`[${response.error.code}] ${response.error.message}`) as Error & {
        code?: string;
        data?: Record<string, unknown>;
      };
      err.code = response.error.code;
      err.data = response.error.data;
      throw err;
    }

    if (!response.result) {
      throw new Error("[INVALID_REQUEST] Empty RPC response.");
    }

    const receiptCheck = await verifyExecutionReceipt(response.result.receipt);
    if (!receiptCheck.valid) {
      throw new Error(`[INVALID_SIGNATURE] ${receiptCheck.reason}`);
    }

    return {
      output: response.result.output,
      receipt: response.result.receipt,
      receiptVerified: true,
    };
  }

  close(): void {
    for (const unsub of this.unsubscribers) unsub();
    for (const pending of this.pending.values()) clearTimeout(pending.timer);
    this.pending.clear();
    this.peerListeners.clear();
  }

  private async onMessage(msg: MeshEnvelope): Promise<void> {
    if (msg.kind === "oaw.announce") {
      const check = await verifyAgentCard(msg.signedCard);
      if (!check.valid) return;
      this.peers.set(msg.signedCard.card.id, msg.signedCard);
      const snapshot = this.listPeers();
      for (const listener of this.peerListeners) listener(snapshot);
      return;
    }

    if (msg.kind === "oaw.rpc.response") {
      const waiter = this.pending.get(msg.response.id);
      if (!waiter) return;
      clearTimeout(waiter.timer);
      this.pending.delete(msg.response.id);
      waiter.resolve(msg.response);
    }
  }
}
