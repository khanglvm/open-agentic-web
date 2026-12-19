import {
  auditOpenAgenticArtifacts,
  canonicalJson,
  createBroadcastChannelAdapter,
  createMessagePortAdapter,
  discoverFromDocument,
  generateAgentIdentity,
  MeshClient,
  probeAndAuditSite,
  randomNonce,
  sha256Hex,
  signExecutionReceipt,
  verifyExecutionReceipt,
  type AgentIdentity,
  type ConformanceReport,
  type MeshEnvelope,
  type MeshTransportAdapter,
  type OawLinks,
  type OawManifest,
  type OawNetwork,
  type SignedAgentCard,
  type SignedExecutionReceipt,
} from "@khanglvm/oaw-kit";

export interface PolicyRuleRecord {
  id: string;
  callerOrigin: string;
  agentId: string;
  capability: string;
  effect: "read" | "write" | "irreversible";
  allowedSlyDataFields: string[];
  maxCalls: number;
  createdAt: string;
}

export interface TraceEvent {
  id: string;
  timestamp: string;
  phase: "discovery" | "rpc" | "policy" | "consent" | "receipt" | "error";
  agentId: string;
  capability: string;
  summary: string;
  status: "ok" | "denied" | "error";
  receiptId?: string;
}

export interface ReceiptLedgerEntry {
  receipt: SignedExecutionReceipt;
  label: string;
  verified: boolean;
  outputSummary: string;
}

export interface PendingConfirmation {
  title: string;
  description: string;
  actionName: string;
  origin: string;
  effect: string;
  args: Record<string, unknown>;
  confirmLabel: string;
  declineLabel: string;
  resolve: (confirmed: boolean) => void;
}

declare global {
  interface Window {
    __MESHPAGE_API__?: {
      getState: () => Promise<Record<string, unknown>>;
      auditSite: (targetUrl: string) => Promise<Record<string, unknown>>;
      stagePolicyRule: (input: {
        agentId: string;
        capability: string;
        maxCalls: number;
        allowedSlyDataFields: string[];
      }) => Promise<Record<string, unknown>>;
      sealSignedReceipt: (input: {
        label: string;
        scopeSummary: string;
        expectedVersion: number;
      }) => Promise<Record<string, unknown>>;
    };
  }
}

export function createIframeAdapter(iframe: HTMLIFrameElement): MeshTransportAdapter {
  const listeners = new Set<(msg: MeshEnvelope, origin?: string) => void>();
  const handler = (event: MessageEvent<MeshEnvelope>) => {
    if (event.source !== iframe.contentWindow) return;
    if (!event.data || typeof event.data !== "object" || !("kind" in event.data)) return;
    for (const fn of listeners) {
      fn(event.data, event.origin || "sandbox://iframe-opaque-origin");
    }
  };
  window.addEventListener("message", handler);
  return {
    post(message: MeshEnvelope) {
      iframe.contentWindow?.postMessage(message, "*");
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    close() {
      window.removeEventListener("message", handler);
      listeners.clear();
    },
  };
}

export class WorkbenchController {
  readonly client: MeshClient;
  private workers: Worker[] = [];
  private broadcastAdapter: MeshTransportAdapter | null = null;
  private iframeAdapter: MeshTransportAdapter | null = null;
  private hostIdentity: AgentIdentity | null = null;

  stateVersion = 1;
  peers: SignedAgentCard[] = [];
  policyRules: PolicyRuleRecord[] = [];
  traces: TraceEvent[] = [];
  receipts: ReceiptLedgerEntry[] = [];
  latestAudit: ConformanceReport | null = null;
  private listeners = new Set<() => void>();

  constructor() {
    this.client = new MeshClient({
      callerOrigin: typeof location !== "undefined" ? location.origin : "https://khanglvm.github.io",
      callerAgentId: "meshpage_workbench_host",
    });

    this.policyRules = [
      {
        id: "rule_default_audit",
        callerOrigin: this.client.callerOrigin,
        agentId: "citation_extractor",
        capability: "extract_spec_citations",
        effect: "read",
        allowedSlyDataFields: ["audit_scope", "target_origin"],
        maxCalls: 25,
        createdAt: new Date().toISOString(),
      },
      {
        id: "rule_default_policy",
        callerOrigin: this.client.callerOrigin,
        agentId: "policy_negotiator",
        capability: "negotiate_policy_budget",
        effect: "read",
        allowedSlyDataFields: ["audit_scope"],
        maxCalls: 15,
        createdAt: new Date().toISOString(),
      },
    ];
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(): void {
    for (const fn of this.listeners) fn();
  }

  private pushTrace(event: Omit<TraceEvent, "id" | "timestamp">): void {
    this.traces = [
      {
        ...event,
        id: `tr_${randomNonce(5)}`,
        timestamp: new Date().toISOString(),
      },
      ...this.traces,
    ].slice(0, 40);
    this.emit();
  }

  async start(): Promise<void> {
    this.hostIdentity = await generateAgentIdentity("Ed25519");

    this.client.onPeersChange((updated) => {
      const prevIds = new Set(this.peers.map((p) => p.card.id));
      this.peers = updated;
      for (const peer of updated) {
        if (!prevIds.has(peer.card.id)) {
          this.pushTrace({
            phase: "discovery",
            agentId: peer.card.id,
            capability: "oaw.announce",
            summary: `Verified ${peer.algorithm} Agent Card (${peer.card.fingerprint}) from ${peer.card.runtimeContext}`,
            status: "ok",
          });
        }
      }
      this.emit();
    });

    // 1. Spawn the 3 isolated Web Worker micro-agents
    const w1 = new Worker(new URL("./workers/page-inspector.worker.ts", import.meta.url), { type: "module" });
    const w2 = new Worker(new URL("./workers/citation-extractor.worker.ts", import.meta.url), { type: "module" });
    const w3 = new Worker(new URL("./workers/policy-negotiator.worker.ts", import.meta.url), { type: "module" });
    this.workers = [w1, w2, w3];
    for (const w of this.workers) {
      this.client.attachAdapter(createMessagePortAdapter(w));
    }

    // 2. Attach cross-tab BroadcastChannel mesh adapter
    if (typeof BroadcastChannel !== "undefined") {
      this.broadcastAdapter = createBroadcastChannelAdapter("oaw-meshpage-v1");
      this.client.attachAdapter(this.broadcastAdapter);
    }

    // 3. Expose live window.__MESHPAGE_API__ for public/site-actions.js
    this.registerWindowBridge();

    // Trigger discovery once workers initialize
    setTimeout(() => this.client.discover(), 180);
    setTimeout(() => this.client.discover(), 700);
  }

  attachSandboxIframe(iframe: HTMLIFrameElement): void {
    this.iframeAdapter?.close?.();
    this.iframeAdapter = createIframeAdapter(iframe);
    this.client.attachAdapter(this.iframeAdapter);
    setTimeout(() => this.client.discover(), 250);
  }

  discoverPeers(): void {
    this.client.discover();
    this.pushTrace({
      phase: "discovery",
      agentId: "mesh_bus",
      capability: "oaw.discover",
      summary: "Broadcast signed Agent Card discovery probe across workers, sandbox iframe, and tabs.",
      status: "ok",
    });
  }

  async runMultiAgentPipeline(): Promise<{
    pageResult: unknown;
    specResult: unknown;
    policyResult: unknown;
    iframeResult: unknown;
    pipelineHash: string;
  }> {
    const siteBase = new URL("./", window.location.href).href;
    const discovered = discoverFromDocument(document, window.location.href);

    // Load MeshPage's own published artifacts for worker verification
    const [manifestRes, networkRes, linksRes] = await Promise.all([
      fetch(new URL("agent-manifest.json", siteBase).href),
      fetch(new URL("meshpage_workbench.network.json", siteBase).href),
      fetch(new URL("links.json", siteBase).href),
    ]);
    const manifestText = await manifestRes.text();
    const manifest = JSON.parse(manifestText) as OawManifest;
    const network = (await networkRes.json()) as OawNetwork;
    const links = (await linksRes.json()) as OawLinks;
    const manifestHash = await sha256Hex(manifestText);

    const sensitiveSlyData = {
      audit_scope: "mvp-profile-0.3",
      target_origin: window.location.origin,
      byok_api_key: "otk_local_never_leave_browser",
      visitor_email: "private@browser.local",
    };

    // Step 1: Page Inspector Web Worker
    const step1 = await this.client.invoke({
      targetAgentId: "page_inspector",
      capability: "inspect_page_metadata",
      arguments: {
        pageUrl: window.location.href,
        manifestHref: discovered.manifestUrl ?? "",
        agentCardHref: discovered.agentCardUrl ?? "",
        declaredActionCount: manifest.actions?.agentTools?.length ?? 0,
      },
      slyData: sensitiveSlyData,
    });
    this.recordReceipt("Page metadata inspection", step1.receipt, step1.output);

    // Step 2: Spec & Citation Extractor Web Worker
    const step2 = await this.client.invoke({
      targetAgentId: "citation_extractor",
      capability: "extract_spec_citations",
      arguments: {
        siteUrl: siteBase,
        manifest,
        network,
        links,
        manifestCors: manifestRes.headers.get("access-control-allow-origin") ?? "*",
        networkCors: networkRes.headers.get("access-control-allow-origin") ?? "*",
      },
      slyData: sensitiveSlyData,
    });
    this.recordReceipt("MVP 0.3 citation extraction", step2.receipt, step2.output);

    // Step 3: Policy & Budget Negotiator Web Worker
    const step3 = await this.client.invoke({
      targetAgentId: "policy_negotiator",
      capability: "negotiate_policy_budget",
      arguments: {
        requestedScope: "meshpage_audit_pipeline",
        maxCalls: 10,
        proposedSlyFields: ["audit_scope", "*", "byok_api_key"],
      },
      slyData: sensitiveSlyData,
    });
    this.recordReceipt("Policy budget negotiation", step3.receipt, step3.output);

    // Step 4: Sandboxed Iframe Peer (opaque origin)
    let iframeOutput: unknown = null;
    if (this.peers.some((p) => p.card.id === "sandbox_iframe_peer")) {
      const step4 = await this.client.invoke({
        targetAgentId: "sandbox_iframe_peer",
        capability: "verify_claim_bundle",
        arguments: {
          claim: `MeshPage MVP 0.3 audit (${(step2.output as { passedCount?: number })?.passedCount ?? 0} checks passed)`,
          manifestHash,
        },
        slyData: sensitiveSlyData,
      });
      iframeOutput = step4.output;
      this.recordReceipt("Sandboxed iframe countersignature", step4.receipt, step4.output);
    }

    // If a live cross-tab Peer Tab is also connected over BroadcastChannel, ping it too!
    const tabPeers = this.peers.filter((p) => p.card.runtimeContext === "tab");
    for (const tabPeer of tabPeers) {
      try {
        const tabRes = await this.client.invoke({
          targetAgentId: tabPeer.card.id,
          capability: "attest_cross_tab_task",
          arguments: { manifestHash, fromUrl: window.location.href },
          slyData: sensitiveSlyData,
        });
        this.recordReceipt(`Cross-tab peer (${tabPeer.card.name})`, tabRes.receipt, tabRes.output);
      } catch (err) {
        this.pushTrace({
          phase: "error",
          agentId: tabPeer.card.id,
          capability: "attest_cross_tab_task",
          summary: err instanceof Error ? err.message : String(err),
          status: "error",
        });
      }
    }

    const pipelineHash = await sha256Hex(
      canonicalJson({ step1: step1.output, step2: step2.output, step3: step3.output, iframeOutput }),
    );
    return {
      pageResult: step1.output,
      specResult: step2.output,
      policyResult: step3.output,
      iframeResult: iframeOutput,
      pipelineHash,
    };
  }

  async sealPipelineReceipt(label: string, summaryHash: string): Promise<SignedExecutionReceipt> {
    const res = await this.client.invoke({
      targetAgentId: "policy_negotiator",
      capability: "seal_attestation_receipt",
      arguments: {
        label,
        summaryHash,
        targetSite: window.location.href,
      },
      slyData: { audit_scope: "receipt-seal", secret_key: "never_forward" },
    });
    this.stateVersion += 1;
    this.recordReceipt(label, res.receipt, res.output);
    return res.receipt;
  }

  async verifyReceiptTamperTest(index: number): Promise<{ originalValid: boolean; tamperedValid: boolean }> {
    const entry = this.receipts[index];
    if (!entry) return { originalValid: false, tamperedValid: false };
    const original = await verifyExecutionReceipt(entry.receipt);
    const mutated = structuredClone(entry.receipt);
    mutated.body.outputHash = `${mutated.body.outputHash.slice(0, -1)}${mutated.body.outputHash.endsWith("0") ? "1" : "0"}`;
    const tampered = await verifyExecutionReceipt(mutated);
    return { originalValid: original.valid, tamperedValid: tampered.valid };
  }

  async auditLiveSite(targetUrl: string): Promise<ConformanceReport> {
    const resolved =
      targetUrl === "self" ? new URL("./", window.location.href).href : targetUrl;
    const report = await probeAndAuditSite(resolved);
    this.latestAudit = report;
    this.pushTrace({
      phase: "rpc",
      agentId: "spec_inspector",
      capability: "audit_manifest_spec",
      summary: `Audited ${resolved}: ${report.passedCount} pass, ${report.warnCount} warn, ${report.failCount} fail.`,
      status: report.failCount === 0 ? "ok" : "error",
    });
    this.emit();
    return report;
  }

  async auditRawJson(manifestJson: string, networkJson: string, siteUrl: string): Promise<ConformanceReport> {
    const manifest = JSON.parse(manifestJson) as OawManifest;
    const network = JSON.parse(networkJson) as OawNetwork;
    const report = await auditOpenAgenticArtifacts({
      siteUrl,
      manifest,
      manifestRaw: manifestJson,
      network,
      networkRaw: networkJson,
    });
    this.latestAudit = report;
    this.emit();
    return report;
  }

  private recordReceipt(label: string, receipt: SignedExecutionReceipt, output: unknown): void {
    const summary =
      typeof output === "object" && output !== null
        ? Object.entries(output as Record<string, unknown>)
            .slice(0, 3)
            .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
            .join(", ")
        : String(output);
    this.receipts = [{ receipt, label, verified: true, outputSummary: summary }, ...this.receipts].slice(0, 30);
    this.pushTrace({
      phase: "receipt",
      agentId: receipt.body.agentId,
      capability: receipt.body.capability,
      summary: `${label} (${receipt.algorithm} ${receipt.body.signerFingerprint}; sly_data redacted: ${receipt.body.slyDataRedacted.length})`,
      status: "ok",
      receiptId: receipt.body.receiptId,
    });
  }

  private registerWindowBridge(): void {
    window.__MESHPAGE_API__ = {
      getState: async () => ({
        ok: true,
        site: "MeshPage Workbench",
        specProfile: "Open Agentic Web MVP Profile 0.3",
        stateVersion: this.stateVersion,
        hostFingerprint: this.hostIdentity?.fingerprint ?? "initializing",
        activePeers: this.peers.map((p) => ({
          id: p.card.id,
          name: p.card.name,
          context: p.card.runtimeContext,
          algorithm: p.algorithm,
          fingerprint: p.card.fingerprint,
          capabilities: p.card.capabilities.map((c) => c.name),
        })),
        policyRules: this.policyRules,
        sealedReceiptsCount: this.receipts.length,
        latestAudit: this.latestAudit
          ? {
              siteUrl: this.latestAudit.siteUrl,
              overall: this.latestAudit.overall,
              passedCount: this.latestAudit.passedCount,
              warnCount: this.latestAudit.warnCount,
              failCount: this.latestAudit.failCount,
            }
          : null,
      }),
      auditSite: async (targetUrl: string) => {
        const report = await this.auditLiveSite(targetUrl);
        return {
          ok: true,
          siteUrl: report.siteUrl,
          overall: report.overall,
          passedCount: report.passedCount,
          warnCount: report.warnCount,
          failCount: report.failCount,
          checks: report.checks.map((c) => ({ code: c.code, id: c.id, status: c.status, detail: c.detail })),
        };
      },
      stagePolicyRule: async (input) => {
        if (input.allowedSlyDataFields.includes("*")) {
          return { ok: false, reason: "Wildcard '*' is forbidden in sly_data allowlists." };
        }
        this.stateVersion += 1;
        const rule: PolicyRuleRecord = {
          id: `rule_${randomNonce(5)}`,
          callerOrigin: this.client.callerOrigin,
          agentId: input.agentId,
          capability: input.capability,
          effect: "write",
          allowedSlyDataFields: input.allowedSlyDataFields,
          maxCalls: input.maxCalls,
          createdAt: new Date().toISOString(),
        };
        this.policyRules = [rule, ...this.policyRules];
        this.pushTrace({
          phase: "policy",
          agentId: input.agentId,
          capability: "stage_policy_rule",
          summary: `Staged scoped rule for ${input.agentId}.${input.capability} (budget ${input.maxCalls}, sly_data [${input.allowedSlyDataFields.join(", ")}])`,
          status: "ok",
        });
        this.emit();
        return { ok: true, stateVersion: this.stateVersion, rule };
      },
      sealSignedReceipt: async (input) => {
        if (!this.hostIdentity) {
          this.hostIdentity = await generateAgentIdentity("Ed25519");
        }
        const inputHash = await sha256Hex(canonicalJson(input));
        const output = {
          label: input.label,
          scopeSummary: input.scopeSummary,
          sealedAt: new Date().toISOString(),
        };
        const outputHash = await sha256Hex(canonicalJson(output));
        const receipt = await signExecutionReceipt(this.hostIdentity, {
          receiptId: `rcpt_${randomNonce(8)}`,
          taskId: `act_${randomNonce(6)}`,
          agentId: "meshpage_coordinator",
          agentName: "MeshPage Coordinator",
          capability: "seal_signed_receipt",
          effect: "irreversible",
          callerOrigin: this.client.callerOrigin,
          callerAgentId: "agent_runtime",
          inputHash,
          outputHash,
          slyDataForwarded: ["audit_scope"],
          slyDataRedacted: [],
          consentDecision: "user-approved",
          status: "succeeded",
          executedAt: new Date().toISOString(),
          signerFingerprint: this.hostIdentity.fingerprint,
        });
        this.stateVersion += 1;
        this.recordReceipt(input.label, receipt, output);
        return {
          ok: true,
          stateVersion: this.stateVersion,
          receiptId: receipt.body.receiptId,
          algorithm: receipt.algorithm,
          signerFingerprint: receipt.body.signerFingerprint,
          signaturePreview: `${receipt.signature.slice(0, 24)}...`,
        };
      },
    };
  }

  stop(): void {
    for (const w of this.workers) w.terminate();
    this.broadcastAdapter?.close?.();
    this.iframeAdapter?.close?.();
    this.client.close();
  }
}
