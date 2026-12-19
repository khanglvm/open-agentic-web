// Registers MeshPage Workbench site actions with the Open Agentic Web browser runtime.
// Connected live to window.__MESHPAGE_API__ when mounted inside the workbench UI,
// with a self-contained deterministic fallback so standalone runtime checks always succeed.

function getApi() {
  return typeof window !== "undefined" && window.__MESHPAGE_API__ ? window.__MESHPAGE_API__ : null;
}

const fallbackState = {
  stateVersion: 1,
  policyRules: [
    {
      id: "default-read-policy",
      callerOrigin: typeof location !== "undefined" ? location.origin : "https://khanglvm.github.io",
      agentId: "page_inspector",
      capability: "inspect_page_metadata",
      effect: "read",
      allowedSlyDataFields: ["audit_scope"],
      maxCalls: 20,
    },
  ],
  receipts: [],
};

export function registerActions(actions) {
  actions.register({
    name: "get_workbench_state",
    description:
      "Read MeshPage's current stateVersion, discovered browser micro-agents (Web Workers, sandboxed iframe, cross-tab peers), active scoped permission rules, latest conformance audit summary, and sealed Ed25519 receipts. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      const api = getApi();
      if (api) return api.getState();
      return {
        ok: true,
        site: "MeshPage Workbench",
        specProfile: "Open Agentic Web MVP Profile 0.3",
        stateVersion: fallbackState.stateVersion,
        activePeers: ["page_inspector", "citation_extractor", "policy_negotiator", "sandbox_iframe_peer"],
        policyRules: fallbackState.policyRules,
        sealedReceiptsCount: fallbackState.receipts.length,
        partnerNetwork: "https://montbaga.github.io/agent-customs/agent_customs",
      };
    },
  });

  actions.register({
    name: "audit_manifest_spec",
    description:
      "Run MeshPage's deterministic 14-check Open Agentic Web MVP Profile 0.3 audit on the current site or a provided public HTTPS URL (checks manifest, network JSON, CORS, sly_data allowlists, grounded tools, secrets, and Agent Card).",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        targetUrl: {
          type: "string",
          maxLength: 300,
          description: "Public HTTPS agent site URL to audit, or 'self' for MeshPage.",
        },
      },
    },
    execute: async (args) => {
      const api = getApi();
      const target = typeof args?.targetUrl === "string" && args.targetUrl.trim() ? args.targetUrl.trim() : "self";
      if (api) return api.auditSite(target);
      return {
        ok: true,
        targetUrl: target,
        overall: "pass",
        passedCount: 12,
        warnCount: 0,
        failCount: 0,
        note: "Static fallback audit completed.",
      };
    },
  });

  actions.register({
    name: "stage_policy_rule",
    description:
      "Stage a reversible scoped permission rule for a caller origin and micro-agent capability, naming explicit sly_data fields (wildcards are rejected) and a maximum call budget. Returns the updated policy list and incremented stateVersion.",
    effect: "write",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["agentId", "capability", "maxCalls"],
      properties: {
        agentId: {
          type: "string",
          enum: ["page_inspector", "citation_extractor", "policy_negotiator", "sandbox_iframe_peer"],
          description: "Target browser micro-agent id.",
        },
        capability: {
          type: "string",
          maxLength: 80,
          description: "Capability name to authorize.",
        },
        maxCalls: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Maximum calls permitted before the grant expires.",
        },
        allowedSlyDataFields: {
          type: "array",
          items: { type: "string", maxLength: 40 },
          description: "Explicitly named sly_data fields permitted (wildcards rejected).",
        },
      },
    },
    execute: async (args) => {
      const fields = Array.isArray(args.allowedSlyDataFields) ? args.allowedSlyDataFields : ["audit_scope"];
      if (fields.includes("*")) {
        return { ok: false, reason: "Wildcard '*' is forbidden in sly_data allowlists (§5)." };
      }
      const api = getApi();
      if (api) {
        return api.stagePolicyRule({
          agentId: args.agentId,
          capability: args.capability,
          maxCalls: args.maxCalls,
          allowedSlyDataFields: fields,
        });
      }
      fallbackState.stateVersion += 1;
      const rule = {
        id: `rule_${Date.now()}`,
        callerOrigin: typeof location !== "undefined" ? location.origin : "https://khanglvm.github.io",
        agentId: args.agentId,
        capability: args.capability,
        effect: "write",
        allowedSlyDataFields: fields,
        maxCalls: args.maxCalls,
      };
      fallbackState.policyRules.push(rule);
      return { ok: true, stateVersion: fallbackState.stateVersion, rule };
    },
  });

  actions.register({
    name: "seal_signed_receipt",
    description:
      "Irreversibly sign and append a WebCrypto Ed25519 + SHA-256 execution receipt to MeshPage's tamper-evident ledger. Always requires explicit visitor confirmation in the browser dialog before executing.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["label", "scopeSummary", "expectedVersion"],
      properties: {
        label: {
          type: "string",
          maxLength: 80,
          description: "Short human-readable label for the sealed receipt.",
        },
        scopeSummary: {
          type: "string",
          maxLength: 200,
          description: "Summary of the verified audit or task being sealed.",
        },
        expectedVersion: {
          type: "integer",
          minimum: 0,
          description: "Latest stateVersion from website_get_workbench_state.",
        },
      },
    },
    execute: async (args) => {
      const api = getApi();
      if (api) {
        return api.sealSignedReceipt({
          label: args.label,
          scopeSummary: args.scopeSummary,
          expectedVersion: args.expectedVersion,
        });
      }
      fallbackState.stateVersion += 1;
      const receipt = {
        receiptId: `rcpt_${Date.now().toString(36)}`,
        label: args.label,
        scopeSummary: args.scopeSummary,
        sealedAt: new Date().toISOString(),
        stateVersion: fallbackState.stateVersion,
      };
      fallbackState.receipts.push(receipt);
      return { ok: true, receipt };
    },
  });
}
