import { describe, expect, it } from "vitest";
import { auditOpenAgenticArtifacts } from "../src/conformance.js";
import { generateAgentIdentity, signAgentCard } from "../src/crypto.js";
import type { OawManifest, OawNetwork } from "../src/types.js";

const VALID_MANIFEST: OawManifest = {
  brand: "MeshPage",
  networks: [
    {
      name: "meshpage_workbench",
      front_man: "meshpage_coordinator",
      hocon: "./meshpage_workbench.network.json",
    },
  ],
  llm_router: {
    base_url: "https://api.otari.ai/api/v1",
    byok_router: "https://api.otari.ai/api/v1",
    mock: false,
  },
  allowed_peers: ["https://montbaga.github.io"],
  peer_policy: { mode: "closed", deny_origins: [] },
  actions: {
    version: 1,
    module: "./site-actions.js",
    bridge: "./bridge/action-bridge.html",
    agentTools: ["get_workbench_state", "seal_signed_receipt"],
  },
};

const VALID_NETWORK: OawNetwork = {
  metadata: { description: "MeshPage workbench network" },
  tools: [
    {
      name: "meshpage_coordinator",
      function: { description: "Coordinates spec audits and receipts." },
      instructions: "Delegate audits to spec_auditor and use website_get_workbench_state.",
      allow: { to_downstream: { sly_data: ["audit_scope"] } },
      tools: ["spec_auditor", "website_get_workbench_state", "website_seal_signed_receipt"],
    },
    {
      name: "spec_auditor",
      function: { description: "Checks MVP Profile 0.3 conformance." },
      instructions: "Inspect manifest and network fields.",
      tools: ["website_get_workbench_state"],
    },
    { name: "website_get_workbench_state", toolbox: "website_get_workbench_state" },
    { name: "website_seal_signed_receipt", toolbox: "website_seal_signed_receipt" },
  ],
};

describe("Open Agentic Web MVP Profile 0.3 conformance auditor", () => {
  it("passes a fully conforming site with verified Ed25519 Agent Card", async () => {
    const id = await generateAgentIdentity("Ed25519");
    const signedCard = await signAgentCard(id, {
      id: "meshpage_coordinator",
      name: "MeshPage",
      role: "Coordinator",
      version: "1.0.0",
      description: "MeshPage workbench",
      origin: "https://khanglvm.github.io",
      manifestUrl: "https://khanglvm.github.io/open-agentic-web/agent-manifest.json",
      networkName: "meshpage_workbench",
      runtimeContext: "main",
      publicKeyJwk: id.publicKeyJwk,
      fingerprint: id.fingerprint,
      capabilities: [],
      issuedAt: new Date().toISOString(),
    });

    const report = await auditOpenAgenticArtifacts({
      siteUrl: "https://khanglvm.github.io/open-agentic-web/",
      manifest: VALID_MANIFEST,
      manifestRaw: JSON.stringify(VALID_MANIFEST),
      manifestCors: "*",
      network: VALID_NETWORK,
      networkRaw: JSON.stringify(VALID_NETWORK),
      networkCors: "*",
      links: { version: 1, networks: { meshpage_workbench: {} } },
      agentCard: signedCard,
    });

    expect(report.overall).toBe("pass");
    expect(report.failCount).toBe(0);
    expect(report.warnCount).toBe(0);
    expect(report.checks.find((c) => c.id === "agent_card.signature")?.status).toBe("pass");
  });

  it("ignores colon-newline strings in instructions while flagging actual Windows/Unix local paths", async () => {
    const cleanNet: OawNetwork = {
      ...VALID_NETWORK,
      tools: [
        {
          ...VALID_NETWORK.tools![0],
          instructions: "Workflow:\n- Check manifest\n- Report results",
        },
        ...VALID_NETWORK.tools!.slice(1),
      ],
    };
    const cleanReport = await auditOpenAgenticArtifacts({
      siteUrl: "https://khanglvm.github.io/open-agentic-web/",
      manifest: VALID_MANIFEST,
      manifestRaw: JSON.stringify(VALID_MANIFEST),
      manifestCors: "*",
      network: cleanNet,
      networkRaw: JSON.stringify(cleanNet),
      networkCors: "*",
    });
    expect(cleanReport.checks.find((c) => c.id === "network.data_only")?.status).toBe("pass");

    const localPathNet: OawNetwork = {
      ...VALID_NETWORK,
      tools: [
        {
          ...VALID_NETWORK.tools![0],
          instructions: "Load C:\\Users\\dev\\keys.json",
        },
        ...VALID_NETWORK.tools!.slice(1),
      ],
    };
    const warnReport = await auditOpenAgenticArtifacts({
      siteUrl: "https://khanglvm.github.io/open-agentic-web/",
      manifest: VALID_MANIFEST,
      manifestRaw: JSON.stringify(VALID_MANIFEST),
      manifestCors: "*",
      network: localPathNet,
      networkRaw: JSON.stringify(localPathNet),
      networkCors: "*",
    });
    expect(warnReport.checks.find((c) => c.id === "network.data_only")?.status).toBe("warn");
  });

  it("fails wildcard sly_data, unresolved substitutions, missing CORS, and leaked API keys", async () => {
    const badNetwork: OawNetwork = {
      tools: [
        {
          name: "meshpage_coordinator",
          instructions: "Use ${MODEL_NAME}",
          allow: { to_downstream: { sly_data: ["*"] } },
          tools: [],
        },
      ],
    };

    const report = await auditOpenAgenticArtifacts({
      siteUrl: "https://bad.example/",
      manifest: VALID_MANIFEST,
      manifestRaw: JSON.stringify(VALID_MANIFEST) + "\n// otk_abcdefghijklmnopqrstuvwxyz123456",
      manifestCors: null,
      network: badNetwork,
      networkRaw: JSON.stringify(badNetwork),
      networkCors: null,
    });

    expect(report.overall).toBe("fail");
    expect(report.checks.find((c) => c.id === "manifest.cors")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "network.cors")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "network.data_only")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "network.private_context")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "files.secrets")?.status).toBe("fail");
  });
});
