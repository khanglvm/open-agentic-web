// Public read-only actions shared by MeshPage Workbench with any Open Agentic Website
// through the cross-origin Action Bridge (callerOrigins: ["*"]).

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function registerActions(actions) {
  actions.register({
    name: "get_workbench_state",
    description:
      "Read MeshPage Workbench's published manifest metadata, supported MVP Profile 0.3 checks, and public micro-agent catalog. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      const manifestUrl = new URL("../agent-manifest.json", import.meta.url).href;
      const res = await fetch(manifestUrl);
      const text = await res.text();
      const manifest = JSON.parse(text);
      return {
        ok: true,
        brand: manifest.brand,
        specProfile: "Open Agentic Web MVP Profile 0.3",
        manifestSha256: await sha256Hex(text),
        networks: manifest.networks.map((n) => ({ name: n.name, front_man: n.front_man })),
        sharedCapabilities: ["get_workbench_state", "audit_manifest_spec", "verify_artifact_digest"],
      };
    },
  });

  actions.register({
    name: "audit_manifest_spec",
    description:
      "Fetch a public CORS-enabled Open Agentic Web site's agent-manifest.json and verify core MVP Profile 0.3 manifest rules. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["targetUrl"],
      properties: {
        targetUrl: {
          type: "string",
          maxLength: 300,
          description: "Public HTTPS site URL to inspect.",
        },
      },
    },
    execute: async (args) => {
      const base = args.targetUrl.endsWith("/") ? args.targetUrl : `${args.targetUrl}/`;
      const manifestUrl = new URL("agent-manifest.json", base).href;
      const res = await fetch(manifestUrl, { mode: "cors", credentials: "omit" });
      if (!res.ok) {
        return { ok: false, reason: `Manifest fetch returned HTTP ${res.status}.`, url: manifestUrl };
      }
      const text = await res.text();
      const manifest = JSON.parse(text);
      const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
      return {
        ok: true,
        url: manifestUrl,
        brand: manifest.brand ?? null,
        networkCount: networks.length,
        hasRouter: Boolean(manifest.llm_router?.base_url || manifest.llm_router?.byok_router),
        hasPeerPolicy: Boolean(manifest.peer_policy || manifest.allowed_peers),
        manifestSha256: await sha256Hex(text),
      };
    },
  });

  actions.register({
    name: "verify_artifact_digest",
    description:
      "Compute the SHA-256 digest of a public CORS-enabled artifact URL and compare it with an expected hex hash. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["artifactUrl", "expectedSha256"],
      properties: {
        artifactUrl: { type: "string", maxLength: 300 },
        expectedSha256: { type: "string", maxLength: 64 },
      },
    },
    execute: async (args) => {
      const res = await fetch(args.artifactUrl, { mode: "cors", credentials: "omit" });
      if (!res.ok) {
        return { ok: false, reason: `Artifact returned HTTP ${res.status}.` };
      }
      const actual = await sha256Hex(await res.text());
      return {
        ok: true,
        matches: actual.toLowerCase() === String(args.expectedSha256).toLowerCase(),
        actualSha256: actual,
      };
    },
  });
}
