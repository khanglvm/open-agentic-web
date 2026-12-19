import {
  createMessagePortAdapter,
  generateAgentIdentity,
  MicroAgentHost,
  sha256Hex,
} from "@khanglvm/oaw-kit";

declare const self: DedicatedWorkerGlobalScope;

const origin = typeof location !== "undefined" ? location.origin : "worker://page-inspector";
const adapter = createMessagePortAdapter(self as unknown as Worker);

async function bootWorker(): Promise<void> {
  const identity = await generateAgentIdentity("Ed25519");
  const host = new MicroAgentHost({
    identity,
    adapter,
    card: {
      id: "page_inspector",
      name: "Page Inspector Agent",
      role: "DOM and discovery metadata verifier",
      version: "1.0.0",
      description:
        "Inspects document <link rel='agent-manifest'>, <meta name='agent-card'>, origin posture, and declared site action surface inside an isolated Web Worker.",
      origin,
      manifestUrl: `${origin}/agent-manifest.json`,
      networkName: "meshpage_workbench",
      runtimeContext: "worker",
      capabilities: [
        {
          name: "inspect_page_metadata",
          description: "Verify page discovery tags, HTTPS posture, and structural fingerprint.",
          effect: "read",
          inputSchema: {
            type: "object",
            properties: {
              pageUrl: { type: "string" },
              manifestHref: { type: "string" },
              agentCardHref: { type: "string" },
              declaredActionCount: { type: "number" },
            },
          },
          allowedSlyDataFields: ["audit_scope"],
        },
      ],
    },
    handlers: {
      inspect_page_metadata: async (args, ctx) => {
        const pageUrl = String(args.pageUrl ?? origin);
        const manifestHref = args.manifestHref ? String(args.manifestHref) : null;
        const agentCardHref = args.agentCardHref ? String(args.agentCardHref) : null;
        const isSecure = pageUrl.startsWith("https://") || pageUrl.includes("localhost") || pageUrl.includes("127.0.0.1");
        const structuralDigest = await sha256Hex(
          JSON.stringify({ pageUrl, manifestHref, agentCardHref, declaredActionCount: args.declaredActionCount ?? 0 }),
        );
        return {
          pageUrl,
          secureContext: isSecure,
          hasManifestLink: Boolean(manifestHref),
          hasAgentCardMeta: Boolean(agentCardHref),
          manifestHref,
          agentCardHref,
          declaredActionCount: Number(args.declaredActionCount ?? 0),
          structuralDigest: structuralDigest.slice(0, 24),
          slyDataReceived: Object.keys(ctx.slyData),
        };
      },
    },
  });

  await host.start();
}

void bootWorker();
