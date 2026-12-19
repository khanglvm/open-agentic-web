import {
  auditOpenAgenticArtifacts,
  createMessagePortAdapter,
  generateAgentIdentity,
  MicroAgentHost,
  type OawLinks,
  type OawManifest,
  type OawNetwork,
} from "@khanglvm/oaw-kit";

declare const self: DedicatedWorkerGlobalScope;

const origin = typeof location !== "undefined" ? location.origin : "worker://citation-extractor";
const adapter = createMessagePortAdapter(self as unknown as Worker);

async function bootWorker(): Promise<void> {
  const identity = await generateAgentIdentity("Ed25519");
  const host = new MicroAgentHost({
    identity,
    adapter,
    card: {
      id: "citation_extractor",
      name: "Spec & Citation Extractor",
      role: "MVP Profile 0.3 conformance and citation parser",
      version: "1.0.0",
      description:
        "Parses agent-manifest.json, Neuro SAN .network.json, and links.json inside a Web Worker to produce structured spec citations and conformance verdicts.",
      origin,
      manifestUrl: `${origin}/agent-manifest.json`,
      networkName: "meshpage_workbench",
      runtimeContext: "worker",
      capabilities: [
        {
          name: "extract_spec_citations",
          description: "Audit manifest and network JSON against MVP Profile 0.3 and return verifiable citations.",
          effect: "read",
          inputSchema: {
            type: "object",
            properties: {
              siteUrl: { type: "string" },
              manifest: { type: "object" },
              network: { type: "object" },
              links: { type: "object" },
              manifestCors: { type: "string" },
              networkCors: { type: "string" },
            },
          },
          allowedSlyDataFields: ["audit_scope", "target_origin"],
        },
      ],
    },
    handlers: {
      extract_spec_citations: async (args, ctx) => {
        const siteUrl = String(args.siteUrl ?? origin);
        const manifest = args.manifest as OawManifest | undefined;
        const network = args.network as OawNetwork | undefined;
        const links = args.links as OawLinks | undefined;
        const report = await auditOpenAgenticArtifacts({
          siteUrl,
          manifest,
          manifestRaw: manifest ? JSON.stringify(manifest) : undefined,
          manifestCors: typeof args.manifestCors === "string" ? args.manifestCors : "*",
          network,
          networkRaw: network ? JSON.stringify(network) : undefined,
          networkCors: typeof args.networkCors === "string" ? args.networkCors : "*",
          links,
          linksRaw: links ? JSON.stringify(links) : undefined,
        });

        const citations = (network?.tools ?? [])
          .filter((t) => !t.class && !t.toolbox)
          .map((agent) => ({
            agentName: agent.name,
            description: agent.function?.description ?? agent.description ?? "",
            toolCount: (agent.tools ?? []).length,
            slyDataDownstream: agent.allow?.to_downstream?.sly_data ?? false,
          }));

        return {
          overall: report.overall,
          passedCount: report.passedCount,
          warnCount: report.warnCount,
          failCount: report.failCount,
          citations,
          checks: report.checks,
          slyDataReceived: Object.keys(ctx.slyData),
        };
      },
    },
  });

  await host.start();
}

void bootWorker();
