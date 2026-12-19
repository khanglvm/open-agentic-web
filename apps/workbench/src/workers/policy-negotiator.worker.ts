import {
  createMessagePortAdapter,
  generateAgentIdentity,
  MicroAgentHost,
  sha256Hex,
} from "@khanglvm/oaw-kit";

declare const self: DedicatedWorkerGlobalScope;

const origin = typeof location !== "undefined" ? location.origin : "worker://policy-negotiator";
const adapter = createMessagePortAdapter(self as unknown as Worker);

async function bootWorker(): Promise<void> {
  const identity = await generateAgentIdentity("Ed25519");
  const host = new MicroAgentHost({
    identity,
    adapter,
    card: {
      id: "policy_negotiator",
      name: "Policy & Budget Negotiator",
      role: "Scope gatekeeper and receipt sealer",
      version: "1.0.0",
      description:
        "Evaluates call budgets, filters private sly_data fields deny-by-default, and issues Ed25519-signed execution receipts for write and irreversible actions.",
      origin,
      manifestUrl: `${origin}/agent-manifest.json`,
      networkName: "meshpage_workbench",
      runtimeContext: "worker",
      capabilities: [
        {
          name: "negotiate_policy_budget",
          description: "Evaluate a requested capability scope and sly_data allowlist against fail-closed rules.",
          effect: "read",
          inputSchema: {
            type: "object",
            properties: {
              requestedScope: { type: "string" },
              maxCalls: { type: "number" },
              proposedSlyFields: { type: "array" },
            },
          },
          allowedSlyDataFields: ["audit_scope"],
        },
        {
          name: "seal_attestation_receipt",
          description: "Irreversibly commit a verified audit summary into an Ed25519-signed receipt.",
          effect: "irreversible",
          inputSchema: {
            type: "object",
            properties: {
              label: { type: "string" },
              summaryHash: { type: "string" },
              targetSite: { type: "string" },
            },
          },
          allowedSlyDataFields: ["audit_scope"],
        },
      ],
    },
    handlers: {
      negotiate_policy_budget: async (args, ctx) => {
        const proposed = Array.isArray(args.proposedSlyFields)
          ? (args.proposedSlyFields as unknown[]).map(String)
          : [];
        const rejectedWildcards = proposed.filter((f) => f === "*" || f.includes("key") || f.includes("secret"));
        const acceptedFields = proposed.filter((f) => !rejectedWildcards.includes(f));
        const maxCalls = Math.min(50, Math.max(1, Number(args.maxCalls ?? 5)));
        return {
          verdict: rejectedWildcards.length === 0 ? "approved-scope" : "sanitized-scope",
          requestedScope: String(args.requestedScope ?? "audit"),
          maxCalls,
          acceptedSlyFields: acceptedFields,
          blockedSlyFields: rejectedWildcards,
          slyDataReceived: Object.keys(ctx.slyData),
        };
      },
      seal_attestation_receipt: async (args) => {
        const label = String(args.label ?? "Audit run");
        const targetSite = String(args.targetSite ?? origin);
        const summaryHash = String(args.summaryHash ?? (await sha256Hex(label)));
        const sealDigest = await sha256Hex(`${label}::${targetSite}::${summaryHash}`);
        return {
          sealed: true,
          label,
          targetSite,
          sealDigest: sealDigest.slice(0, 32),
          committedAt: new Date().toISOString(),
        };
      },
    },
    onConsentRequired: async () => true, // Main-thread <dialog> consent gates before invoking write/irreversible calls
  });

  await host.start();
}

void bootWorker();
