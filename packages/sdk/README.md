# @khanglvm/oaw-kit

Zero-dependency TypeScript library for Open Agentic Web MVP Profile 0.3 discovery, WebCrypto Ed25519 capability attestations, scoped permissions, replay protection, cross-context JSON-RPC transport, and static conformance auditing.

## Quick start

```ts
import {
  createBroadcastChannelAdapter,
  generateAgentIdentity,
  MicroAgentHost,
  probeAndAuditSite,
} from "@khanglvm/oaw-kit";

const identity = await generateAgentIdentity("Ed25519");
const host = new MicroAgentHost({
  identity,
  adapter: createBroadcastChannelAdapter("oaw-meshpage-v1"),
  card: {
    id: "spec_auditor_agent",
    name: "Spec Auditor",
    role: "Conformance verifier",
    version: "1.0.0",
    description: "Checks Open Agentic Web manifests and networks in the browser.",
    origin: location.origin,
    manifestUrl: new URL("./agent-manifest.json", location.href).href,
    networkName: "meshpage_workbench",
    runtimeContext: "main",
    capabilities: [
      {
        name: "audit_site",
        description: "Fetch and validate a public agentic website.",
        effect: "read",
        inputSchema: { type: "object", properties: { url: { type: "string" } } },
        allowedSlyDataFields: ["audit_scope"],
      },
    ],
  },
  handlers: {
    audit_site: ({ url }) => probeAndAuditSite(String(url)),
  },
});

await host.start();
```

## Exports

- `generateAgentIdentity`, `signAgentCard`, `verifyAgentCard`, `signExecutionReceipt`, `verifyExecutionReceipt`, `canonicalJson`, `sha256Hex`
- `filterSlyData`, `PermissionManager`, `ReplayGuard`
- `createBroadcastChannelAdapter`, `createMessagePortAdapter`, `createInMemoryBus`, `MicroAgentHost`, `MeshClient`
- `auditOpenAgenticArtifacts`, `probeAndAuditSite`, `validateSlyDataRules`, `scanForSecrets`, `discoverFromDocument`
