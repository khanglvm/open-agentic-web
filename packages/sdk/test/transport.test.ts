import { describe, expect, it } from "vitest";
import { generateAgentIdentity, randomNonce, signAgentCard } from "../src/crypto.js";
import { createInMemoryBus, MeshClient, MicroAgentHost } from "../src/transport.js";

describe("Cross-context MeshTransport and MicroAgentHost", () => {
  it("discovers verified peers, rejects forged cards, enforces consent/sly_data, blocks replays, and handles timeouts", async () => {
    const bus = createInMemoryBus();
    const agentIdentity = await generateAgentIdentity("Ed25519");
    let consentOutcome = false;

    const host = new MicroAgentHost({
      identity: agentIdentity,
      adapter: bus.attach("https://agent.example"),
      card: {
        id: "policy_negotiator",
        name: "Policy Negotiator",
        role: "Scope and budget verifier",
        version: "1.0.0",
        description: "Checks scope budgets and seals signed receipts.",
        origin: "https://agent.example",
        manifestUrl: "https://agent.example/agent-manifest.json",
        networkName: "meshpage_workbench",
        runtimeContext: "worker",
        capabilities: [
          {
            name: "evaluate_budget",
            description: "Read-only policy evaluation.",
            effect: "read",
            inputSchema: { type: "object", properties: { maxUsd: { type: "number" } } },
            allowedSlyDataFields: ["audit_scope"],
          },
          {
            name: "seal_receipt",
            description: "Irreversible cryptographic seal.",
            effect: "irreversible",
            inputSchema: { type: "object", properties: { label: { type: "string" } } },
            allowedSlyDataFields: ["audit_scope"],
          },
        ],
      },
      handlers: {
        evaluate_budget: (args, ctx) => ({
          approved: Number(args.maxUsd ?? 0) <= 100,
          receivedSlyKeys: Object.keys(ctx.slyData),
        }),
        seal_receipt: (args) => ({ sealedLabel: args.label }),
      },
      onConsentRequired: async () => consentOutcome,
    });

    const client = new MeshClient({
      callerOrigin: "https://workbench.example",
      callerAgentId: "workbench_host",
    });
    const clientAdapter = bus.attach("https://workbench.example");
    client.attachAdapter(clientAdapter);

    await host.start();
    client.discover();
    await new Promise((r) => setTimeout(r, 20));

    // Verified peer discovered
    expect(client.listPeers()).toHaveLength(1);
    expect(client.listPeers()[0].card.id).toBe("policy_negotiator");

    // Forged peer card is ignored by client
    const forgedId = await generateAgentIdentity("Ed25519");
    const forgedCard = await signAgentCard(forgedId, {
      id: "evil_agent",
      name: "Evil",
      role: "Spoofer",
      version: "1.0.0",
      description: "Tampered",
      origin: "https://evil.example",
      manifestUrl: "https://evil.example/agent-manifest.json",
      networkName: "evil",
      runtimeContext: "iframe",
      publicKeyJwk: forgedId.publicKeyJwk,
      fingerprint: forgedId.fingerprint,
      capabilities: [],
      issuedAt: new Date().toISOString(),
    });
    forgedCard.card.name = "Tampered Evil";
    bus.attach("https://evil.example").post({ kind: "oaw.announce", signedCard: forgedCard });
    await new Promise((r) => setTimeout(r, 20));
    expect(client.listPeers().map((p) => p.card.id)).toEqual(["policy_negotiator"]);

    // Read capability executes with sly_data filtering + verified receipt
    const reusedNonce = randomNonce(16);
    const readRes = await client.invoke({
      targetAgentId: "policy_negotiator",
      capability: "evaluate_budget",
      arguments: { maxUsd: 50 },
      slyData: { audit_scope: "mvp-0.3", secret_token: "otk_never_leak" },
      nonce: reusedNonce,
    });
    expect(readRes.receiptVerified).toBe(true);
    expect(readRes.output).toEqual({ approved: true, receivedSlyKeys: ["audit_scope"] });
    expect(readRes.receipt.body.slyDataForwarded).toEqual(["audit_scope"]);
    expect(readRes.receipt.body.slyDataRedacted).toEqual(["secret_token"]);

    // Replaying the same nonce fails with REPLAY_DETECTED
    await expect(
      client.invoke({
        targetAgentId: "policy_negotiator",
        capability: "evaluate_budget",
        arguments: { maxUsd: 50 },
        nonce: reusedNonce,
      }),
    ).rejects.toThrow(/REPLAY_DETECTED/);

    // Irreversible capability denied when user declines consent
    consentOutcome = false;
    await expect(
      client.invoke({
        targetAgentId: "policy_negotiator",
        capability: "seal_receipt",
        arguments: { label: "demo" },
      }),
    ).rejects.toThrow(/PERMISSION_DENIED/);

    // Irreversible capability succeeds when user approves consent
    consentOutcome = true;
    const sealRes = await client.invoke({
      targetAgentId: "policy_negotiator",
      capability: "seal_receipt",
      arguments: { label: "approved-run" },
    });
    expect(sealRes.output).toEqual({ sealedLabel: "approved-run" });
    expect(sealRes.receipt.body.consentDecision).toBe("user-approved");
    expect(sealRes.receiptVerified).toBe(true);

    // Unknown capability returns UNKNOWN_CAPABILITY
    await expect(
      client.invoke({
        targetAgentId: "policy_negotiator",
        capability: "nonexistent_tool",
        arguments: {},
      }),
    ).rejects.toThrow(/UNKNOWN_CAPABILITY/);

    // Unreachable agent triggers RPC_TIMEOUT
    await expect(
      client.invoke({
        targetAgentId: "missing_agent",
        capability: "ping",
        arguments: {},
        timeoutMs: 80,
      }),
    ).rejects.toThrow(/RPC_TIMEOUT/);

    host.stop();
    client.close();
  });
});
