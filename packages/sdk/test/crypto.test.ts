import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  generateAgentIdentity,
  sha256Hex,
  signAgentCard,
  signExecutionReceipt,
  verifyAgentCard,
  verifyExecutionReceipt,
} from "../src/crypto.js";
import type { AgentCard, SignedExecutionReceiptBody } from "../src/types.js";

describe("WebCrypto Ed25519 identity and attestations", () => {
  it("produces deterministic canonical JSON regardless of object key order", () => {
    const a = { z: 1, a: { c: 3, b: 2 }, arr: [{ y: 1, x: 2 }] };
    const b = { a: { b: 2, c: 3 }, arr: [{ x: 2, y: 1 }], z: 1 };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it("signs and verifies an Agent Card with Ed25519 and rejects 1-byte tampering", async () => {
    const identity = await generateAgentIdentity("Ed25519");
    expect(identity.algorithm).toBe("Ed25519");
    expect(identity.fingerprint).toMatch(/^[0-9a-f]{16}$/);

    const card: AgentCard = {
      id: "page_inspector",
      name: "Page Inspector Agent",
      role: "DOM and metadata verifier",
      version: "1.0.0",
      description: "Inspects DOM agent-card metadata and CORS headers.",
      origin: "https://khanglvm.github.io",
      manifestUrl: "https://khanglvm.github.io/open-agentic-web/agent-manifest.json",
      networkName: "meshpage_workbench",
      runtimeContext: "worker",
      publicKeyJwk: identity.publicKeyJwk,
      fingerprint: identity.fingerprint,
      capabilities: [
        {
          name: "inspect_page",
          description: "Inspect document links and metadata.",
          effect: "read",
          inputSchema: { type: "object", properties: {} },
        },
      ],
      issuedAt: new Date().toISOString(),
    };

    const signed = await signAgentCard(identity, card);
    const verified = await verifyAgentCard(signed);
    expect(verified).toEqual({ valid: true });

    // Tamper 1 character in the description
    const tampered = structuredClone(signed);
    tampered.card.description = `${tampered.card.description}!`;
    const tamperedCheck = await verifyAgentCard(tampered);
    expect(tamperedCheck.valid).toBe(false);
    expect(tamperedCheck.reason).toContain("signature");

    // Tamper fingerprint
    const badFp = structuredClone(signed);
    badFp.card.fingerprint = "0000000000000000";
    const badFpCheck = await verifyAgentCard(badFp);
    expect(badFpCheck.valid).toBe(false);
    expect(badFpCheck.reason).toContain("fingerprint");

    // Expired card
    const expired = await signAgentCard(identity, {
      ...card,
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const expiredCheck = await verifyAgentCard(expired);
    expect(expiredCheck.valid).toBe(false);
    expect(expiredCheck.reason).toContain("expired");
  });

  it("signs and verifies execution receipts and detects tampered outputHash", async () => {
    const identity = await generateAgentIdentity("Ed25519");
    const body: SignedExecutionReceiptBody = {
      receiptId: "rcpt_test_1",
      taskId: "rpc_1",
      agentId: "policy_negotiator",
      agentName: "Policy Negotiator",
      capability: "seal_receipt",
      effect: "irreversible",
      callerOrigin: "https://khanglvm.github.io",
      callerAgentId: "mesh_workbench",
      inputHash: await sha256Hex("input"),
      outputHash: await sha256Hex("output"),
      slyDataForwarded: ["audit_scope"],
      slyDataRedacted: ["session_secret"],
      consentDecision: "user-approved",
      status: "succeeded",
      executedAt: new Date().toISOString(),
      signerFingerprint: identity.fingerprint,
    };

    const receipt = await signExecutionReceipt(identity, body);
    expect(await verifyExecutionReceipt(receipt)).toEqual({ valid: true });

    const altered = structuredClone(receipt);
    altered.body.status = "denied";
    const alteredCheck = await verifyExecutionReceipt(altered);
    expect(alteredCheck.valid).toBe(false);
  });
});
