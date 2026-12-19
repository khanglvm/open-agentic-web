import { describe, expect, it } from "vitest";
import { filterSlyData, PermissionManager, ReplayGuard } from "../src/permissions.js";

describe("Scoped permissions, sly_data filtering, and replay protection", () => {
  it("enforces deny-by-default sly_data filtering and ignores wildcards", () => {
    const secretPayload = {
      audit_scope: "conformance",
      target_origin: "https://example.org",
      byok_api_key: "sk-secret-never-forward",
      user_email: "alice@example.org",
    };

    const defaultDenied = filterSlyData(secretPayload, undefined);
    expect(defaultDenied.forwarded).toEqual({});
    expect(defaultDenied.redacted).toHaveLength(4);

    const wildcardAttempt = filterSlyData(secretPayload, ["*"]);
    expect(wildcardAttempt.forwarded).toEqual({});
    expect(wildcardAttempt.redacted).toContain("byok_api_key");

    const explicitAllow = filterSlyData(secretPayload, ["audit_scope", "*"]);
    expect(explicitAllow.forwarded).toEqual({ audit_scope: "conformance" });
    expect(explicitAllow.redacted).toEqual(["target_origin", "byok_api_key", "user_email"]);
  });

  it("enforces scoped grants, call budgets, and TTL expiration", () => {
    const pm = new PermissionManager();
    const t0 = 1_700_000_000_000;

    // Default deny
    const denied = pm.consume("https://caller.example", "policy_negotiator", "stage_policy", t0);
    expect(denied.allowed).toBe(false);

    // Grant with maxCalls = 2 and ttl = 60s
    pm.grant(
      {
        callerOrigin: "https://caller.example",
        agentId: "policy_negotiator",
        capability: "stage_policy",
        effect: "write",
        allowedSlyDataFields: ["audit_scope", "*"],
        maxCalls: 2,
        ttlMs: 60_000,
      },
      t0,
    );

    const first = pm.consume("https://caller.example", "policy_negotiator", "stage_policy", t0 + 1000);
    expect(first.allowed).toBe(true);
    expect(first.permission?.allowedSlyDataFields).toEqual(["audit_scope"]);

    const second = pm.consume("https://caller.example", "policy_negotiator", "stage_policy", t0 + 2000);
    expect(second.allowed).toBe(true);

    // Budget exhausted on 3rd call
    const third = pm.consume("https://caller.example", "policy_negotiator", "stage_policy", t0 + 3000);
    expect(third.allowed).toBe(false);
    expect(third.reason).toContain("budget exhausted");

    // Expired grant fails cleanly
    pm.grant(
      {
        callerOrigin: "https://caller.example",
        agentId: "policy_negotiator",
        capability: "seal_receipt",
        effect: "irreversible",
        maxCalls: 5,
        ttlMs: 5_000,
      },
      t0,
    );
    const expired = pm.consume("https://caller.example", "policy_negotiator", "seal_receipt", t0 + 6_000);
    expect(expired.allowed).toBe(false);
    expect(expired.reason).toContain("expired");
  });

  it("blocks duplicate nonces and stale timestamps", () => {
    const guard = new ReplayGuard(30_000);
    const now = 1_700_000_100_000;

    expect(guard.checkAndRecord("nonce_abcdefgh1234", now, now)).toEqual({ ok: true });
    const replay = guard.checkAndRecord("nonce_abcdefgh1234", now, now + 1000);
    expect(replay.ok).toBe(false);
    expect(replay.reason).toContain("replay");

    const stale = guard.checkAndRecord("nonce_stale1234567", now - 60_000, now);
    expect(stale.ok).toBe(false);
    expect(stale.reason).toContain("window");

    const shortNonce = guard.checkAndRecord("abc", now, now);
    expect(shortNonce.ok).toBe(false);
  });
});
