import type { CapabilityEffect, ScopedPermission, SlyDataFilterResult } from "./types.js";

export function filterSlyData(
  slyData: Record<string, unknown> | undefined,
  allowedFields: readonly string[] | undefined,
): SlyDataFilterResult {
  if (!slyData || typeof slyData !== "object") {
    return { forwarded: {}, redacted: [] };
  }
  const allowSet = new Set(
    (allowedFields ?? []).filter((field) => typeof field === "string" && field.length > 0 && field !== "*"),
  );
  const forwarded: Record<string, unknown> = {};
  const redacted: string[] = [];

  for (const [key, value] of Object.entries(slyData)) {
    if (allowSet.has(key)) {
      forwarded[key] = value;
    } else {
      redacted.push(key);
    }
  }
  return { forwarded, redacted };
}

export class ReplayGuard {
  private readonly seen = new Map<string, number>();
  private readonly windowMs: number;

  constructor(windowMs = 5 * 60 * 1000) {
    this.windowMs = windowMs;
  }

  checkAndRecord(nonce: string, timestamp: number, now = Date.now()): { ok: boolean; reason?: string } {
    this.prune(now);
    if (!nonce || typeof nonce !== "string" || nonce.length < 8) {
      return { ok: false, reason: "Request nonce is missing or too short." };
    }
    if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > this.windowMs) {
      return { ok: false, reason: "Request timestamp is outside the allowed replay window." };
    }
    if (this.seen.has(nonce)) {
      return { ok: false, reason: "Request nonce was already consumed (replay detected)." };
    }
    this.seen.set(nonce, now + this.windowMs);
    return { ok: true };
  }

  private prune(now: number): void {
    for (const [nonce, expiresAt] of this.seen.entries()) {
      if (expiresAt <= now) {
        this.seen.delete(nonce);
      }
    }
  }

  get size(): number {
    return this.seen.size;
  }
}

export interface GrantPermissionInput {
  callerOrigin: string;
  agentId: string;
  capability: string;
  effect: CapabilityEffect;
  allowedSlyDataFields?: string[];
  maxCalls?: number;
  ttlMs?: number;
}

export class PermissionManager {
  private readonly grants = new Map<string, ScopedPermission>();

  grant(input: GrantPermissionInput, now = Date.now()): ScopedPermission {
    const allowedFields = (input.allowedSlyDataFields ?? []).filter((f) => f && f !== "*");
    const id = `${input.callerOrigin}::${input.agentId}::${input.capability}`;
    const permission: ScopedPermission = {
      id,
      callerOrigin: input.callerOrigin,
      agentId: input.agentId,
      capability: input.capability,
      effect: input.effect,
      allowedSlyDataFields: allowedFields,
      maxCalls: input.maxCalls ?? 10,
      usedCalls: 0,
      grantedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + (input.ttlMs ?? 15 * 60 * 1000)).toISOString(),
    };
    this.grants.set(id, permission);
    return permission;
  }

  revoke(id: string): boolean {
    return this.grants.delete(id);
  }

  list(): ScopedPermission[] {
    return Array.from(this.grants.values());
  }

  consume(
    callerOrigin: string,
    agentId: string,
    capability: string,
    now = Date.now(),
  ): { allowed: boolean; permission?: ScopedPermission; reason?: string } {
    const id = `${callerOrigin}::${agentId}::${capability}`;
    const permission = this.grants.get(id);
    if (!permission) {
      return {
        allowed: false,
        reason: `No permission grant for ${callerOrigin} to invoke ${agentId}.${capability}.`,
      };
    }
    if (Date.parse(permission.expiresAt) <= now) {
      this.grants.delete(id);
      return { allowed: false, reason: `Permission grant for ${agentId}.${capability} has expired.` };
    }
    if (permission.usedCalls >= permission.maxCalls) {
      return {
        allowed: false,
        reason: `Permission budget exhausted (${permission.usedCalls}/${permission.maxCalls} calls).`,
      };
    }
    permission.usedCalls += 1;
    return { allowed: true, permission };
  }
}
