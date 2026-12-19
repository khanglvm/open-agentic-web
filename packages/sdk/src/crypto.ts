import type {
  AgentCard,
  AgentIdentity,
  SignedAgentCard,
  SignedExecutionReceipt,
  SignedExecutionReceiptBody,
  SigningAlgorithm,
} from "./types.js";

const encoder = new TextEncoder();

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function computeKeyFingerprint(publicKeyJwk: JsonWebKey): Promise<string> {
  const keyMaterial =
    publicKeyJwk.kty === "OKP"
      ? { crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x }
      : { crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x, y: publicKeyJwk.y };
  const hex = await sha256Hex(canonicalJson(keyMaterial));
  return hex.slice(0, 16);
}

export async function generateAgentIdentity(preferred: SigningAlgorithm = "Ed25519"): Promise<AgentIdentity> {
  if (preferred === "Ed25519") {
    try {
      const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const fingerprint = await computeKeyFingerprint(publicKeyJwk);
      return {
        algorithm: "Ed25519",
        publicKey: pair.publicKey,
        privateKey: pair.privateKey,
        publicKeyJwk,
        fingerprint,
      };
    } catch {
      // Fallback to ECDSA P-256 on runtimes without Ed25519 WebCrypto support
    }
  }

  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const fingerprint = await computeKeyFingerprint(publicKeyJwk);
  return {
    algorithm: "ECDSA-P256",
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk,
    fingerprint,
  };
}

export async function signPayload(identity: AgentIdentity, payload: unknown): Promise<string> {
  const bytes = encoder.encode(canonicalJson(payload));
  const params =
    identity.algorithm === "Ed25519"
      ? { name: "Ed25519" }
      : { name: "ECDSA", hash: { name: "SHA-256" } };
  const signature = await crypto.subtle.sign(params, identity.privateKey, bytes);
  return bytesToBase64Url(new Uint8Array(signature));
}

export async function verifyPayload(
  publicKeyJwk: JsonWebKey,
  payload: unknown,
  signature: string,
  algorithm: SigningAlgorithm,
): Promise<boolean> {
  try {
    const importAlgorithm =
      algorithm === "Ed25519"
        ? { name: "Ed25519" }
        : { name: "ECDSA", namedCurve: "P-256" };
    const verifyAlgorithm =
      algorithm === "Ed25519"
        ? { name: "Ed25519" }
        : { name: "ECDSA", hash: { name: "SHA-256" } };

    const publicKey = await crypto.subtle.importKey("jwk", publicKeyJwk, importAlgorithm, true, ["verify"]);
    const sigBytes = base64UrlToBytes(signature);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const payloadBytes = encoder.encode(canonicalJson(payload));
    const payloadCopy = new Uint8Array(payloadBytes.byteLength);
    payloadCopy.set(payloadBytes);
    return await crypto.subtle.verify(verifyAlgorithm, publicKey, sigCopy, payloadCopy);
  } catch {
    return false;
  }
}

export async function signAgentCard(identity: AgentIdentity, card: AgentCard): Promise<SignedAgentCard> {
  const signature = await signPayload(identity, card);
  return {
    card,
    algorithm: identity.algorithm,
    signature,
  };
}

export async function verifyAgentCard(signed: SignedAgentCard): Promise<{
  valid: boolean;
  reason?: string;
}> {
  if (!signed || !signed.card || !signed.signature || !signed.card.publicKeyJwk) {
    return { valid: false, reason: "Missing signed card fields or public key." };
  }
  const expectedFp = await computeKeyFingerprint(signed.card.publicKeyJwk);
  if (expectedFp !== signed.card.fingerprint) {
    return { valid: false, reason: "Public key fingerprint does not match card fingerprint." };
  }
  if (signed.card.expiresAt && Date.parse(signed.card.expiresAt) < Date.now()) {
    return { valid: false, reason: "Agent Card attestation has expired." };
  }
  const ok = await verifyPayload(signed.card.publicKeyJwk, signed.card, signed.signature, signed.algorithm);
  if (!ok) {
    return { valid: false, reason: "Cryptographic signature verification failed." };
  }
  return { valid: true };
}

export async function signExecutionReceipt(
  identity: AgentIdentity,
  body: SignedExecutionReceiptBody,
): Promise<SignedExecutionReceipt> {
  const signature = await signPayload(identity, body);
  return {
    body,
    algorithm: identity.algorithm,
    signature,
    publicKeyJwk: identity.publicKeyJwk,
  };
}

export async function verifyExecutionReceipt(receipt: SignedExecutionReceipt): Promise<{
  valid: boolean;
  reason?: string;
}> {
  if (!receipt || !receipt.body || !receipt.signature || !receipt.publicKeyJwk) {
    return { valid: false, reason: "Missing receipt body, signature, or public key." };
  }
  const fp = await computeKeyFingerprint(receipt.publicKeyJwk);
  if (fp !== receipt.body.signerFingerprint) {
    return { valid: false, reason: "Receipt signer fingerprint does not match public key." };
  }
  const ok = await verifyPayload(receipt.publicKeyJwk, receipt.body, receipt.signature, receipt.algorithm);
  if (!ok) {
    return { valid: false, reason: "Receipt signature is invalid or payload was tampered with." };
  }
  return { valid: true };
}

export function randomNonce(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}
