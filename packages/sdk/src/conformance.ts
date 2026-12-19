import { sha256Hex, verifyAgentCard } from "./crypto.js";
import type {
  AgentCard,
  ArtifactSnapshot,
  CheckStatus,
  ConformanceCheckResult,
  ConformanceReport,
  OawLinks,
  OawManifest,
  OawNetwork,
  SignedAgentCard,
} from "./types.js";

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "OpenAI key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { name: "Otari key", regex: /\botk_[A-Za-z0-9_-]{20,}\b/ },
  { name: "Anthropic key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: "Groq key", regex: /\bgsk_[A-Za-z0-9_-]{20,}\b/ },
  { name: "Hugging Face token", regex: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { name: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { name: "Bearer token", regex: /"authorization"\s*:\s*"Bearer\s+[A-Za-z0-9._-]{20,}"/i },
];

const UNRESOLVED_SUBSTITUTION = /\$\{[A-Za-z0-9_.-]+\}/;
const LOCAL_PATH_PATTERN = /(?:\/Users\/|\/home\/|(?<![A-Za-z])[A-Za-z]:\\[A-Za-z0-9._-]|file:\/\/)/;

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === "object") {
    for (const val of Object.values(value as Record<string, unknown>)) {
      collectStrings(val, out);
    }
  }
  return out;
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
}

function resolveRelativeToBase(siteBase: string, ref: string): string {
  if (/^https?:\/\//i.test(ref)) {
    return ref;
  }
  const normalizedBase = siteBase.endsWith("/") ? siteBase : `${siteBase}/`;
  const trimmed = ref.startsWith("/") ? ref.slice(1) : ref;
  return new URL(trimmed, normalizedBase).href;
}

export function scanForSecrets(text: string): string[] {
  const hits: string[] = [];
  for (const { name, regex } of SECRET_PATTERNS) {
    if (regex.test(text)) {
      hits.push(name);
    }
  }
  return hits;
}

export function validateSlyDataRules(network: OawNetwork): { status: CheckStatus; detail: string } {
  const tools = Array.isArray(network.tools) ? network.tools : [];
  const allowedSummary: string[] = [];

  for (const item of tools) {
    if (!item || typeof item !== "object" || !item.allow) continue;
    const ruleContainers: Array<[string, unknown]> = [
      ["allow.sly_data", item.allow.sly_data],
      ["allow.to_downstream.sly_data", item.allow.to_downstream?.sly_data],
      ["allow.to_upstream.sly_data", item.allow.to_upstream?.sly_data],
      ["allow.from_downstream.sly_data", item.allow.from_downstream?.sly_data],
    ];
    for (const [label, rule] of ruleContainers) {
      if (rule === undefined || rule === null || rule === false) continue;
      if (rule === true) {
        return {
          status: "fail",
          detail: `${item.name} sets ${label} to true, which forwards every private field without naming them (§2.1, §5).`,
        };
      }
      if (Array.isArray(rule)) {
        for (const entry of rule) {
          if (entry === null) continue;
          if (typeof entry !== "string" || entry === "*") {
            return {
              status: "fail",
              detail: `${item.name} has wildcard or non-string entry (${JSON.stringify(entry)}) in ${label} (§2.1, §5).`,
            };
          }
          allowedSummary.push(`${item.name}:${entry}`);
        }
      } else if (typeof rule === "object") {
        for (const [field, mapped] of Object.entries(rule as Record<string, unknown>)) {
          if (field === "*") {
            return {
              status: "fail",
              detail: `${item.name} uses wildcard key "*" in ${label} (§2.1, §5).`,
            };
          }
          if (typeof mapped !== "boolean" && typeof mapped !== "string") {
            return {
              status: "fail",
              detail: `${item.name} has invalid mapping for ${field} in ${label}.`,
            };
          }
          if (mapped !== false) {
            allowedSummary.push(
              typeof mapped === "string" ? `${item.name}:${field} as ${mapped}` : `${item.name}:${field}`,
            );
          }
        }
      } else {
        return {
          status: "fail",
          detail: `${item.name} sets ${label} to an unsupported value type.`,
        };
      }
    }
  }

  return {
    status: "pass",
    detail:
      allowedSummary.length > 0
        ? `Explicit deny-by-default sly_data allowlist verified (${allowedSummary.join(", ")}).`
        : "Deny-by-default sly_data posture verified (no private fields forwarded).",
  };
}

export interface StaticAuditInput {
  siteUrl: string;
  manifest?: OawManifest;
  manifestRaw?: string;
  manifestCors?: string | null;
  network?: OawNetwork;
  networkRaw?: string;
  networkCors?: string | null;
  links?: OawLinks;
  linksRaw?: string;
  linksCors?: string | null;
  agentCard?: SignedAgentCard | AgentCard;
  artifacts?: ConformanceReport["artifacts"];
}

export async function auditOpenAgenticArtifacts(input: StaticAuditInput): Promise<ConformanceReport> {
  const checks: ConformanceCheckResult[] = [];
  const add = (
    code: string,
    id: string,
    title: string,
    spec: string,
    status: CheckStatus,
    detail: string,
  ): void => {
    checks.push({ code, id, title, spec, status, detail });
  };

  let parsedUrl: URL | null = null;
  try {
    parsedUrl = new URL(input.siteUrl);
  } catch {
    add("S1", "site.url", "Valid agent site URL", "§3.2", "fail", `Invalid URL: ${input.siteUrl}`);
  }

  if (parsedUrl) {
    const isHttps = parsedUrl.protocol === "https:";
    const loopback = isLoopbackHost(parsedUrl.hostname);
    add(
      "S2",
      "site.https",
      "HTTPS transport",
      "§3.2, §3.3",
      isHttps ? "pass" : loopback ? "warn" : "fail",
      isHttps
        ? `Served over HTTPS (${parsedUrl.origin}).`
        : loopback
          ? `Loopback HTTP (${parsedUrl.origin}) is allowed only for local development.`
          : `Production sites must use HTTPS, found ${parsedUrl.protocol}.`,
    );
  }

  const manifest = input.manifest;
  if (!manifest || typeof manifest !== "object") {
    add("M1", "manifest.read", "agent-manifest.json readable", "§3.3", "fail", "Manifest JSON is missing or unreadable.");
  } else {
    add("M1", "manifest.read", "agent-manifest.json readable", "§3.3", "pass", `Loaded manifest for "${manifest.brand ?? "unnamed site"}".`);

    const mCors = input.manifestCors;
    add(
      "M2",
      "manifest.cors",
      "Manifest cross-origin access (CORS)",
      "§3.2, §3.3",
      mCors === "*" || (mCors && mCors.startsWith("http")) ? "pass" : mCors === undefined ? "info" : "fail",
      mCors === "*"
        ? "Access-Control-Allow-Origin: * permits cross-origin browser discovery."
        : mCors
          ? `Access-Control-Allow-Origin: ${mCors}`
          : mCors === undefined
            ? "Offline JSON audit: verify Access-Control-Allow-Origin: * on your HTTPS host."
            : "Missing Access-Control-Allow-Origin header; browsers on other origins cannot fetch agent-manifest.json.",
    );

    const networks = Array.isArray(manifest.networks) ? manifest.networks : [];
    const names = new Set<string>();
    let networksValid = networks.length > 0 && networks.length <= 20;
    for (const net of networks) {
      if (!net?.name || !net?.front_man || !net?.hocon || names.has(net.name)) {
        networksValid = false;
      }
      if (net?.name) names.add(net.name);
    }
    add(
      "M3",
      "manifest.networks",
      "Declared networks with front_man and hocon",
      "§3.3",
      networksValid ? "pass" : "fail",
      networksValid
        ? `${networks.length} network(s) declared: ${Array.from(names).join(", ")}.`
        : "networks must contain 1-20 unique entries, each with non-empty name, front_man, and hocon.",
    );

    const router = manifest.llm_router;
    const hasHttpsBase = typeof router?.base_url === "string" && (router.base_url.startsWith("https://") || router.base_url.startsWith("/"));
    const hasByok = typeof router?.byok_router === "string" && (router.byok_router.startsWith("https://") || router.byok_router.startsWith("/"));
    add(
      "M4",
      "manifest.router",
      "Pluggable inference router / BYOK",
      "§3.3, §4",
      hasHttpsBase || hasByok ? "pass" : "warn",
      hasHttpsBase || hasByok
        ? `Router configured (${router?.base_url ?? router?.byok_router}); visitor BYOK supported.`
        : "No HTTPS llm_router base_url or byok_router declared in manifest.",
    );

    const hasPeerPolicy = Boolean(manifest.peer_policy || Array.isArray(manifest.allowed_peers));
    const wildcardPeer = (manifest.allowed_peers ?? []).some((p) => p.includes("*"));
    add(
      "M5",
      "manifest.peer_policy",
      "Peer origin policy",
      "§3.3",
      !hasPeerPolicy ? "warn" : wildcardPeer ? "warn" : "pass",
      !hasPeerPolicy
        ? "No peer_policy or allowed_peers declared."
        : wildcardPeer
          ? "allowed_peers contains a wildcard origin; list exact https:// origins instead."
          : `Peer policy mode="${manifest.peer_policy?.mode ?? "closed"}" with ${(manifest.allowed_peers ?? []).length} explicit peer origin(s).`,
    );
  }

  if (input.links) {
    const validLinks = typeof input.links === "object" && input.links !== null && typeof input.links.networks === "object";
    add(
      "L1",
      "links.read",
      "Peer-network links.json",
      "§3.3",
      validLinks ? "pass" : "warn",
      validLinks ? `links.json version ${input.links.version ?? 1} parsed cleanly.` : "links.json is missing a networks mapping.",
    );
  } else {
    add("L1", "links.read", "Peer-network links.json", "§3.3", "info", "No links.json supplied or found (optional when no symbolic links are bound).");
  }

  const network = input.network;
  if (!network || typeof network !== "object") {
    add("N1", "network.read", "Resolved network definition", "§3.3", "fail", "Resolved .network.json document is missing or unreadable.");
  } else {
    add("N1", "network.read", "Resolved network definition", "§3.3", "pass", "Resolved Neuro SAN JSON network parsed.");
    const nCors = input.networkCors;
    add(
      "N2",
      "network.cors",
      "Network definition CORS",
      "§3.3",
      nCors === "*" || (nCors && nCors.startsWith("http")) ? "pass" : nCors === undefined ? "info" : "fail",
      nCors === "*"
        ? "Access-Control-Allow-Origin: * permits cross-origin loading."
        : nCors === undefined
          ? "Offline JSON audit: verify Access-Control-Allow-Origin: * on the hosted network file."
          : "Missing Access-Control-Allow-Origin header on .network.json.",
    );

    const netStrings = collectStrings(network);
    const hasSub = netStrings.some((s) => UNRESOLVED_SUBSTITUTION.test(s));
    const hasLocalPath = netStrings.some((s) => LOCAL_PATH_PATTERN.test(s));
    add(
      "N4",
      "network.data_only",
      "Portable data-only profile",
      "§2, §2.2",
      hasSub ? "fail" : hasLocalPath ? "warn" : "pass",
      hasSub
        ? "Unresolved ${...} substitution found in published network definition."
        : hasLocalPath
          ? "Publisher-local filesystem path detected in network definition."
          : "Declarative JSON with zero unresolved substitutions or local paths.",
    );

    const toolsList = Array.isArray(network.tools) ? network.tools : [];
    const agents = toolsList.filter((t) => t && typeof t.name === "string" && !t.class && !t.toolbox);
    const declaredNames = new Set(toolsList.map((t) => t?.name).filter(Boolean));
    const hasDupes = declaredNames.size !== toolsList.length;
    add(
      "N5",
      "network.agents",
      "Unique agent graph",
      "§2.1, §6",
      agents.length === 0 || hasDupes ? "fail" : agents.length >= 2 ? "pass" : "info",
      agents.length === 0
        ? "Network contains no agents."
        : hasDupes
          ? "Duplicate agent/tool names detected in network tools list."
          : `${agents.length} agent(s) verified: ${agents.map((a) => a.name).join(", ")}.`,
    );

    const frontName = manifest?.networks?.[0]?.front_man;
    const frontAgent = agents.find((a) => a.name === frontName);
    const firstInstructed = agents.find((a) => typeof a.instructions === "string" && a.instructions.trim().length > 0);
    const frontOk = Boolean(frontAgent && frontAgent.instructions && firstInstructed?.name === frontAgent.name);
    add(
      "N6",
      "network.front_agent",
      "Front agent entry point & instructions",
      "§1.2, §2.1, §3.1",
      frontOk ? "pass" : frontAgent ? "warn" : "fail",
      frontOk
        ? `front_man "${frontName}" is the first instructed agent with valid instructions.`
        : frontAgent
          ? `front_man "${frontName}" exists, but reference runtime starts at first instructed agent ("${firstInstructed?.name ?? "none"}").`
          : `front_man "${frontName ?? "(missing)"}" was not found among agents.`,
    );

    const actionNames = new Set(
      (manifest?.actions?.agentTools ?? []).map((entry) =>
        typeof entry === "string" ? `website_${entry}` : `website_${entry.name}`,
      ),
    );
    const groundedTools = agents.flatMap((a) =>
      (a.tools ?? []).filter((t) => {
        if (typeof t === "string") {
          return t.startsWith("website_") || actionNames.has(t) || t.includes("/mcp");
        }
        return typeof t === "object" && t !== null && typeof t.url === "string";
      }),
    );
    add(
      "N10",
      "network.grounded",
      "Grounded site actions or MCP tools",
      "§6",
      groundedTools.length > 0 ? "pass" : "warn",
      groundedTools.length > 0
        ? `${groundedTools.length} grounded capability reference(s) exposed to agents.`
        : "No website_* site actions or MCP servers referenced by agents.",
    );

    const slyResult = validateSlyDataRules(network);
    add("N11", "network.private_context", "Private context (sly_data) isolation", "§2.1, §3.2, §5", slyResult.status, slyResult.detail);
  }

  const combinedRaw = [input.manifestRaw ?? "", input.networkRaw ?? "", input.linksRaw ?? ""].join("\n");
  const secretHits = scanForSecrets(combinedRaw);
  add(
    "F1",
    "files.secrets",
    "Zero API keys in public artifacts",
    "§4",
    secretHits.length === 0 ? "pass" : "fail",
    secretHits.length === 0
      ? "No provider API keys or Bearer tokens detected in public artifacts."
      : `Potential secret(s) detected: ${secretHits.join(", ")}.`,
  );

  if (input.agentCard) {
    if ("signature" in input.agentCard && "card" in input.agentCard) {
      const verification = await verifyAgentCard(input.agentCard);
      add(
        "A1",
        "agent_card.signature",
        "Verifiable Agent Card attestation",
        "§7, A2A",
        verification.valid ? "pass" : "fail",
        verification.valid
          ? `${input.agentCard.algorithm} attestation verified (fingerprint ${input.agentCard.card.fingerprint}).`
          : `Agent Card signature failed: ${verification.reason}`,
      );
    } else {
      add(
        "A1",
        "agent_card.signature",
        "Verifiable Agent Card attestation",
        "§7, A2A",
        "info",
        "Unsigned /.well-known/agent.json card found; add an Ed25519 signature via @khanglvm/oaw-kit for tamper evidence.",
      );
    }
  } else {
    add(
      "A1",
      "agent_card.signature",
      "Verifiable Agent Card attestation",
      "§7, A2A",
      "info",
      "No /.well-known/agent.json card found (optional extension under MVP Profile 0.3 §3.3).",
    );
  }

  const failCount = checks.filter((c) => c.status === "fail").length;
  const warnCount = checks.filter((c) => c.status === "warn").length;
  const passedCount = checks.filter((c) => c.status === "pass").length;

  return {
    siteUrl: input.siteUrl,
    checkedAt: new Date().toISOString(),
    overall: failCount > 0 ? "fail" : warnCount > 0 ? "warn" : "pass",
    passedCount,
    warnCount,
    failCount,
    checks,
    artifacts: input.artifacts ?? {},
    manifest: input.manifest,
    network: input.network,
    agentCard: input.agentCard,
  };
}

export async function probeAndAuditSite(
  siteUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<ConformanceReport> {
  const baseUrl = siteUrl.endsWith("/") ? siteUrl : siteUrl.endsWith(".html") ? new URL("./", siteUrl).href : `${siteUrl}/`;

  async function fetchArtifact(url: string): Promise<{ snapshot: ArtifactSnapshot; text?: string }> {
    try {
      const res = await fetchImpl(url, { mode: "cors", credentials: "omit" });
      const text = await res.text();
      const sha256 = res.ok ? await sha256Hex(text) : null;
      return {
        snapshot: {
          url: res.url || url,
          status: res.status,
          corsHeader: res.headers.get("access-control-allow-origin"),
          sha256,
          bytes: new TextEncoder().encode(text).byteLength,
        },
        text: res.ok ? text : undefined,
      };
    } catch (error) {
      return {
        snapshot: {
          url,
          status: 0,
          corsHeader: null,
          sha256: null,
          bytes: 0,
          error: error instanceof Error ? error.message : String(error),
        },
      };
    }
  }

  const manifestUrl = new URL("agent-manifest.json", baseUrl).href;
  const manifestRes = await fetchArtifact(manifestUrl);
  let manifest: OawManifest | undefined;
  if (manifestRes.text) {
    try {
      manifest = JSON.parse(manifestRes.text) as OawManifest;
    } catch {
      manifest = undefined;
    }
  }

  let network: OawNetwork | undefined;
  let networkRaw: string | undefined;
  let networkSnap: ArtifactSnapshot | undefined;
  if (manifest?.networks?.[0]?.hocon) {
    const netUrl = resolveRelativeToBase(baseUrl, manifest.networks[0].hocon);
    const netRes = await fetchArtifact(netUrl);
    networkSnap = netRes.snapshot;
    networkRaw = netRes.text;
    if (netRes.text) {
      try {
        network = JSON.parse(netRes.text) as OawNetwork;
      } catch {
        network = undefined;
      }
    }
  }

  const linksRes = await fetchArtifact(new URL("links.json", baseUrl).href);
  let links: OawLinks | undefined;
  if (linksRes.text) {
    try {
      links = JSON.parse(linksRes.text) as OawLinks;
    } catch {
      links = undefined;
    }
  }

  let cardRes = await fetchArtifact(new URL(".well-known/agent.json", baseUrl).href);
  if (!cardRes.text) {
    cardRes = await fetchArtifact(new URL(".well-known/agent-card.json", baseUrl).href);
  }
  let agentCard: SignedAgentCard | AgentCard | undefined;
  if (cardRes.text) {
    try {
      agentCard = JSON.parse(cardRes.text) as SignedAgentCard | AgentCard;
    } catch {
      agentCard = undefined;
    }
  }

  // Browser fetch hides Access-Control-Allow-Origin on same-origin responses unless exposed;
  // treat successful same-origin fetches as valid CORS only when header is present or note same-origin.
  const sameOrigin = typeof location !== "undefined" && new URL(baseUrl).origin === location.origin;

  return auditOpenAgenticArtifacts({
    siteUrl: baseUrl,
    manifest,
    manifestRaw: manifestRes.text,
    manifestCors: manifestRes.snapshot.corsHeader ?? (sameOrigin && manifestRes.snapshot.status === 200 ? "*" : null),
    network,
    networkRaw,
    networkCors: networkSnap?.corsHeader ?? (sameOrigin && networkSnap?.status === 200 ? "*" : null),
    links,
    linksRaw: linksRes.text,
    linksCors: linksRes.snapshot.corsHeader,
    agentCard,
    artifacts: {
      manifest: manifestRes.snapshot,
      network: networkSnap,
      links: linksRes.snapshot.status ? linksRes.snapshot : undefined,
      agentCard: cardRes.snapshot.status ? cardRes.snapshot : undefined,
    },
  });
}
