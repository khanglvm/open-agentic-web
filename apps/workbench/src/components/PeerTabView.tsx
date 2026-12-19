import { useEffect, useRef, useState } from "react";
import { Fingerprint, Radio, Send, ShieldCheck } from "lucide-react";
import {
  createBroadcastChannelAdapter,
  generateAgentIdentity,
  MeshClient,
  MicroAgentHost,
  sha256Hex,
  type SignedAgentCard,
} from "@khanglvm/oaw-kit";

export function PeerTabView() {
  const [myCard, setMyCard] = useState<SignedAgentCard | null>(null);
  const [peers, setPeers] = useState<SignedAgentCard[]>([]);
  const [log, setLog] = useState<string[]>([]);
  const clientRef = useRef<MeshClient | null>(null);

  useEffect(() => {
    let active = true;
    let host: MicroAgentHost | null = null;
    const adapter = createBroadcastChannelAdapter("oaw-meshpage-v1");
    const client = new MeshClient({
      callerOrigin: window.location.origin,
      callerAgentId: "cross_tab_peer_client",
    });
    client.attachAdapter(adapter);
    clientRef.current = client;

    client.onPeersChange((next) => {
      if (active) setPeers(next);
    });

    async function startPeer() {
      const identity = await generateAgentIdentity("Ed25519");
      const tabSuffix = identity.fingerprint.slice(0, 6);
      host = new MicroAgentHost({
        identity,
        adapter: createBroadcastChannelAdapter("oaw-meshpage-v1"),
        card: {
          id: `peer_tab_${tabSuffix}`,
          name: `Live Peer Tab (${tabSuffix})`,
          role: "Cross-tab BroadcastChannel attestation peer",
          version: "1.0.0",
          description:
            "Runs in a separate browser tab and answers cross-tab JSON-RPC requests with Ed25519-signed execution receipts.",
          origin: window.location.origin,
          manifestUrl: new URL("./agent-manifest.json", window.location.href).href,
          networkName: "meshpage_workbench",
          runtimeContext: "tab",
          capabilities: [
            {
              name: "attest_cross_tab_task",
              description: "Countersign a manifest digest received from another browser tab.",
              effect: "read",
              inputSchema: {
                type: "object",
                properties: {
                  manifestHash: { type: "string" },
                  fromUrl: { type: "string" },
                },
              },
              allowedSlyDataFields: ["audit_scope"],
            },
          ],
        },
        handlers: {
          attest_cross_tab_task: async (args, ctx) => {
            const digest = await sha256Hex(
              `${String(args.manifestHash ?? "")}::${identity.fingerprint}`,
            );
            const entry = `Attested task from ${ctx.callerOrigin} (sly_data keys: ${Object.keys(ctx.slyData).join(", ") || "none"})`;
            setLog((prev) => [entry, ...prev].slice(0, 20));
            return {
              tabFingerprint: identity.fingerprint,
              countersignedDigest: digest.slice(0, 24),
              attestedAt: new Date().toISOString(),
            };
          },
        },
      });
      const signed = await host.start();
      if (active) {
        setMyCard(signed);
        setLog((prev) => [`Announced ${signed.card.id} (${signed.algorithm} ${signed.card.fingerprint})`, ...prev]);
        client.discover();
      }
    }

    void startPeer();
    return () => {
      active = false;
      host?.stop();
      client.close();
      adapter.close?.();
    };
  }, []);

  const pingTabPeer = async (peer: SignedAgentCard) => {
    const cap = peer.card.capabilities[0];
    if (!cap || !clientRef.current) return;
    try {
      const res = await clientRef.current.invoke({
        targetAgentId: peer.card.id,
        capability: cap.name,
        arguments: { manifestHash: "cross-tab-probe", fromUrl: window.location.href },
        slyData: { audit_scope: "cross-tab", secret_token: "redacted" },
      });
      setLog((prev) => [
        `Verified ${res.receipt.algorithm} receipt ${res.receipt.body.receiptId} from ${peer.card.id}`,
        ...prev,
      ]);
    } catch (err) {
      setLog((prev) => [err instanceof Error ? err.message : String(err), ...prev]);
    }
  };

  return (
    <main className="peer-tab-shell">
      <header className="site-header">
        <div className="brand-block">
          <Radio className="icon-md icon-accent" aria-hidden="true" />
          <h1>MeshPage live peer tab</h1>
        </div>
        <a href="./" className="btn btn-secondary">
          Return to workbench
        </a>
      </header>

      <section className="card">
        <h2>Tab cryptographic identity</h2>
        {myCard && (
          <dl className="peer-meta">
            <div>
              <dt>Agent ID</dt>
              <dd>
                <code>{myCard.card.id}</code>
              </dd>
            </div>
            <div>
              <dt>Attestation key</dt>
              <dd>
                <Fingerprint className="icon-xs" aria-hidden="true" />
                <code>
                  {myCard.algorithm} {myCard.card.fingerprint}
                </code>
              </dd>
            </div>
          </dl>
        )}
        <p className="empty-copy">
          Keep this tab open beside the main MeshPage workbench. When you run the multi-agent audit
          in the first tab, this tab receives the BroadcastChannel RPC call and returns an
          Ed25519-signed countersignature.
        </p>
      </section>

      <section className="card">
        <h2>Discovered cross-tab peers</h2>
        {peers.length === 0 ? (
          <p className="empty-copy">Waiting for other peer tabs on channel oaw-meshpage-v1.</p>
        ) : (
          <div className="peer-grid">
            {peers.map((peer) => (
              <article key={peer.card.id} className="peer-card">
                <div className="peer-card-top">
                  <h3>{peer.card.name}</h3>
                  <span className="context-tag">{peer.card.runtimeContext}</span>
                </div>
                <p className="peer-desc">{peer.card.description}</p>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => void pingTabPeer(peer)}
                >
                  <Send className="icon-xs" aria-hidden="true" />
                  Send signed RPC
                </button>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <h2>Cross-tab receipt log</h2>
        <ul className="log-list">
          {log.map((line, i) => (
            <li key={i}>
              <ShieldCheck className="icon-xs icon-ok" aria-hidden="true" />
              <span>{line}</span>
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}
