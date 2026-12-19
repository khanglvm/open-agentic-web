import { useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  Fingerprint,
  KeyRound,
  Layers,
  Lock,
  Play,
  RefreshCw,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { PendingConfirmation, WorkbenchController } from "../workbench-store";

interface MeshWorkspaceProps {
  controller: WorkbenchController;
  onRequestConfirmation: (req: Omit<PendingConfirmation, "resolve">) => Promise<boolean>;
}

export function MeshWorkspace({ controller, onRequestConfirmation }: MeshWorkspaceProps) {
  const [running, setRunning] = useState(false);
  const [lastPipelineHash, setLastPipelineHash] = useState<string | null>(null);
  const [pipelineNote, setPipelineNote] = useState<string | null>(null);
  const [tamperStatus, setTamperStatus] = useState<Record<number, string>>({});

  const handleRunPipeline = async () => {
    setRunning(true);
    setPipelineNote(null);
    try {
      const result = await controller.runMultiAgentPipeline();
      setLastPipelineHash(result.pipelineHash);
      setPipelineNote(
        `Completed across isolated contexts. Pipeline digest ${result.pipelineHash.slice(0, 16)}.`,
      );
    } catch (err) {
      setPipelineNote(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const handleSealReceipt = async () => {
    const label = "MeshPage verified audit";
    const digest = lastPipelineHash ?? "baseline-mesh-snapshot";
    const approved = await onRequestConfirmation({
      title: "Seal signed execution receipt?",
      description:
        "This irreversible action asks Policy & Budget Negotiator to sign and append an Ed25519 receipt to the ledger. Declining leaves the ledger unchanged.",
      actionName: "policy_negotiator.seal_attestation_receipt",
      origin: window.location.origin,
      effect: "irreversible",
      args: { label, summaryHash: digest.slice(0, 24), targetSite: window.location.href },
      confirmLabel: "Seal receipt",
      declineLabel: "Do not seal",
    });

    if (!approved) {
      setPipelineNote("Receipt sealing was declined. Ledger state did not change.");
      return;
    }

    try {
      const receipt = await controller.sealPipelineReceipt(label, digest);
      setPipelineNote(
        `Sealed receipt ${receipt.body.receiptId} with ${receipt.algorithm} (${receipt.body.signerFingerprint}).`,
      );
    } catch (err) {
      setPipelineNote(err instanceof Error ? err.message : String(err));
    }
  };

  const handleTamperCheck = async (index: number) => {
    const result = await controller.verifyReceiptTamperTest(index);
    setTamperStatus((prev) => ({
      ...prev,
      [index]:
        result.originalValid && !result.tamperedValid
          ? "Original signature valid; 1-byte mutation rejected."
          : "Verification anomaly detected.",
    }));
  };

  const openPeerTab = () => {
    const url = new URL(window.location.href);
    url.searchParams.set("mode", "peer");
    window.open(url.toString(), "_blank", "noopener");
  };

  return (
    <div className="workspace-stack">
      <section className="card">
        <div className="section-bar">
          <h2>Browser micro-agent mesh</h2>
          <div className="action-row">
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleRunPipeline}
              disabled={running}
              data-testid="run-pipeline-btn"
            >
              <Play className="icon-sm" aria-hidden="true" />
              {running ? "Running mesh..." : "Run multi-agent audit"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleSealReceipt}
              data-testid="seal-receipt-btn"
            >
              <Lock className="icon-sm" aria-hidden="true" />
              Seal receipt
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => controller.discoverPeers()}
            >
              <RefreshCw className="icon-sm" aria-hidden="true" />
              Discover peers
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={openPeerTab}
              data-testid="open-peer-tab-btn"
            >
              <ExternalLink className="icon-sm" aria-hidden="true" />
              Open peer tab
            </button>
          </div>
        </div>

        {pipelineNote && (
          <p className="inline-notice" role="status" data-testid="pipeline-status">
            {pipelineNote}
          </p>
        )}

        <div className="peer-grid" data-testid="peer-grid">
          {controller.peers.map((peer) => (
            <article key={peer.card.id} className="peer-card" data-testid={`peer-${peer.card.id}`}>
              <div className="peer-card-top">
                <h3>{peer.card.name}</h3>
                <span className="context-tag">{peer.card.runtimeContext}</span>
              </div>
              <p className="peer-desc">{peer.card.description}</p>
              <dl className="peer-meta">
                <div>
                  <dt>Key</dt>
                  <dd>
                    <Fingerprint className="icon-xs" aria-hidden="true" />
                    <code>
                      {peer.algorithm} {peer.card.fingerprint}
                    </code>
                  </dd>
                </div>
                <div>
                  <dt>Capabilities</dt>
                  <dd>
                    {peer.card.capabilities.map((cap) => (
                      <code key={cap.name} className="cap-code">
                        {cap.name} ({cap.effect})
                      </code>
                    ))}
                  </dd>
                </div>
              </dl>
            </article>
          ))}
        </div>
      </section>

      <section className="card">
        <div className="section-bar">
          <h2>Signed execution receipts</h2>
        </div>

        {controller.receipts.length === 0 ? (
          <p className="empty-copy">
            No signed receipts recorded yet. Run the multi-agent audit above to generate and verify
            Ed25519 receipts across isolated browser contexts.
          </p>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="receipts-table-caption"
            className="table-wrapper"
          >
            <table className="data-table receipts-table">
              <caption id="receipts-table-caption" className="sr-only">
                Signed execution receipts ledger
              </caption>
              <thead>
                <tr>
                  <th scope="col">Task</th>
                  <th scope="col">Agent</th>
                  <th scope="col">sly_data boundary</th>
                  <th scope="col">Signature</th>
                  <th scope="col">Integrity check</th>
                </tr>
              </thead>
              <tbody>
                {controller.receipts.map((entry, idx) => (
                  <tr key={entry.receipt.body.receiptId} data-testid="receipt-row">
                    <th scope="row">
                      <div className="cell-primary">{entry.label}</div>
                      <code className="cell-sub">{entry.receipt.body.capability}</code>
                    </th>
                    <td>
                      <div>{entry.receipt.body.agentName}</div>
                      <code className="cell-sub">{entry.receipt.body.consentDecision}</code>
                    </td>
                    <td>
                      <div className="cell-mono">
                        forwarded: {entry.receipt.body.slyDataForwarded.join(", ") || "none"}
                      </div>
                      <div className="cell-sub">
                        redacted: {entry.receipt.body.slyDataRedacted.join(", ") || "none"}
                      </div>
                    </td>
                    <td>
                      <span className="verified-inline">
                        <ShieldCheck className="icon-xs icon-ok" aria-hidden="true" />
                        <code>
                          {entry.receipt.algorithm} {entry.receipt.body.signerFingerprint}
                        </code>
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-xs"
                        onClick={() => handleTamperCheck(idx)}
                      >
                        <KeyRound className="icon-xs" aria-hidden="true" />
                        Test 1-byte tamper
                      </button>
                      {tamperStatus[idx] && <div className="cell-sub">{tamperStatus[idx]}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <div className="section-bar">
          <h2>Protocol trace</h2>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="trace-table-caption"
          className="table-wrapper"
        >
          <table className="data-table trace-table">
            <caption id="trace-table-caption" className="sr-only">
              Live browser protocol trace
            </caption>
            <thead>
              <tr>
                <th scope="col">Phase</th>
                <th scope="col">Agent</th>
                <th scope="col">Event</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {controller.traces.map((tr) => (
                <tr key={tr.id}>
                  <th scope="row">
                    <code>{tr.phase}</code>
                  </th>
                  <td>
                    <code>{tr.agentId}</code>
                  </td>
                  <td>{tr.summary}</td>
                  <td>
                    <span className="verified-inline">
                      {tr.status === "ok" ? (
                        <CheckCircle2 className="icon-xs icon-ok" aria-hidden="true" />
                      ) : (
                        <ShieldX className="icon-xs icon-fail" aria-hidden="true" />
                      )}
                      {tr.status}
                    </span>
                  </td>
                </tr>
              ))}
              {controller.traces.length === 0 && (
                <tr>
                  <td colSpan={4} className="empty-copy">
                    <Layers className="icon-xs" aria-hidden="true" /> Waiting for worker discovery
                    handshakes.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
