import { useState } from "react";
import { AlertTriangle, CheckCircle2, Info, Search, XCircle } from "lucide-react";
import type { CheckStatus, ConformanceReport } from "@khanglvm/oaw-kit";
import type { WorkbenchController } from "../workbench-store";

interface SpecInspectorProps {
  controller: WorkbenchController;
}

const PRESETS = [
  { label: "MeshPage (this site)", url: "self" },
  { label: "Agent Customs (live partner)", url: "https://montbaga.github.io/agent-customs/" },
];

function StatusIcon({ status }: { status: CheckStatus }) {
  if (status === "pass") return <CheckCircle2 className="icon-xs icon-ok" aria-hidden="true" />;
  if (status === "warn") return <AlertTriangle className="icon-xs icon-warn" aria-hidden="true" />;
  if (status === "fail") return <XCircle className="icon-xs icon-fail" aria-hidden="true" />;
  return <Info className="icon-xs icon-muted" aria-hidden="true" />;
}

export function SpecInspector({ controller }: SpecInspectorProps) {
  const [urlInput, setUrlInput] = useState("self");
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<ConformanceReport | null>(controller.latestAudit);

  const runAudit = async (target: string) => {
    setLoading(true);
    setErrorMsg(null);
    setUrlInput(target);
    try {
      const next = await controller.auditLiveSite(target);
      setReport(next);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? `${err.message}. Check that the target host serves Access-Control-Allow-Origin: *.`
          : String(err),
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="workspace-stack">
      <section className="card">
        <div className="section-bar">
          <h2>Open Agentic Web conformance inspector</h2>
        </div>

        <form
          className="inspector-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runAudit(urlInput.trim() || "self");
          }}
        >
          <label htmlFor="inspector-url" className="sr-only">
            Agent site URL
          </label>
          <input
            id="inspector-url"
            type="text"
            className="text-input"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example.org/ or self"
            data-testid="inspector-url-input"
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={loading}
            data-testid="inspector-run-btn"
          >
            <Search className="icon-sm" aria-hidden="true" />
            {loading ? "Probing..." : "Audit site"}
          </button>
        </form>

        <div className="preset-row">
          {PRESETS.map((preset) => (
            <button
              key={preset.url}
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => void runAudit(preset.url)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        {errorMsg && (
          <p className="inline-notice inline-error" role="alert">
            {errorMsg}
          </p>
        )}

        {report && (
          <div className="audit-summary" data-testid="audit-summary">
            <div className="summary-metrics">
              <div className="metric-box">
                <span className="metric-label">Verdict</span>
                <strong className={`metric-val status-${report.overall}`}>
                  {report.overall.toUpperCase()}
                </strong>
              </div>
              <div className="metric-box">
                <span className="metric-label">Passed</span>
                <strong className="metric-val">{report.passedCount}</strong>
              </div>
              <div className="metric-box">
                <span className="metric-label">Warnings</span>
                <strong className="metric-val">{report.warnCount}</strong>
              </div>
              <div className="metric-box">
                <span className="metric-label">Failures</span>
                <strong className="metric-val">{report.failCount}</strong>
              </div>
            </div>

            {report.artifacts.manifest?.sha256 && (
              <dl className="digest-list">
                <div>
                  <dt>Manifest SHA-256</dt>
                  <dd>
                    <code>{report.artifacts.manifest.sha256}</code>
                  </dd>
                </div>
                {report.artifacts.network?.sha256 && (
                  <div>
                    <dt>Network SHA-256</dt>
                    <dd>
                      <code>{report.artifacts.network.sha256}</code>
                    </dd>
                  </div>
                )}
              </dl>
            )}

            <div
              tabIndex={0}
              role="region"
              aria-labelledby="conformance-table-caption"
              className="table-wrapper conformance-wrapper"
            >
              <table className="data-table conformance-table">
                <caption id="conformance-table-caption" className="sr-only">
                  Open Agentic Web MVP Profile 0.3 conformance check results
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Code</th>
                    <th scope="col">Check</th>
                    <th scope="col">Spec</th>
                    <th scope="col">Status</th>
                    <th scope="col">Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {report.checks.map((chk) => (
                    <tr key={`${chk.code}-${chk.id}`}>
                      <th scope="row">
                        <code>{chk.code}</code>
                      </th>
                      <td>
                        <div className="cell-primary">{chk.title}</div>
                        <code className="cell-sub">{chk.id}</code>
                      </td>
                      <td>
                        <code>{chk.spec}</code>
                      </td>
                      <td>
                        <span className="verified-inline">
                          <StatusIcon status={chk.status} />
                          {chk.status}
                        </span>
                      </td>
                      <td>{chk.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
