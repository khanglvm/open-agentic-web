import { useCallback, useEffect, useRef, useState } from "react";
import { BookOpen, Code2, Cpu, FileCheck2, Network } from "lucide-react";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { MeshWorkspace } from "./components/MeshWorkspace";
import { PeerTabView } from "./components/PeerTabView";
import { RuntimeRail } from "./components/RuntimeRail";
import { SpecInspector } from "./components/SpecInspector";
import { WorkbenchController, type PendingConfirmation } from "./workbench-store";

type TabId = "mesh" | "inspector" | "sdk";

export function App() {
  const isPeerMode =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("mode") === "peer";

  if (isPeerMode) {
    return <PeerTabView />;
  }

  return <WorkbenchApp />;
}

function WorkbenchApp() {
  const controllerRef = useRef<WorkbenchController | null>(null);
  if (!controllerRef.current) {
    controllerRef.current = new WorkbenchController();
  }
  const controller = controllerRef.current;

  const [, setTick] = useState(0);
  const [activeTab, setActiveTab] = useState<TabId>("mesh");
  const [confirmation, setConfirmation] = useState<PendingConfirmation | null>(null);
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const meshPanelRef = useRef<HTMLDivElement>(null);
  const inspectorPanelRef = useRef<HTMLDivElement>(null);
  const sdkPanelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const unsub = controller.subscribe(() => setTick((t) => t + 1));
    void controller.start();
    return () => {
      unsub();
      controller.stop();
    };
  }, [controller]);

  // Sync hidden="until-found" beforematch events so native Find-in-Page activates the matched tab
  useEffect(() => {
    const entries: Array<[TabId, HTMLDivElement | null]> = [
      ["mesh", meshPanelRef.current],
      ["inspector", inspectorPanelRef.current],
      ["sdk", sdkPanelRef.current],
    ];
    const cleanups: Array<() => void> = [];
    for (const [id, el] of entries) {
      if (!el) continue;
      const onMatch = () => setActiveTab(id);
      el.addEventListener("beforematch", onMatch);
      cleanups.push(() => el.removeEventListener("beforematch", onMatch));
    }
    return () => cleanups.forEach((fn) => fn());
  }, []);

  const requestConfirmation = useCallback(
    (req: Omit<PendingConfirmation, "resolve">) =>
      new Promise<boolean>((resolve) => {
        setConfirmation({ ...req, resolve });
      }),
    [],
  );

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const order: TabId[] = ["mesh", "inspector", "sdk"];
    const idx = order.indexOf(activeTab);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setActiveTab(order[(idx + 1) % order.length]);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setActiveTab(order[(idx - 1 + order.length) % order.length]);
    }
  };

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="brand-block">
          <Network className="icon-md icon-accent" aria-hidden="true" />
          <h1>MeshPage</h1>
        </div>
        <nav className="header-links" aria-label="Published Open Agentic Web artifacts">
          <a href="./agent-manifest.json" target="_blank" rel="noreferrer">
            agent-manifest.json
          </a>
          <a href="./meshpage_workbench.network.json" target="_blank" rel="noreferrer">
            network.json
          </a>
          <a href="./.well-known/agent.json" target="_blank" rel="noreferrer">
            agent.json
          </a>
          <a
            href="https://github.com/khanglvm/open-agentic-web"
            target="_blank"
            rel="noreferrer"
          >
            GitHub
          </a>
        </nav>
      </header>

      <div className="layout-grid">
        <main className="main-column">
          <div className="tabs">
            <div
              role="tablist"
              aria-label="MeshPage workbench views"
              className="tablist"
              onKeyDown={handleTabKeyDown}
            >
              <button
                type="button"
                role="tab"
                id="tab-mesh"
                aria-selected={activeTab === "mesh"}
                tabIndex={activeTab === "mesh" ? 0 : -1}
                onClick={() => setActiveTab("mesh")}
              >
                <Cpu className="icon-xs" aria-hidden="true" />
                Live mesh
              </button>
              <button
                type="button"
                role="tab"
                id="tab-inspector"
                aria-selected={activeTab === "inspector"}
                tabIndex={activeTab === "inspector" ? 0 : -1}
                onClick={() => setActiveTab("inspector")}
              >
                <FileCheck2 className="icon-xs" aria-hidden="true" />
                Spec inspector
              </button>
              <button
                type="button"
                role="tab"
                id="tab-sdk"
                aria-selected={activeTab === "sdk"}
                tabIndex={activeTab === "sdk" ? 0 : -1}
                onClick={() => setActiveTab("sdk")}
              >
                <Code2 className="icon-xs" aria-hidden="true" />
                oaw-kit SDK
              </button>
            </div>

            <div className="panels-stack">
              <div
                ref={meshPanelRef}
                role="tabpanel"
                aria-labelledby="tab-mesh"
                hidden={activeTab !== "mesh" ? ("until-found" as unknown as boolean) : false}
                tabIndex={activeTab === "mesh" ? 0 : undefined}
              >
                <div className="panel-inner">
                  <MeshWorkspace
                    controller={controller}
                    onRequestConfirmation={requestConfirmation}
                  />
                </div>
              </div>

              <div
                ref={inspectorPanelRef}
                role="tabpanel"
                aria-labelledby="tab-inspector"
                hidden={activeTab !== "inspector" ? ("until-found" as unknown as boolean) : false}
                tabIndex={activeTab === "inspector" ? 0 : undefined}
              >
                <div className="panel-inner">
                  <SpecInspector controller={controller} />
                </div>
              </div>

              <div
                ref={sdkPanelRef}
                role="tabpanel"
                aria-labelledby="tab-sdk"
                hidden={activeTab !== "sdk" ? ("until-found" as unknown as boolean) : false}
                tabIndex={activeTab === "sdk" ? 0 : undefined}
              >
                <div className="panel-inner">
                  <section className="card sdk-card">
                    <div className="section-bar">
                      <h2>Reusable @khanglvm/oaw-kit library</h2>
                    </div>
                    <p className="peer-desc">
                      Zero-dependency TypeScript package providing WebCrypto Ed25519 Agent Card
                      attestations, deny-by-default sly_data filtering, nonce replay protection,
                      cross-tab BroadcastChannel and iframe RPC transport, and 14-check Open Agentic
                      Web MVP Profile 0.3 validation.
                    </p>
                    <pre className="code-block">
{`import {
  generateAgentIdentity,
  MicroAgentHost,
  createBroadcastChannelAdapter,
  probeAndAuditSite,
} from "@khanglvm/oaw-kit";

const identity = await generateAgentIdentity("Ed25519");
const host = new MicroAgentHost({
  identity,
  adapter: createBroadcastChannelAdapter("oaw-meshpage-v1"),
  card: {
    id: "my_page_agent",
    name: "Page Auditor",
    role: "Verifier",
    version: "1.0.0",
    description: "Audits Open Agentic Web manifests in the browser.",
    origin: location.origin,
    manifestUrl: new URL("./agent-manifest.json", location.href).href,
    networkName: "my_network",
    runtimeContext: "main",
    capabilities: [
      {
        name: "audit",
        description: "Audit a public HTTPS agent site.",
        effect: "read",
        inputSchema: { type: "object", properties: { url: { type: "string" } } },
        allowedSlyDataFields: ["audit_scope"],
      },
    ],
  },
  handlers: {
    audit: ({ url }) => probeAndAuditSite(String(url)),
  },
});

await host.start();`}
                    </pre>
                    <div className="sdk-links">
                      <a
                        href="./bridge/action-bridge.html"
                        target="_blank"
                        rel="noreferrer"
                        className="btn btn-secondary btn-xs"
                      >
                        <BookOpen className="icon-xs" aria-hidden="true" />
                        Inspect Action Bridge
                      </a>
                    </div>
                  </section>
                </div>
              </div>
            </div>
          </div>
        </main>

        <RuntimeRail onRequestConfirmation={requestConfirmation} />
      </div>

      {/* Sandboxed opaque-origin iframe micro-agent for live postMessage Ed25519 verification */}
      <iframe
        ref={iframeRef}
        src="./peer-sandbox.html"
        sandbox="allow-scripts"
        title="MeshPage sandboxed iframe peer agent"
        className="hidden-sandbox-frame"
        onLoad={() => {
          if (iframeRef.current) {
            controller.attachSandboxIframe(iframeRef.current);
          }
        }}
      />

      <ConfirmDialog confirmation={confirmation} onClose={() => setConfirmation(null)} />
    </div>
  );
}
