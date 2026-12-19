import { useEffect, useRef, useState } from "react";
import { Settings } from "lucide-react";
import type { PendingConfirmation } from "../workbench-store";

interface RuntimeRailProps {
  onRequestConfirmation: (req: Omit<PendingConfirmation, "resolve">) => Promise<boolean>;
}

interface RuntimeConfirmItem {
  action: string;
  origin: string;
  effect?: string;
  arguments?: Record<string, unknown>;
}

export function RuntimeRail({ onRequestConfirmation }: RuntimeRailProps) {
  const mountRef = useRef<HTMLDivElement>(null);
  const bootedRef = useRef(false);
  const confirmRef = useRef(onRequestConfirmation);
  confirmRef.current = onRequestConfirmation;

  const [statusLine, setStatusLine] = useState("Loading Open Agentic Web browser runtime...");

  useEffect(() => {
    if (bootedRef.current || !mountRef.current) return;
    bootedRef.current = true;

    let cancelled = false;
    const siteBase = new URL("./", window.location.href).href;
    const runtimeEntryUrl = new URL("runtime/index.js", siteBase).href;
    const sandboxWorkerUrl = new URL("runtime/sandbox-worker.js", siteBase).href;

    async function bootRuntime() {
      try {
        const mod = (await import(/* @vite-ignore */ runtimeEntryUrl)) as {
          boot: (
            selector: string | HTMLElement,
            opts: Record<string, unknown>,
          ) => Promise<{
            engine: {
              mockLLM?: boolean;
              publisherFundedLLM?: boolean;
              byokKey?: string;
              onActionConfirm?: (items: RuntimeConfirmItem[]) => Promise<boolean>;
            };
          }>;
        };
        if (cancelled || !mountRef.current) return;
        const booted = await mod.boot(mountRef.current, {
          originUrl: siteBase,
          sandboxWorkerUrl,
        });
        if (cancelled) return;

        const defaultReview = booted.engine.onActionConfirm;
        booted.engine.onActionConfirm = async (items: RuntimeConfirmItem[]) => {
          const pageOrigin = window.location.origin;
          const ownSeal =
            items.length === 1 &&
            items[0].origin === pageOrigin &&
            items[0].action === "seal_signed_receipt";
          if (ownSeal) {
            return confirmRef.current({
              title: "Seal signed execution receipt?",
              description:
                "The agent network requested an irreversible Ed25519 receipt seal. Confirm only if the scope and arguments below are right.",
              actionName: items[0].action,
              origin: items[0].origin,
              effect: items[0].effect ?? "irreversible",
              args: items[0].arguments ?? {},
              confirmLabel: "Seal signed receipt",
              declineLabel: "Do not seal",
            });
          }
          if (defaultReview) {
            return defaultReview(items);
          }
          return false;
        };

        const needsKey =
          !booted.engine.mockLLM &&
          !booted.engine.publisherFundedLLM &&
          (!booted.engine.byokKey || booted.engine.byokKey === "demo");
        setStatusLine(
          needsKey
            ? "Add any Otari, OpenAI, OpenRouter, Gemini, Anthropic, or Groq key in AI model settings to run the Neuro SAN network live."
            : "Connected to meshpage_workbench Neuro SAN network.",
        );
      } catch (err) {
        if (!cancelled) {
          setStatusLine(
            `Runtime could not initialize: ${err instanceof Error ? err.message : String(err)}. The zero-key workbench remains available.`,
          );
        }
      }
    }

    void bootRuntime();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <aside className="runtime-rail card" aria-label="Open Agentic Web browser runtime">
      <div className="section-bar">
        <h2>Agent network runtime</h2>
      </div>
      <p id="assistant-status" className="runtime-status">
        {statusLine}
      </p>
      <div id="agent-app" ref={mountRef}>
        <div data-ns-slot="header"></div>
        <div className="assistant-tools">
          <div data-ns-slot="agents"></div>
          <details className="assistant-settings" open>
            <summary>
              <Settings className="icon-xs" aria-hidden="true" />
              AI model settings
            </summary>
            <div data-ns-slot="settings"></div>
          </details>
        </div>
        <div data-ns-slot="chat"></div>
      </div>
    </aside>
  );
}
