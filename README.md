# MeshPage

MeshPage is a browser-native protocol workbench and reusable TypeScript library for the Open Agentic Web MVP Profile 0.3 specification. It lets web developers and visitors discover browser micro-agents across isolated contexts, inspect public manifests and Neuro SAN networks for spec conformance, enforce deny-by-default `sly_data` boundaries, and verify Ed25519 execution receipts without an API key or backend server.

Live site: https://khanglvm.github.io/open-agentic-web/

## Try it in the browser

1. Open https://khanglvm.github.io/open-agentic-web/ in Chrome, Edge, or Firefox. Four isolated micro-agents boot automatically (three Web Workers and one opaque-origin sandboxed iframe) and announce Ed25519-signed Agent Cards.
2. Select **Run multi-agent audit** in the **Live mesh** tab. The workbench executes JSON-RPC 2.0 calls across all four isolated contexts with zero API key, strips undeclared private fields (`byok_api_key`, `visitor_email`) while forwarding only explicitly allowed `sly_data` keys (`audit_scope`, `target_origin`), and appends verified Ed25519 receipts to the ledger.
3. Select **Test 1-byte tamper** on any receipt row to verify that the original Ed25519 signature passes while a 1-byte mutation in `outputHash` fails.
4. Select **Seal receipt** to test the native `<dialog>` confirmation gate for irreversible actions. Declining leaves the ledger unchanged; confirming appends a new signed receipt.
5. Select **Open peer tab** (`?mode=peer`) to launch a second browser tab that joins the same `BroadcastChannel` (`oaw-meshpage-v1`), exchanges signed Agent Cards, and countersigns tasks from the first tab.
6. Switch to the **Spec inspector** tab and run an audit against MeshPage itself, Agent Customs (`https://montbaga.github.io/agent-customs/`), or any public CORS-enabled Open Agentic Web URL.
7. Optionally enter an Otari, OpenAI, OpenRouter, Gemini, Anthropic, or Groq key in the **Agent network runtime** rail on the right to chat directly with the 3-agent Neuro SAN network (`meshpage_coordinator`, `spec_auditor`, `policy_steward`) and trigger cross-origin partner consent cards.

## Published Open Agentic Web artifacts

| Artifact | Path | Purpose |
| --- | --- | --- |
| Site manifest | `agent-manifest.json` | Declares the `meshpage_workbench` network, Otari/BYOK router, closed peer policy, and four site actions. |
| Resolved network | `meshpage_workbench.network.json` | Three-agent Neuro SAN HOCON JSON graph with named `sly_data` allowlists and `link_slots`. |
| Peer link map | `links.json` | Binds the `agent_customs` slot to `https://montbaga.github.io/agent-customs/agent_customs`. |
| Site actions | `site-actions.js` | Exposes `get_workbench_state`, `audit_manifest_spec`, `stage_policy_rule`, and irreversible `seal_signed_receipt`. |
| Action bridge | `bridge/action-bridge.html`, `bridge/bridge-actions.js` | Shares three read-only verification actions with any peer site (`callerOrigins: ["*"]`). |
| Agent cards | `.well-known/agent.json`, `.well-known/agent-card.json` | Publishes discovery metadata linked via `<meta name="agent-card">` and `<link rel="agent-manifest">`. |
| Browser runtime | `runtime/` | Unmodified Apache-2.0 Open Agentic Web MVP Profile 0.3 reference runtime from Cognizant AI Lab. |

## Repository layout

- `packages/sdk` (`@khanglvm/oaw-kit`): zero-dependency TypeScript package for WebCrypto Ed25519 signing (with ECDSA P-256 fallback), Agent Card and receipt verification, `PermissionManager`, `ReplayGuard`, `filterSlyData`, cross-context `MeshClient` and `MicroAgentHost`, and the 14-check MVP Profile 0.3 static conformance validator.
- `apps/workbench`: Vite 8 + React 19 + TypeScript workbench app with three Web Worker micro-agents, an opaque-origin sandboxed iframe peer (`public/peer-sandbox.html`), a cross-tab peer mode (`?mode=peer`), the Spec Inspector, and the embedded reference runtime rail.
- `docs/screenshots`: desktop and mobile verification screenshots captured during Playwright E2E runs.

## Local development and tests

Prerequisites: Node.js 22 or newer and pnpm 12.

1. Install workspace dependencies:

```sh
pnpm install --frozen-lockfile
```

2. Run the SDK unit and protocol conformance suite (Vitest):

```sh
pnpm test
```

Expected result: 4 test files, 10 passing tests covering Ed25519 signing and 1-byte tamper detection, `sly_data` wildcard rejection, permission TTL and call budgets, replay nonce rejection, cross-context RPC timeouts, and MVP Profile 0.3 static rules.

3. Build the SDK and production web bundle:

```sh
pnpm build
```

4. Run the headless Playwright E2E suite against the production build:

```sh
pnpm test:e2e
```

5. Run Cognizant AI Lab's official Stage One conformance checker against the live GitHub Pages deployment (from a clone of `cognizant-ai-labs/agentic-web`):

```sh
node conformance/check_site.mjs https://khanglvm.github.io/open-agentic-web/ --scripted-only
```

## License and attribution

MeshPage and `@khanglvm/oaw-kit` are licensed under the MIT License (see `LICENSE`). The bundled browser runtime under `apps/workbench/public/runtime/` and `apps/workbench/public/bridge/action-bridge.html` is distributed under the Apache License, Version 2.0 by Cognizant AI Lab (see `NOTICE` and `apps/workbench/public/runtime/LICENSE.txt`).
