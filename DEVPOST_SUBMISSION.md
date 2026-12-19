# Devpost submission packet: MeshPage

This file holds ready-to-paste answers for the Open Agentic Web Challenge Devpost form and a 2-minute spoken demo script for recording your own YouTube walkthrough. Do not generate AI narration for the video; the official rules require the entrant explaining the project in their own voice.

## Devpost form fields

### Project title
MeshPage

### Tagline
Browser-native Open Agentic Web protocol workbench, Ed25519 receipt verifier, and zero-dependency TypeScript SDK.

### Public Open Agentic Web site URL
`https://khanglvm.github.io/open-agentic-web/`

### GitHub repository URL
`https://github.com/khanglvm/open-agentic-web`

### Built with
`typescript`, `react`, `vite`, `web-crypto-api`, `web-workers`, `broadcast-channel`, `neuro-san`, `open-agentic-web`, `playwright`, `vitest`

### Project description (Inspiration, What it does, How we built it, Challenges, Accomplishments, What we learned, What's next)

#### Inspiration
The Open Agentic Web MVP Profile 0.3 specification lets any static webpage publish a portable Neuro SAN agent network that runs directly inside a visitor's browser. When building and inspecting real sites against that spec, developers hit two practical gaps: there is no lightweight TypeScript toolkit for signing capability cards, enforcing scoped permissions and replay protection across browser contexts, and checking receipts cryptographically; and visitors without an LLM API key on hand cannot immediately see how isolated browser agents discover each other, redact private `sly_data`, or gate irreversible actions.

#### What it does
MeshPage combines a conforming Open Agentic Website with two reusable community tools:

1. **Zero-key multi-agent browser mesh (`Live mesh` tab):** On page load, MeshPage boots four isolated browser micro-agents with distinct WebCrypto Ed25519 identities: three Web Workers (`Page Inspector Agent`, `Spec & Citation Extractor`, and `Policy & Budget Negotiator`) plus an opaque-origin sandboxed iframe (`Sandboxed Peer Verifier`). One click runs a signed JSON-RPC 2.0 pipeline across all four contexts with zero API key, strips undeclared private fields (`byok_api_key`, `visitor_email`) while forwarding only allowlisted `sly_data` fields (`audit_scope`, `target_origin`), and records Ed25519-signed execution receipts with a live 1-byte tamper test. Opening a second tab (`?mode=peer`) joins the mesh over `BroadcastChannel` so visitors can watch live cross-tab discovery and countersigning.
2. **Open Agentic Web conformance inspector (`Spec inspector` tab):** Paste any public CORS-enabled agent site URL (or pick MeshPage or live partner Agent Customs) to run 14 static MVP Profile 0.3 checks in the browser, inspect manifest and network SHA-256 digests, verify CORS headers, detect leaked API keys, and audit `sly_data` allowlists.
3. **Live MVP Profile 0.3 Neuro SAN runtime (`Agent network runtime` rail) and cross-origin Action Bridge:** Mounts the official Cognizant AI Lab browser runtime wired to `agent-manifest.json`, `meshpage_workbench.network.json` (three agents: `meshpage_coordinator`, `spec_auditor`, `policy_steward`), `links.json` (linked to `https://montbaga.github.io/agent-customs/agent_customs`), four `website_*` site actions including visitor-confirmed irreversible `seal_signed_receipt`, and `bridge/action-bridge.html` sharing three read-only verification actions with any peer origin (`callerOrigins: ["*"]`).
4. **Reusable community package (`packages/sdk`, `@khanglvm/oaw-kit`):** Zero-dependency TypeScript package exposing WebCrypto Ed25519 attestations, `PermissionManager`, `ReplayGuard`, `filterSlyData`, cross-context `MeshClient` and `MicroAgentHost`, and the 14-check static conformance auditor.

#### How we built it
We structured the project as a pnpm TypeScript monorepo with zero runtime dependencies in `packages/sdk` and a Vite 8 + React 19 workbench in `apps/workbench`. Cryptographic identity and receipt verification use the standard browser WebCrypto API (`Ed25519`, with automatic `ECDSA-P256` fallback). Irreversible confirmations use the native HTML `<dialog>` element (`showModal()`), tabs follow accessible `tablist` semantics with `hidden="until-found"`, and audit tables adapt with CSS container queries. The site embeds the unmodified Apache-2.0 MVP Profile 0.3 browser runtime under `public/runtime/` and exposes `window.__MESHPAGE_API__` so site actions in `site-actions.js` stay synchronized with the live workbench state.

#### Challenges we ran into
Early static checks flagged a false positive when scanning raw JSON text for Windows file paths because a newline escape following a colon (`Workflow:\n`) matched `[A-Za-z]:\\`. Switching the validator to inspect decoded string values eliminated the false positive while still catching real local paths like `C:\Users\...`. Keeping both the zero-key micro-agent workbench and the BYOK reference runtime visible without breaking Stage One automated chat detection required mounting `#agent-app` in a persistent right-hand rail rather than hiding it inside a tab.

#### Accomplishments that we're proud of
- Passed Cognizant AI Lab's official Stage One conformance checker (`conformance/check_site.mjs`) across all published-file, reference-runtime, and headless Chrome page checks (`S1`, `S2`, `M1` to `M5`, `L1`, `N1` to `N12`, `F1`, `R1`, `P1`, `P3`, `P4`, `P5`, `P6`) with zero failures and zero warnings on the live HTTPS deployment.
- Built a zero-dependency TypeScript protocol SDK (`@khanglvm/oaw-kit`) backed by 10 Vitest protocol and conformance tests plus a full Playwright E2E test verifying real Web Workers, an opaque-origin sandboxed iframe, `BroadcastChannel` cross-tab discovery, irreversible dialog decline and confirm paths, and zero browser console errors.

#### What we learned
Code-enforced boundaries make browser-hosted agent networks trustworthy: explicit named `sly_data` allowlists, per-request replay nonces, native browser confirmation dialogs owned by the runtime, and verifiable signatures on every execution receipt.

#### What's next
Publish `@khanglvm/oaw-kit` to npm, add signed `/.well-known/agent.json` generation to a small CLI command for static sites, and register MeshPage in `docs/agentic_websites.md` so other challenge sites can call its read-only verification actions through the Action Bridge.

### Additional community tools / services (Potential Impact field)
- **`@khanglvm/oaw-kit`** (`https://github.com/khanglvm/open-agentic-web/tree/main/packages/sdk`): Zero-dependency TypeScript SDK for Ed25519 Agent Card and receipt signing, deny-by-default `sly_data` filtering, scoped permission budgets, replay protection, cross-tab/iframe JSON-RPC transport, and 14-check MVP Profile 0.3 conformance validation.
- **MeshPage Action Bridge** (`https://khanglvm.github.io/open-agentic-web/bridge/action-bridge.html`): Public cross-origin read-only verification bridge (`callerOrigins: ["*"]`) exposing `get_workbench_state`, `audit_manifest_spec`, and `verify_artifact_digest` for any Open Agentic Website to call.

### Screenshots to upload on Devpost
1. `docs/screenshots/01-workbench-desktop.png` (Live 5-peer browser mesh with Web Workers, sandboxed iframe, cross-tab peer, verified Ed25519 receipts, and reference runtime rail)
2. `docs/screenshots/02-inspector-desktop.png` (14-check Open Agentic Web MVP Profile 0.3 conformance inspector with SHA-256 artifact digests)
3. `docs/screenshots/03-workbench-mobile.png` (Responsive mobile layout with stacked container-query receipt and trace tables)

---

## 2-minute spoken demo script and shot list (for Khang to record)

Target length: **1 minute 50 seconds** (strictly under the 2-minute judging limit). Record screen + your own microphone in English, upload publicly to YouTube with no copyrighted music.

| Time | On screen | Spoken script |
| --- | --- | --- |
| `0:00 - 0:18` | Open `https://khanglvm.github.io/open-agentic-web/` in Chrome. Hover briefly over the four discovered peer cards (`Page Inspector Agent`, `Spec & Citation Extractor`, `Policy & Budget Negotiator`, `Sandboxed Peer Verifier`) and the top links (`agent-manifest.json`, `network.json`, `agent.json`). | "Hi, I'm Khang, and this is MeshPage, a browser-native protocol workbench and zero-dependency TypeScript library for the Open Agentic Web. Everything you see runs statically on GitHub Pages with no backend server. As soon as the page loads, three Web Worker micro-agents and an opaque-origin sandboxed iframe generate WebCrypto Ed25519 keys and announce verified Agent Cards." |
| `0:18 - 0:48` | Click **Run multi-agent audit**. Point to the **Signed execution receipts** table, specifically the `sly_data boundary` column (`forwarded: audit_scope`, `redacted: byok_api_key, visitor_email`). Click **Test 1-byte tamper** on the first receipt. | "With zero API key required, clicking Run multi-agent audit sends replay-protected JSON-RPC calls across all four isolated contexts. Look at the sly_data boundary column: sensitive fields like a visitor's API key or email are stripped by default, while only explicitly named fields like audit_scope pass through. Every call returns an Ed25519-signed receipt, and clicking Test 1-byte tamper proves that changing a single byte invalidates the signature." |
| `0:48 - 1:10` | Click **Seal receipt**. Show the native `<dialog>` confirmation modal with Action, Origin, Effect (`irreversible`), and Arguments. Click **Do not seal** first to show nothing changes, then click **Seal receipt** again and confirm to append a new signed receipt. | "Irreversible operations are owned by the browser runtime, not the model. Clicking Seal receipt opens a native confirmation dialog showing the action, origin, and exact arguments. Declining leaves the ledger untouched; confirming appends a freshly signed receipt." |
| `1:10 - 1:30` | Click **Open peer tab** to open `?mode=peer` side-by-side (or switch back and click **Discover peers** to show the new `Live Peer Tab` card appearing live over `BroadcastChannel`). | "MeshPage also supports live cross-tab discovery. Opening a peer tab registers a new tab-scoped Ed25519 agent over BroadcastChannel, so Tab 1 discovers it immediately and delegates countersigning tasks across tabs." |
| `1:30 - 1:50` | Click the **Spec inspector** tab, click **Audit site** on `self` (showing 15 passed, 0 warnings, 0 failures on HTTPS) and briefly click **Agent Customs (live partner)** to show a real cross-origin audit. Gesture to the right-hand **Agent network runtime** rail. | "Finally, the Spec inspector tab lets any developer validate live Open Agentic Web sites against 14 MVP Profile 0.3 checks in the browser, and the right rail runs our 3-agent Neuro SAN network with visitor BYOK and an open Action Bridge. Both the workbench and the reusable `@khanglvm/oaw-kit` SDK are open source on GitHub. Thanks for watching." |
