import path from "node:path";
import { expect, test } from "@playwright/test";

const SCREENSHOT_DIR = path.resolve("../../docs/screenshots");

test.describe("MeshPage production E2E verification", () => {
  test("discovers isolated micro-agents, runs zero-key pipeline, enforces irreversible confirmation, links across tabs, and validates MVP 0.3 conformance", async ({
    context,
  }) => {
    const page = await context.newPage();
    await page.setViewportSize({ width: 1440, height: 900 });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.goto("/");

    // Wait for all 3 Web Worker micro-agents + sandboxed iframe peer to announce verified Ed25519 cards
    await expect(page.getByTestId("peer-page_inspector")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("peer-citation_extractor")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("peer-policy_negotiator")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("peer-sandbox_iframe_peer")).toBeVisible({ timeout: 10_000 });

    // Confirm official Open Agentic Web runtime booted in the right rail
    await expect(page.locator("#agent-app #ns-input")).toBeVisible({ timeout: 10_000 });
    await expect(page.locator("#agent-app .ns-action-list")).toContainText("seal signed receipt (asks you first)");

    // Run zero-key 4-agent verification pipeline
    await page.getByTestId("run-pipeline-btn").click();
    await expect(page.getByTestId("pipeline-status")).toContainText("Completed across isolated contexts", {
      timeout: 10_000,
    });
    const initialReceiptCount = await page.getByTestId("receipt-row").count();
    expect(initialReceiptCount).toBeGreaterThanOrEqual(4);

    // Verify 1-byte tamper check button proves cryptographic integrity
    await page.getByRole("button", { name: "Test 1-byte tamper" }).first().click();
    await expect(page.locator("body")).toContainText("Original signature valid; 1-byte mutation rejected.");

    // Test irreversible confirmation dialog: Decline must NOT add a receipt
    await page.getByTestId("seal-receipt-btn").click();
    const dialog = page.locator("dialog.confirm-dialog");
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Do not seal" }).click();
    await expect(dialog).not.toBeVisible();
    expect(await page.getByTestId("receipt-row").count()).toBe(initialReceiptCount);

    // Test irreversible confirmation dialog: Confirm MUST append a signed receipt
    await page.getByTestId("seal-receipt-btn").click();
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Seal receipt" }).click();
    await expect(dialog).not.toBeVisible();
    await expect(page.getByTestId("receipt-row")).toHaveCount(initialReceiptCount + 1);

    // Open a real second tab (?mode=peer) and confirm BroadcastChannel cross-tab discovery & RPC
    const peerPage = await context.newPage();
    await peerPage.goto("/?mode=peer");
    await expect(peerPage.getByRole("heading", { name: "MeshPage live peer tab" })).toBeVisible();

    await page.bringToFront();
    await page.getByRole("button", { name: "Discover peers" }).click();
    await expect(page.locator('[data-testid^="peer-peer_tab_"]')).toBeVisible({ timeout: 10_000 });

    // Capture Desktop Screenshot 1: Live multi-agent workbench with 5 discovered peers & signed receipts
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-workbench-desktop.png"),
      fullPage: true,
    });

    await peerPage.close();

    // Switch to Spec Inspector tab and run live MVP Profile 0.3 audit on self
    await page.getByRole("tab", { name: "Spec inspector" }).click();
    await page.getByTestId("inspector-run-btn").click();
    await expect(page.getByTestId("audit-summary")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("audit-summary")).toContainText("Manifest SHA-256");
    await expect(page.locator(".conformance-table")).toContainText("agent_manifest.json".replace("_", "-"));

    // Capture Desktop Screenshot 2: Conformance Inspector report
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-inspector-desktop.png"),
      fullPage: true,
    });

    // Switch back to Live Mesh and capture Mobile Screenshot 3 (390x844)
    await page.getByRole("tab", { name: "Live mesh" }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(250);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "03-workbench-mobile.png"),
      fullPage: true,
    });

    // Zero uncaught console or page errors
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
