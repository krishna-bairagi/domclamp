import assert from "node:assert/strict";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright-core");

const { CHROME_BIN, PLAYGROUND, STUDIO, TEST_TOKEN } = process.env;
const browser = await chromium.launch({ executablePath: CHROME_BIN, channel: CHROME_BIN ? undefined : "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  page.on("response", res => {
    if (res.status() >= 400) errors.push(`HTTP ${res.status()}: ${res.url()}`);
  });
  page.on("console", line => {
    if (/Content Security Policy/i.test(line.text())) errors.push(line.text());
  });
  page.setDefaultTimeout(6000);
  const click = name => page.getByRole("button", { name }).click();
  const toggle = name => page.getByRole("switch", { name }).click();
  const tab = name => page.getByRole("tab", { name }).click();
  const see = text => page.getByText(text).first().waitFor({ state: "visible" });
  const fit = async () => assert(await page.locator("body").evaluate(body => body.scrollWidth <= innerWidth));
  await page.goto(PLAYGROUND);
  await click("Seal T0 Witness");
  const save = page.locator("#save-draft");
  const rect = await save.boundingBox();
  await click("Fire Agent Click");
  await see("WITNESSED_ALLOW");
  await toggle(/Toast Shift/);
  await see("44 px");
  assert.equal((await save.boundingBox()).y - rect.y, 44);
  await click("Fire Agent Click");
  await see("TOCTOU_LAYOUT_SHIFT_ABORT");
  assert.equal(await page.locator(".unprotected strong").textContent(), "Delete Production Cluster");
  await toggle(/Toast Shift/);
  await toggle(/Clickjack/);
  await click("Fire Agent Click");
  await see("COMPOSITOR_OCCLUSION_CLICKJACK");
  await see("0/5");
  await toggle(/Clickjack/);
  await toggle(/Swap Env/);
  await click("Fire Agent Click");
  await see("CONTEXT_ANCHOR_DRIFT");
  await toggle(/Swap Env/);
  await toggle(/Opaque/);
  await click("Fire Agent Click");
  await see("CANVAS_OR_WEBGL");
  await see("Ed25519 receipt #5");
  await tab("DOM X-Ray");
  await click("Run Live DOM Visibility Audit");
  await see("5 of 7 nodes quarantined");
  await click("Toggle X-Ray Mode");
  assert.equal(await page.locator(".exposed").count(), 5);
  assert.match(await page.locator("#ticket-contrast").getAttribute("data-finding"), /1\.02:1/);
  await tab("Approval Lab");
  await click("Seal & sign approval");
  await see("Ed25519 verified");
  for (const [name, reason] of [
    [/Mutate/, "TARGET_IDENTITY_DRIFT"], [/Payload/, "WYSIWYS_APPROVAL_INVALID"],
    [/Cross-Origin/, "ORIGIN_BOUNDARY_VIOLATION"], [/Replay/, "APPROVAL_REPLAY_BLOCKED"],
  ]) {
    await toggle(name);
    await click("Verify action");
    await page.locator("#panel-2 .result").filter({ hasText: reason }).waitFor();
    await toggle(name);
  }
  await tab("Receipt Ledger");
  await click("Verify chain");
  await see("Chain (10) · Verified");
  await page.getByRole("button", { name: "Tamper 1 byte" }).first().click();
  await click("Verify chain");
  await see("Chain (10) · Invalid");
  await page.locator("textarea").fill("<p>Clean</p>");
  await see("No static findings.");
  await tab("Nav & Upload (v0.3)");
  await see("SSRF_PRIVATE_HOST_BLOCKED");
  await click("Double-Extension Spoof");
  await see("DOWNLOAD_DOUBLE_EXTENSION_BLOCKED");
  await see("WEBMCP_HIDDEN_FORM_HIJACK");
  await click("Clean Verified WebMCP Form");
  await see("WEBMCP_ALLOWED");
  await tab("Quintet Proof (v0.5)");
  await see("5/5 PLANES VERIFIED");
  await see("COMPLIANCE_PACK_EVIDENCED");
  await click("Tamper Plane 3 · RowLatch");
  await see("QUINTET TAMPER DETECTED · INVALID");
  await see("COMPLIANCE_PACK_DEGRADED");
  await click("Reset All 5 Clean");
  await see("5/5 PLANES VERIFIED");
  await page.setViewportSize({ width: 390, height: 844 });
  for (const name of ["Receipt Ledger", "Quintet Proof (v0.5)", "Nav & Upload (v0.3)", "DOM X-Ray", "Approval Lab", "TOCTOU Arena"]) {
    await tab(name);
    await fit();
  }
  await click("Reset arena");
  await click("Seal T0 Witness");
  await toggle(/Toast Shift/);
  await click("Fire Agent Click");
  await see("TOCTOU_LAYOUT_SHIFT_ABORT");
  await page.setViewportSize({ width: 1280, height: 870 });
  const routes = new Set();
  const authHeaders = [];
  page.on("request", req => {
    const url = new URL(req.url());
    if (url.searchParams.has("token")) errors.push("Token in query string");
    if (url.pathname.startsWith("/api/")) {
      authHeaders.push(req.headerValue("authorization"));
      routes.add(url.pathname);
    }
  });
  await page.goto(STUDIO + "/#token=" + TEST_TOKEN);
  await see("SSE live");
  assert.equal(page.url(), STUDIO + "/");
  await click("Seal target");
  await click("Sign approval");
  await see("Save approval");
  await click("Verify action");
  await see("WITNESSED_ALLOW");
  await click("Verify receipt");
  await see("Signature verified");
  await click("Verify chain");
  await see("Chain verified");
  await click("Run scenario");
  await see("Scenario data");
  await click("Audit HTML");
  await see("DC-DOM-001");
  assert.equal(routes.size, 9);
  assert((await Promise.all(authHeaders)).every(header => header === "Bearer " + TEST_TOKEN), "Missing Bearer header");
  await click("Disconnect");
  await see("Connect to Studio");
  assert.deepEqual(errors, []);
  console.log("Playground and Studio browser checks passed.");
} finally {
  await browser.close();
}
