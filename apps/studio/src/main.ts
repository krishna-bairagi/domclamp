import "../../shared/ui.css";
import {
  DOMCLAMP_SCENARIOS, type ClampEvaluationResult, type PolicyAuditFinding, type ScenarioDemoResult,
  type SignedWysiwysUiApproval, type WitnessSeal,
} from "@domclamp/core";
import { brand, button, downloadJson, editor, el, findingsList, heading, icon, jsonDetails, message,
  receiptRow, sample, short, status, tone, type Icon } from "../../shared/ui";
import { StudioClient, takeToken, type Snapshot } from "./client";

let initial = takeToken(new URL(location.href), history);
const connection = el("span", "pill", "Offline");
const disconnect = button("Disconnect", "small", "lock");
const header = brand("Local Studio", el("span", "host mono", location.host), connection, disconnect);
const main = el("main", "wrap");
document.body.replaceChildren(header, main);
let stop: (() => void) | undefined;

function login(error = "") {
  stop?.();
  stop = undefined;
  connection.className = "pill";
  connection.textContent = "Offline";
  disconnect.hidden = true;
  const input = el("input");
  input.id = "studio-token";
  input.type = "password";
  input.autocomplete = "off";
  input.placeholder = "Paste Studio Bearer Token";
  input.required = true;
  input.spellcheck = false;
  const submit = button("Connect to Studio", "primary", "key");
  submit.type = "submit";
  const form = el("form", "login card stack", el("div", "badge", icon("lock", 28)),
    el("h1", "", "Local Web Studio"),
    el("p", "", "Enter the token printed by the DomClamp Studio command on this computer."),
    el("label", "stack", "Bearer token", input), el("div", "bad", error), submit,
    el("small", "", "Kept in this tab’s memory. Refreshing the page disconnects you."));
  form.autocomplete = "off";
  form.addEventListener("submit", ev => {
    ev.preventDefault();
    const token = input.value.trim();
    input.value = "";
    if (token) void connect(token);
  });
  main.replaceChildren(form);
}

async function connect(token: string) {
  const client = new StudioClient(token, () => login("Token rejected. Use the current Studio token."));
  let active = true;
  let ticker: ReturnType<typeof setInterval> | undefined;
  let reconcile: ReturnType<typeof setInterval> | undefined;
  stop = () => {
    active = false;
    clearInterval(ticker);
    clearInterval(reconcile);
    client.close();
  };
  disconnect.hidden = false;
  connection.textContent = "Connecting…";
  main.replaceChildren(el("p", "pad", "Loading the witness ledger…"));
  let ledger: Snapshot;
  try {
    ledger = await client.json<Snapshot>("/api/ledger");
  } catch (error) {
    if (active) login("Connection failed. " + message(error));
    return;
  }
  if (!active) return;

  const alert = status("bad");
  const kpis = el("div", "kpis card");
  const queue = el("div", "scroll-list");
  const timeline = el("div", "scroll-list");
  const refresh = button("Refresh", "", "reset");
  const verifyChain = button("Verify chain", "small", "shield");
  const chainResult = status("result");
  const keys = el("footer", "row");
  const approvals = new Map<string, SignedWysiwysUiApproval>();
  const consumed = new Set<string>();
  const checks = new Map<string, string>();
  const action = status("result");
  const fixture = button("Approve $84,000 Wire", "target", "bank");
  fixture.id = "studio-wire";
  const create = button("Seal target", "primary", "target");
  const verify = button("Verify action", "", "shield");
  const localStatus = el("span", "muted", "Seal the target to start.");
  let local: { seal: WitnessSeal; y: number } | undefined;

  function updateTime() {
    for (const control of queue.querySelectorAll<HTMLButtonElement>("button[data-expires]")) {
      const expired = Number(control.dataset.expires) < Date.now();
      if (expired) {
        control.disabled = true;
        control.textContent = "Expired";
      }
    }
    if (!local) {
      verify.disabled = true;
      return;
    }
    const { seal } = local;
    const seconds = Math.ceil((seal.expiresAtMs - Date.now()) / 1000);
    const state = consumed.has(seal.sealId) ? "Nonce used" :
      approvals.has(seal.sealId) ? "Signed" : "Awaiting signature";
    localStatus.textContent = seconds > 0 ? state + " · " + seconds + "s" : "Seal expired";
  }

  function bind(control: HTMLButtonElement, run: () => Promise<void>) {
    control.addEventListener("click", async () => {
      control.disabled = true;
      alert.replaceChildren();
      try { await run(); }
      catch (error) { alert.textContent = message(error); }
      finally {
        control.disabled = false;
        updateTime();
      }
    });
  }

  function sealRow(seal: WitnessSeal) {
    const signed = approvals.get(seal.sealId);
    const approve = button("Sign approval", "small", "key");
    approve.dataset.expires = String(seal.expiresAtMs);
    bind(approve, async () => {
      const path = "/api/seals/" + encodeURIComponent(seal.sealId) + "/approve";
      const { approval } = await client.json<{ approval: SignedWysiwysUiApproval }>(path, { actionKind: "click" });
      if (approval.payload.sealSha256 !== seal.sealSha256 || approval.keyFingerprint !== ledger.approverKeyFingerprint) {
        throw new Error("The seal or approver changed. Refresh to review it.");
      }
      approvals.set(seal.sealId, approval);
      renderQueue();
    });
    const row = el("article", "seal-row stack",
      el("div", "row", el("strong", "", seal.canonicalVisibleLabel || seal.nodeId),
        signed ? el("span", "pill good push", consumed.has(seal.sealId) ? "Nonce used" : "Signed") : approve),
      el("code", "muted", "Click · " + seal.origin + seal.routePath),
      el("code", "cyan", seal.domPath + " · " + short(seal.sealSha256)),
      jsonDetails("Witness seal", seal));
    if (signed) {
      const download = button("Save approval", "small", "download");
      download.addEventListener("click", () => downloadJson("domclamp-approval.json", signed));
      row.append(el("div", "row", download, el("small", "", "Single use · contains a signed authorization")));
    }
    return row;
  }
  function renderQueue() {
    queue.replaceChildren(...ledger.seals.map(sealRow));
    if (!ledger.seals.length) queue.append(el("p", "empty", "No seals yet. Seal the local target or send an observation from a browser agent."));
    updateTime();
  }

  function renderReceipts() {
    timeline.replaceChildren(...ledger.receipts.map(receipt => {
      const check = button("Verify receipt", "small", "check");
      const feedback = status("mono");
      feedback.textContent = checks.get(receipt.payloadSha256) ?? "";
      bind(check, async () => {
        const { result } = await client.json<{ result: { valid: boolean; errors: string[] } }>("/api/receipts/verify", { receipt });
        const text = result.valid ? "Signature verified" : "Invalid · " + result.errors.join(" ");
        checks.set(receipt.payloadSha256, text);
        feedback.className = "mono " + (result.valid ? "good" : "bad");
        feedback.textContent = text;
      });
      return receiptRow(receipt, el("div", "row", check, feedback), jsonDetails("Signed receipt JSON", receipt));
    }));
    if (!ledger.receipts.length) timeline.append(el("p", "empty", "No signed actions yet. Verify a sealed target to create the first receipt."));
    verifyChain.disabled = ledger.receipts.length === 0;
  }

  function renderTotals() {
    const { sealsCount, total, allowed, denied, opaque } = ledger.summary;
    const item = (name: string, n: number, glyph: Icon, color: string) =>
      el("div", "kpi", el("div", "row", icon(glyph, 16), name), el("b", color, n.toLocaleString()));
    kpis.replaceChildren(item("Seals", sealsCount, "target", "cyan"), item("Total actions", total, "pulse", ""),
      item("Allowed", allowed, "shield", "good"), item("Denied", denied, "unguarded", "bad"), item("Opaque blocked", opaque, "canvas", "warn"));
    keys.replaceChildren(icon("key", 16), "Ed25519", el("code", "", "Approver " + short(ledger.approverKeyFingerprint)),
      el("code", "", "Receipts " + short(ledger.receiptKeyFingerprint)));
  }

  let loading = false;
  let dirty = false;
  async function sync() {
    if (loading) { dirty = true; return; }
    loading = true;
    try {
      do {
        dirty = false;
        const next = await client.json<Snapshot>("/api/ledger");
        const previous = ledger;
        ledger = next;
        renderTotals();
        if (JSON.stringify(previous.seals) !== JSON.stringify(next.seals)) renderQueue();
        if (JSON.stringify(previous.receipts) !== JSON.stringify(next.receipts)) {
          chainResult.replaceChildren();
          renderReceipts();
        }
      } while (dirty && active);
    } catch (error) { alert.textContent = "Ledger refresh failed. " + message(error); }
    finally { loading = false; }
  }
  bind(refresh, sync);
  bind(verifyChain, async () => {
    const { result } = await client.json<{result: {valid: boolean; checkedCount: number; errors: string[]}}>("/api/receipts/chain/verify", {});
    chainResult.className = "result " + (result.valid ? "good" : "bad");
    chainResult.textContent = result.valid ? "Chain verified · " + result.checkedCount + " receipts" : result.errors.join("\n");
  });

  bind(create, async () => {
    if (fixture.getBoundingClientRect().top < 0 || fixture.getBoundingClientRect().bottom > innerHeight) {
      fixture.scrollIntoView({ block: "center" });
    }
    const observation = await sample(fixture);
    const y = scrollY;
    const { seal } = await client.json<{seal: WitnessSeal}>("/api/seals", { observation, sealTtlMs: 120000 });
    local = { seal, y };
    verify.disabled = false;
    action.replaceChildren();
    await sync();
  });
  bind(verify, async () => {
    if (!local) return;
    const { seal, y } = local;
    window.scrollTo({ top: y, behavior: "instant" });
    const liveObservation = await sample(fixture);
    const { evaluation } = await client.json<{evaluation: ClampEvaluationResult}>("/api/actions/verify", {
      sealId: seal.sealId, actionKind: "click", liveObservation, approvalToken: approvals.get(seal.sealId),
    });
    if (evaluation.allowed) {
      consumed.add(seal.sealId);
      renderQueue();
    }
    action.className = "result " + tone(evaluation.verdict);
    action.textContent = [evaluation.verdict, ...evaluation.reasons, ...evaluation.opaqueReasons].join(" · ");
    await sync();
  });
  fixture.addEventListener("click", () => {
    if (local) verify.click();
    else create.click();
  });

  const scenario = el("select");
  scenario.setAttribute("aria-label", "Scenario");
  for (const entry of DOMCLAMP_SCENARIOS) scenario.append(new Option(entry.title, entry.id));
  const run = button("Run scenario", "", "run");
  const outcome = status("stack");
  scenario.addEventListener("change", () => outcome.replaceChildren());
  bind(run, async () => {
    const scenarioId = scenario.value;
    const { result } = await client.json<{result: ScenarioDemoResult}>("/api/chaos/run", { scenarioId });
    if (scenarioId !== scenario.value) return;
    outcome.replaceChildren(el("strong", "", "Without DomClamp"), el("p", "", result.unprotectedOutcome),
      el("strong", "", "With DomClamp"), el("p", result.clampResult ? tone(result.clampResult.verdict) : "cyan", result.domclampOutcome),
      jsonDetails("Scenario data", result));
  });
  const source = editor();
  const audit = button("Audit HTML", "small", "code");
  const findings = status();
  source.addEventListener("input", () => findings.replaceChildren());
  bind(audit, async () => {
    const html = source.value;
    const data = await client.json<{findings: PolicyAuditFinding[]}>("/api/audit-html", { html });
    if (html === source.value) findings.replaceChildren(findingsList(data.findings));
  });

  main.replaceChildren(
    el("div", "lead", el("div", "", el("h1", "", "Live Web Studio"),
      el("p", "", "Review witness seals, approve actions and verify the local ledger.")), refresh),
    el("div", "stack", alert, kpis,
      el("section", "card fixture stack", el("div", "row", el("div", "", el("h2", "", icon("arena"), "Local test target"),
        el("p", "", "Click verification only. No payment is sent.")), fixture,
        el("div", "row", create, verify)), localStatus, action),
      el("div", "split",
        el("section", "card", heading("Seal queue", "target", el("small", "", "Latest 50")), queue),
        el("section", "card", heading("Receipt chain", "chain", verifyChain), chainResult, timeline)),
      el("div", "split",
        el("section", "card", heading("Scenario runner", "run"), el("div", "pad stack",
          el("p", "", "Run a daemon test fixture. Scenarios leave the live ledger unchanged."), scenario, run, outcome)),
        el("section", "card", heading("HTML auditor", "code", audit), el("div", "pad stack", source, findings)))),
    keys);
  renderTotals();
  renderQueue();
  renderReceipts();
  ticker = setInterval(updateTime, 1000);
  // Agents in separate MCP processes can append to SQLite without a Studio SSE event.
  reconcile = setInterval(() => {
    if (document.visibilityState === "visible") void sync();
  }, 10000);
  void client.events(() => void sync(), online => {
    if (!active) return;
    connection.className = online ? "pill good" : "pill warn";
    connection.replaceChildren(el("i", "led"), online ? "SSE live" : "Reconnecting");
  });
}

disconnect.addEventListener("click", () => login());
if (initial) {
  void connect(initial);
  initial = "";
} else login();
