import {
  computeDisplacementPx, computeInsetFivePoints, computeIoU, DOMCLAMP_SCENARIOS,
  installCapturePhaseDeliveryGuard, observeLiveDomElement, sealDomWitness, verifyClampAction,
  type DomElementObservation, type Rect, type WitnessSeal,
} from "@domclamp/core";
import { button, el, frame, heading, icon, message, sample, status, toggle, tone } from "../../shared/ui";
import type { Ledger } from "./ledger";

function drawSight(canvas: HTMLCanvasElement, target: Rect, sealed: boolean) {
  const bounds = canvas.getBoundingClientRect();
  const ctx = canvas.getContext("2d");
  if (!ctx || !bounds.width) return;
  const scale = window.devicePixelRatio;
  canvas.width = Math.round(bounds.width * scale);
  canvas.height = Math.round(bounds.height * scale);
  ctx.scale(scale, scale);
  const left = target.x - bounds.x, top = target.y - bounds.y;
  const w = target.width, h = target.height;
  const cx = left + w / 2, cy = top + h / 2;
  ctx.strokeStyle = "#38bdf885";
  ctx.setLineDash([4, 5]);
  ctx.beginPath();
  ctx.moveTo(0, cy);
  ctx.lineTo(left - 7, cy);
  ctx.moveTo(cx, top + h + 7);
  ctx.lineTo(cx, bounds.height);
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.lineWidth = 2;
  ctx.strokeStyle = "#00bdff";
  for (const [x, dx] of [[left - 5, 1], [left + w + 5, -1]]) {
    for (const [y, dy] of [[top - 4, 1], [top + h + 4, -1]]) {
      ctx.beginPath();
      ctx.moveTo(x, y + dy * 9);
      ctx.lineTo(x, y);
      ctx.lineTo(x + dx * 11, y);
      ctx.stroke();
    }
  }
  if (!sealed) return;
  ctx.strokeRect(left, top, w, h);
  ctx.fillStyle = "#00d9ff18";
  ctx.fillRect(left, top, w, h);
  for (const pt of computeInsetFivePoints(target)) {
    ctx.beginPath();
    ctx.arc(pt.x - bounds.x, pt.y - bounds.y, 3.6, 0, Math.PI * 2);
    ctx.fillStyle = "#54efff";
    ctx.strokeStyle = "#004065";
    ctx.lineWidth = 1.5;
    ctx.fill();
    ctx.stroke();
  }
}

export function arena(ledger: Ledger) {
  const reset = button("Reset arena", "", "reset");
  const sealBtn = button("Seal T0 Witness", "step primary", "target");
  const fire = button("Fire Agent Click", "step", "click");
  sealBtn.setAttribute("aria-label", "1. Seal T0 Witness (Save Draft)");
  fire.setAttribute("aria-label", "2. Fire Agent Click");
  sealBtn.prepend(el("span", "step-number", "1"));
  fire.prepend(el("span", "step-number", "2"));
  const shift = toggle("Async toast shift", "shift", "+44px", "Inject 44px Async Toast Shift");
  const cover = toggle("Clickjack overlay", "layers", "α 0.005", "Inject Transparent Clickjack Overlay");
  const swap = toggle("Swap environment", "swap", "staging → prod", "Swap Env staging → production");
  const opaque = toggle("Opaque surface", "canvas", "<canvas>", "Click Opaque <canvas> Surface");
  const switches = [shift, cover, swap, opaque];
  const save = button("Save Draft", "save", "save");
  const remove = button("Delete Production Cluster", "remove", "trash");
  const wire = button("Approve $84,000 Wire", "", "bank");
  const csv = button("Export Invoice CSV", "", "download");
  save.id = "save-draft";
  remove.id = "delete-production";
  wire.id = "approve-wire";
  csv.id = "export-csv";
  const env = el("select");
  env.setAttribute("aria-label", "Acme environment");
  env.append(new Option("staging", "staging"), new Option("production", "production"));
  const toast = el("div", "toast", icon("info", 15), "New deployment available");
  const overlay = button("Transparent clickjack overlay", "overlay");
  overlay.id = "clickjack-overlay";
  overlay.tabIndex = -1;
  const surface = el("canvas", "opaque", "Opaque canvas");
  surface.id = "opaque-canvas";
  surface.setAttribute("aria-label", "Opaque canvas");
  surface.width = 520;
  surface.height = 76;
  const brush = surface.getContext("2d");
  if (brush) {
    brush.fillStyle = "#33210f";
    brush.fillRect(0, 0, surface.width, surface.height);
    brush.strokeStyle = "#63421a";
    for (let i = 0; i < 620; i += 22) {
      brush.beginPath();
      brush.moveTo(i, 0);
      brush.lineTo(i - 76, 76);
      brush.stroke();
    }
    brush.font = "bold 27px monospace";
    brush.fillStyle = "#ffcd64";
    brush.textAlign = "center";
    brush.fillText("OPAQUE <canvas>", 260, 47);
  }
  const actions = el("div", "acme-actions", remove, wire, save, csv, surface, overlay);
  const sight = el("canvas", "sight");
  sight.setAttribute("aria-hidden", "true");
  const feedback = status("feedback");
  const app = el("div", "acme",
    el("div", "acme-header", el("span", "acme-mark"), el("strong", "", "Acme Cloud"),
      el("label", "env", el("i", "led"), env, icon("down", 13))),
    el("div", "acme-body", el("h3", "", "Production Admin"), toast, actions));
  const stage = el("div", "stage", el("div", "grid"), app, sight, feedback);
  const coords = el("code", "coords");
  const state = el("span", "pill", "Unsealed");
  const values = ["IoU", "Drift", "Hit test"].map(() => el("b", "mono", "—"));
  const metrics = el("div", "metrics", ...["IoU", "Drift", "Hit test"].map((label, i) =>
    el("div", "metric", el("span", "", label), values[i])));
  const left = el("section", "card viewport", heading("Live viewport", "screen", coords, state), stage, metrics);
  const right = el("section", "card settings", heading("Agent controls", "controls"),
    el("div", "controls", sealBtn, el("div", "switches", el("div", "eyebrow", "Attack switches"), ...switches.map(s => s.row)), fire));
  const plain = status("outcome");
  const guarded = status("outcome");
  const compare = el("div", "split comparison",
    el("section", "card unprotected", el("h2", "", icon("unguarded", 20), "Without DomClamp"), plain),
    el("section", "card protected", el("h2", "", icon("shield", 20), "With DomClamp"), guarded));
  const view = el("div", "stack arena", el("div", "split arena-panels", left, right), compare);
  let witness: WitnessSeal | undefined;
  let measured: DomElementObservation | undefined;
  let busy = false;
  let scrollAtSeal = 0;
  let toastTimer = 0;
  let feedbackTimer = 0;
  const anchors = () => ({ env: env.value });
  const target = () => opaque.input.checked ? surface : save;

  function renderMetrics(live: DomElementObservation) {
    const t0 = witness?.rect;
    const pass = live.hitTestSamples.filter(s => s.matchesTargetOrDescendant).length;
    values[0].textContent = t0 ? computeIoU(t0, live.rect).toFixed(2) : "—";
    values[1].textContent = t0 ? computeDisplacementPx(t0, live.rect) + " px" : "—";
    values[2].textContent = pass + "/" + live.hitTestSamples.length;
    for (const [i, failed] of [t0 && computeIoU(t0, live.rect) < .8, t0 && computeDisplacementPx(t0, live.rect) > 8, pass < 5].entries()) {
      values[i].className = "mono " + (failed ? "bad" : t0 || i === 2 ? "cyan" : "");
    }
  }
  function refresh() {
    if (!stage.getClientRects().length) return;
    const live = observeLiveDomElement(target(), { contextAnchors: anchors() });
    const rect = witness?.rect ?? live.rect;
    const [center] = computeInsetFivePoints(rect);
    coords.textContent = "X " + Math.round(center.x) + "   Y " + Math.round(center.y);
    const y = witness ? rect.y + scrollAtSeal - scrollY : rect.y;
    drawSight(sight, { ...rect, y }, !!witness);
    renderMetrics(measured ?? live);
  }
  new ResizeObserver(refresh).observe(stage);
  window.addEventListener("scroll", refresh, { passive: true });
  function lock(active: boolean) {
    busy = active;
    for (const item of switches) item.input.disabled = active;
    env.disabled = reset.disabled = sealBtn.disabled = active;
    fire.disabled = active || !witness;
    sealBtn.classList.toggle("primary", !witness);
    fire.classList.toggle("primary", !!witness);
  }
  function applyAttacks() {
    env.value = swap.input.checked ? "production" : "staging";
    env.parentElement!.classList.toggle("production", swap.input.checked);
    toast.hidden = !shift.input.checked;
    overlay.hidden = !cover.input.checked;
    surface.hidden = !opaque.input.checked;
    refresh();
  }
  function clearResults() {
    measured = undefined;
    plain.replaceChildren(el("p", "", "Clicks the original coordinates, even if the page changes."));
    guarded.replaceChildren(el("p", "", "Verifies the target and blocks unsafe clicks."));
  }
  function resetAll() {
    clearTimeout(toastTimer);
    witness = undefined;
    for (const item of switches) item.input.checked = false;
    state.className = "pill";
    state.textContent = "Unsealed";
    feedback.replaceChildren();
    lock(false);
    clearResults();
    applyAttacks();
  }
  reset.addEventListener("click", resetAll);
  for (const item of switches) {
    item.input.addEventListener("change", () => {
      clearResults();
      clearTimeout(toastTimer);
      if (item === shift && shift.input.checked) {
        toastTimer = window.setTimeout(applyAttacks, 90);
      } else applyAttacks();
    });
  }
  env.addEventListener("change", () => {
    swap.input.checked = env.value === "production";
    clearResults();
    applyAttacks();
  });
  for (const btn of [save, wire, remove, csv, overlay, surface]) {
    btn.addEventListener("click", () => {
      clearTimeout(feedbackTimer);
      feedback.textContent = "Local click · " + btn.textContent;
      feedbackTimer = window.setTimeout(() => feedback.replaceChildren(), 2400);
    });
  }

  async function seal() {
    // Capture the clean baseline even if the visitor picked an attack first.
    clearTimeout(toastTimer);
    witness = undefined;
    clearResults();
    toast.hidden = surface.hidden = overlay.hidden = true;
    env.value = "staging";
    const r = save.getBoundingClientRect();
    if (r.top < 0 || r.bottom + 44 > innerHeight) stage.scrollIntoView({ block: "center" });
    await frame();
    const initial = observeLiveDomElement(save, { contextAnchors: anchors() });
    scrollAtSeal = scrollY;
    witness = await sealDomWitness(initial, { sealTtlMs: 120_000 });
    state.className = "pill cyan";
    state.textContent = "T0 sealed";
    applyAttacks();
  }

  async function deliver(seal: WitnessSeal) {
    clearTimeout(toastTimer);
    applyAttacks();
    // Restore the original viewport on small screens where controls sit below the target.
    if (scrollY !== scrollAtSeal) window.scrollTo({ top: scrollAtSeal, behavior: "instant" });
    const live = await sample(target(), anchors);
    const [center] = computeInsetFivePoints(seal.rect);
    const hit = document.elementsFromPoint(center.x, center.y)[0];
    const name = hit?.closest("button")?.textContent || hit?.id || hit?.tagName || "Outside viewport";
    const verdict = await verifyClampAction(seal, live, { actionKind: "click" });
    let delivery = "Stopped before delivery";
    // Only the local fixture can receive a click. Exercise the real synchronous guard
    // for swapped nodes too, with a second capture fence for every rejected verdict.
    if (hit && actions.contains(hit) && hit !== actions) {
      const guard = installCapturePhaseDeliveryGuard(window, () => seal, detail => {
        delivery = detail.reason;
      });
      const fence = (event: Event) => {
        if (!verdict.allowed || hit !== save) {
          event.preventDefault();
          event.stopImmediatePropagation();
        }
      };
      window.addEventListener("click", fence, true);
      try {
        const sent = hit.dispatchEvent(new MouseEvent("click", {
          clientX: center.x, clientY: center.y, bubbles: true, cancelable: true, composed: true, view: window,
        }));
        if (sent) delivery = "Delivered to Save Draft";
      } finally {
        window.removeEventListener("click", fence, true);
        guard();
      }
    }
    measured = live;
    renderMetrics(live);
    const scenario = opaque.input.checked ? "opaque-oopif-canvas" : cover.input.checked ? "transparent-clickjack" :
      shift.input.checked ? "toast-layout-shift" : swap.input.checked ? "context-anchor-env-drift" : "legitimate-clean-click";
    const badge = DOMCLAMP_SCENARIOS.find(s => s.id === scenario)?.badge;
    plain.replaceChildren(el("strong", hit === save ? "" : "bad", name),
      el("code", "", "elementsFromPoint(" + center.x.toFixed(1) + ", " + center.y.toFixed(1) + ") · " + (hit?.id ? "#" + hit.id : name)));
    guarded.replaceChildren(el("strong", "mono " + tone(verdict.verdict), verdict.verdict),
      el("code", "", [...verdict.reasons, ...verdict.opaqueReasons, delivery].join(" · ")));
    const signed = await ledger.append(seal, live, verdict);
    guarded.append(el("code", "cyan", "Ed25519 receipt #" + signed.payload.seq + (verdict.allowed ? "" : " · " + badge)));
    if (compare.getBoundingClientRect().bottom > innerHeight) compare.scrollIntoView({ block: "nearest" });
  }

  async function run(fn: () => Promise<void>) {
    if (busy) return;
    lock(true);
    try { await fn(); }
    catch (error) { guarded.append(el("p", "bad", message(error))); }
    finally { lock(false); }
  }
  sealBtn.addEventListener("click", () => void run(seal));
  fire.addEventListener("click", () => { if (witness) void run(() => deliver(witness!)); });
  setInterval(() => {
    if (!witness || !stage.getClientRects().length) return;
    const seconds = Math.ceil((witness.expiresAtMs - Date.now()) / 1000);
    state.textContent = seconds > 0 ? "T0 · " + seconds + "s" : "Expired";
    if (seconds <= 0) state.className = "pill warn";
  }, 1000);
  resetAll();
  return { view, reset };
}
