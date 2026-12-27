import {
  canonicalJson, generateEd25519KeyPair, sealDomWitness, sha256Hex, signWysiwysUiApproval,
  verifyClampAction, verifyWysiwysUiApproval, type SignedWysiwysUiApproval, type WitnessSeal,
} from "@domclamp/core";
import { button, el, heading, icon, jsonDetails, message, sample, short, status, toggle, tone } from "../../shared/ui";
import type { Ledger } from "./ledger";

export function approvalLab(ledger: Ledger) {
  const original = "Approve $84,000 Wire";
  const wire = button(original, "wire", "bank");
  wire.id = "wire-submit";
  wire.type = "submit";
  const payee = el("input");
  payee.name = "beneficiary";
  payee.readOnly = true;
  const amount = el("input");
  amount.type = "hidden";
  amount.name = "amountUSD";
  amount.value = "84000";
  const destination = el("code", "muted");
  const form = el("form", "stack transfer", el("label", "stack", "Beneficiary", payee), amount, destination, wire);
  form.addEventListener("submit", event => event.preventDefault());
  const sign = button("Seal & sign approval", "primary", "key");
  const verify = button("Verify action", "", "shield");
  const info = status("stack");
  const verdict = status("result");
  const label = toggle("Mutate button label", "edit", "$840,000", "Mutate Button Label to Approve $840,000 Wire");
  const payload = toggle("Drift form payload hash", "code", "SHA-256", "Drift Form Payload Hash");
  const origin = toggle("Cross-origin tab swap", "swap", "_blank", "Cross-Origin Tab Swap");
  const replay = toggle("Replay used nonce", "reset", "1 use", "Replay Used Single-Use Nonce");
  const attacks = [label, payload, origin, replay];
  const context = () => ({ target: form.target });
  const digest = () => sha256Hex(canonicalJson(Object.fromEntries(new FormData(form))));
  const consumed = new Set<string>();
  let signed: { seal: WitnessSeal; approval: SignedWysiwysUiApproval; pin: string; scroll: number } | undefined;

  function mutate() {
    wire.replaceChildren(icon("bank"), label.input.checked ? "Approve $840,000 Wire" : original);
    payee.value = payload.input.checked ? "Unlisted account · 8381" : "Acme Operations · 4162";
    // Change the browser's actual new-tab submission destination. Never submit the form.
    form.target = origin.input.checked ? "_blank" : "_self";
    form.action = origin.input.checked ? "https://payments.invalid/wire" : new URL("/wire", location.origin).href;
    destination.textContent = "POST " + form.action + " · " + form.target;
    verdict.replaceChildren();
  }
  form.method = "post";
  attacks.forEach(a => a.input.addEventListener("change", mutate));
  mutate();

  function lock(active: boolean) {
    sign.disabled = active;
    verify.disabled = wire.disabled = active || !signed;
    for (const a of attacks) a.input.disabled = active || !signed;
  }
  lock(false);

  async function createApproval() {
    signed = undefined;
    lock(true);
    for (const a of attacks) a.input.checked = false;
    mutate();
    info.replaceChildren();
    try {
      const key = await generateEd25519KeyPair();
      if (wire.getBoundingClientRect().bottom > innerHeight || wire.getBoundingClientRect().top < 0) {
        form.scrollIntoView({ block: "center" });
      }
      const observation = await sample(wire, context);
      const scroll = scrollY;
      const seal = await sealDomWitness(observation, { sealTtlMs: 300_000 });
      const hash = await digest();
      const approval = await signWysiwysUiApproval({
        schemaVersion: "domclamp.approval.v1", approvalId: crypto.randomUUID(), sealId: seal.sealId,
        sealSha256: seal.sealSha256, origin: seal.origin, actionKind: "submit",
        canonicalVisibleLabel: seal.canonicalVisibleLabel, domPath: seal.domPath, formPayloadSha256: hash,
        approver: "playground-operator", nonce: crypto.randomUUID(), maxUses: 1,
        issuedAt: new Date(seal.sealedAtMs).toISOString(), expiresAt: new Date(seal.expiresAtMs).toISOString(),
        humanSummary: original + " to " + payee.value,
      }, key);
      const verified = await verifyWysiwysUiApproval(approval, {
        expectedSealId: seal.sealId, expectedSealSha256: seal.sealSha256, expectedOrigin: seal.origin,
        expectedActionKind: "submit", expectedVisibleLabel: seal.canonicalVisibleLabel, expectedDomPath: seal.domPath,
        expectedFormPayloadSha256: hash, pinnedApproverFingerprint: key.fingerprint,
      });
      if (!verified.valid) throw new Error(verified.errors.join("\n"));
      signed = { seal, approval, pin: key.fingerprint, scroll };
      info.replaceChildren(el("code", "good", "Ed25519 verified · " + short(key.fingerprint)),
        jsonDetails("Signed approval JSON", approval));
    } catch (error) { info.textContent = message(error); }
    finally { lock(false); }
  }

  async function check() {
    if (!signed || verify.disabled) return;
    const { approval, seal, pin, scroll } = signed;
    lock(true);
    verdict.className = "result";
    verdict.replaceChildren();
    try {
      window.scrollTo({ top: scroll, behavior: "instant" });
      const number = replay.input.checked && !consumed.has(approval.payload.nonce) ? 2 : 1;
      const lines: string[] = [];
      for (let i = 0; i < number; i++) {
        const live = await sample(wire, context);
        const hash = await digest();
        const result = await verifyClampAction(seal, live, {
          actionKind: "submit", approvalToken: approval, pinnedApproverFingerprint: pin,
          formPayloadSha256: hash, isNonceUsed: nonce => consumed.has(nonce),
        });
        if (result.allowed) consumed.add(approval.payload.nonce);
        const receipt = await ledger.append(seal, live, result);
        lines.push("#" + receipt.payload.seq + " · " + result.verdict + "\n" +
          (result.allowed ? "Single-use nonce consumed." : result.reasons.join(" · ")));
        verdict.className = "result " + tone(result.verdict);
        verdict.textContent = lines.join("\n") + "\nForm SHA-256 " + short(hash);
        if (!result.allowed) break;
      }
    } catch (error) { verdict.textContent = message(error); }
    finally { lock(false); }
  }
  sign.addEventListener("click", () => void createApproval());
  verify.addEventListener("click", () => void check());
  form.addEventListener("submit", () => void check());
  return el("div", "split",
    el("section", "card", heading("Wire approval", "bank", el("span", "pill", "Local only")),
      el("div", "pad stack", form, sign, info,
        el("p", "", "Each signature uses a new browser key and a five-minute seal. The form never submits a payment."),
        el("code", "cyan", "domclamp.approval.v1:"))),
    el("section", "card", heading("Tamper tests", "controls"), el("div", "pad stack",
      el("div", "", ...attacks.map(a => a.row)), verify, verdict,
      el("p", "", "Tab swap changes the form’s new-tab destination. Replay uses the approval once if it is still fresh, then tries it again. Sign again for a fresh nonce."))));
}
