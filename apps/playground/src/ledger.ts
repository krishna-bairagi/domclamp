import {
  auditHtmlDocument, buildSarifReport, generateEd25519KeyPair, sha256Hex, signUiActionReceipt,
  verifyUiActionReceipt, verifyUiReceiptChain, type ClampEvaluationResult, type DomElementObservation,
  type SignedUiActionReceipt, type WitnessSeal,
} from "@domclamp/core";
import { button, downloadJson, editor, el, findingsList, heading, jsonDetails, message, receiptRow, short, status } from "../../shared/ui";

export function ledger() {
  const count = el("span", "count", "0");
  const list = el("div", "timeline");
  const check = button("Verify chain", "small", "shield");
  const result = status("result");
  const receipts: SignedUiActionReceipt[] = [];
  const changed = new Set<number>();
  const keyInfo = el("p", "mono");
  const keys = generateEd25519KeyPair().then(key => {
    keyInfo.textContent = "Ed25519 · " + short(key.fingerprint) + " · In memory";
    return key;
  }).catch(() => {
    keyInfo.textContent = "Ed25519 unavailable. Use a browser with Web Crypto on HTTPS or localhost.";
    return null;
  });

  // Keep the signed originals intact. Flip one ASCII byte in each selected test copy.
  function testCopy(receipt: SignedUiActionReceipt) {
    if (!changed.has(receipt.payload.seq)) return receipt;
    const copy = structuredClone(receipt);
    copy.payload.receiptId = "x" + copy.payload.receiptId.slice(1);
    return copy;
  }

  let revision = 0;
  async function verify(one?: SignedUiActionReceipt) {
    const run = ++revision;
    result.textContent = "Verifying…";
    result.className = "result";
    try {
      const key = await keys;
      if (!key) throw new Error(keyInfo.textContent!);
      const pin = { pinnedFingerprint: key.fingerprint };
      const res = one ? await verifyUiActionReceipt(one, pin) : await verifyUiReceiptChain(receipts.map(testCopy), pin);
      if (run !== revision) return;
      result.classList.add(res.valid ? "good" : "bad");
      result.textContent = (one ? "Receipt #" + one.payload.seq : "Chain (" + receipts.length + ")") +
        (res.valid ? " · Verified" : " · Invalid\n" + res.errors.join("\n"));
    } catch (error) {
      if (run === revision) result.textContent = message(error);
    }
  }
  check.addEventListener("click", () => void verify());

  function render() {
    revision++;
    result.replaceChildren();
    count.textContent = String(receipts.length);
    check.disabled = receipts.length === 0;
    list.replaceChildren(...receipts.slice().reverse().map(original => {
      const receipt = testCopy(original);
      const id = receipt.payload.seq;
      const test = button("Verify receipt", "small", "check");
      test.addEventListener("click", () => void verify(receipt));
      const tamper = button(changed.has(id) ? "Restore byte" : "Tamper 1 byte", "small " + (changed.has(id) ? "warn" : ""), "edit");
      tamper.addEventListener("click", () => {
        if (changed.has(id)) changed.delete(id);
        else changed.add(id);
        render();
      });
      return receiptRow(receipt, el("div", "row", test, tamper),
        jsonDetails(changed.has(id) ? "Modified JSON · receiptId byte 1 changed" : "Signed receipt JSON", receipt));
    }));
    if (!receipts.length) list.append(el("p", "empty", "Fire an agent click in the arena or verify a wire in the Approval Lab to start the chain."));
  }
  render();

  let tail = Promise.resolve();
  function append(seal: WitnessSeal, live: DomElementObservation, verdict: ClampEvaluationResult) {
    const write = tail.then(async () => {
      const key = await keys;
      if (!key) throw new Error(keyInfo.textContent!);
      const receipt = await signUiActionReceipt({
        schemaVersion: "domclamp.receipt.v1", receiptId: "receipt_" + crypto.randomUUID(),
        seq: receipts.length + 1, createdAt: new Date().toISOString(), documentTimeMs: live.observedAtMs,
        projectHash: await sha256Hex(location.origin), origin: live.origin, routePath: live.routePath,
        actionKind: verdict.actionKind, verdict: verdict.verdict, reasons: verdict.reasons, opaqueReasons: verdict.opaqueReasons,
        sealId: seal.sealId, sealSha256: seal.sealSha256, nodeId: live.nodeId, canonicalVisibleLabel: live.visibleText,
        t0Rect: seal.rect, t1Rect: live.rect, iou: verdict.iou, displacementPx: verdict.displacementPx,
        hitTestPassed: verdict.hitTestPassed, hitTestTotal: verdict.hitTestTotal,
        domSubtreeSha256: live.domSubtreeSha256 ?? null, screenshotCropSha256: live.screenshotCropSha256 ?? null,
        quarantinedNodesHash: null, prevReceiptHash: receipts.at(-1)?.payloadSha256 ?? "GENESIS",
      }, key);
      receipts.push(receipt);
      render();
      return receipt;
    });
    tail = write.then(() => {}, () => {});
    return write;
  }

  const source = editor();
  const cards = el("div", "audit-cards");
  const sarif = button("SARIF", "small", "download");
  function audit() {
    const findings = auditHtmlDocument(source.value, "input.html");
    cards.replaceChildren(el("p", "eyebrow", findings.length + " findings"), findingsList(findings));
  }
  source.addEventListener("input", audit);
  sarif.addEventListener("click", () => {
    downloadJson("domclamp.sarif", buildSarifReport("input.html", auditHtmlDocument(source.value, "input.html")));
  });
  audit();
  const view = el("div", "split",
    el("section", "card", heading("Action receipt chain", "chain", check), el("div", "pad stack", keyInfo, result, list)),
    el("section", "card", heading("Static HTML auditor", "code", sarif), el("div", "pad stack",
      el("p", "", "Edit the source to scan it locally. The HTML stays plain text."), source, cards)));
  return { view, append, count, keyInfo };
}

export type Ledger = ReturnType<typeof ledger>;
