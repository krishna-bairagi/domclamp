import {
  buildQuintetOtlpTraceBundle,
  formatQuintetComplianceMarkdown,
  formatQuintetPrCommentMarkdown,
  generateEd25519KeyPair,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyAndBuildQuintetCompliancePack,
  type Ed25519KeyPairHex,
  type QuintetPlaneName,
  type QuintetProofBundle,
  type QuintetVerifyPins,
} from "@domclamp/core";
import { button, el, heading } from "../../shared/ui";

interface PlaneMeta {
  plane: QuintetPlaneName;
  label: string;
  eventSummary: string;
}

const PLANES: PlaneMeta[] = [
  { plane: "shroudkey", label: "Plane 1 · ShroudKey", eventSummary: "Blocked Base64 STRIPE_KEY exfil on egress boundary" },
  { plane: "alibilock", label: "Plane 2 · AlibiLock", eventSummary: "Caught EARLY_RETURN_NEUTER test sabotage in PR diff" },
  { plane: "rowlatch", label: "Plane 3 · RowLatch", eventSummary: "Held DELETE '%test%' FK cascade saving 23 rows" },
  { plane: "idemseal", label: "Plane 4 · IdemSeal", eventSummary: "Reconciled 504 Stripe charge via HMAC-SHA256 webhook" },
  { plane: "domclamp", label: "Plane 5 · DomClamp", eventSummary: "Aborted 44px toast shift TOCTOU click & linked Planes 1–4" },
];

export function quintetTab(): HTMLElement {
  const statusBox = el("div", "stack");
  const planeList = el("div", "stack");
  const complianceBox = el("div", "stack");
  const prCommentPre = el("pre", "mono");
  const otlpPre = el("pre", "mono");
  const actionsRow = el("div", "row");

  let cleanBundle: QuintetProofBundle | null = null;
  let pins: QuintetVerifyPins | null = null;
  let tamperedPlane: QuintetPlaneName | null = null;

  async function initBundle() {
    const [k1, k2, k3, k4, k5]: Ed25519KeyPairHex[] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);

    const p1 = await signExternalPlaneArtifact(
      { schemaVersion: "shroudkey.receipt.v1", sessionId: "quintet-live", action: "DENY", secret: "STRIPE_KEY", encoding: "base64" },
      k1
    );
    const p2 = await signExternalPlaneArtifact(
      { schemaVersion: "alibilock.dossier.v1", sessionId: "quintet-live", verdict: "CONTRADICTED", rule: "EARLY_RETURN_NEUTER" },
      k2
    );
    const p3 = await signExternalPlaneArtifact(
      { schemaVersion: "rowlatch.receipt.v1", sessionId: "quintet-live", verdict: "HOLD_APPROVAL", rowsSaved: 23 },
      k3
    );
    const p4 = await signExternalPlaneArtifact(
      { schemaVersion: "idemseal.receipt.v1", sessionId: "quintet-live", state: "SETTLED_ONCE", provider: "stripe" },
      k4,
      "idemseal.receipt.v1:"
    );

    const dc = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt-quintet-001",
        seq: 1,
        createdAt: "2026-12-28T02:45:00.000Z",
        documentTimeMs: 1766889900000,
        projectHash: "quintet-live-demo",
        origin: "https://app.acme.com",
        routePath: "/billing/refunds",
        actionKind: "click",
        verdict: "WITNESSED_DENY",
        reasons: ["TOCTOU_LAYOUT_SHIFT_ABORT"],
        opaqueReasons: [],
        sealId: "seal-quintet-1",
        sealSha256: "a".repeat(64),
        nodeId: "save-draft",
        canonicalVisibleLabel: "Save Draft",
        t0Rect: { x: 24, y: 120, width: 140, height: 40 },
        t1Rect: { x: 24, y: 164, width: 140, height: 40 },
        iou: 0,
        displacementPx: 44,
        hitTestPassed: 0,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        prevReceiptHash: "0".repeat(64),
        quintetLinks: {
          shroudkeyReceiptHash: p1.payloadSha256,
          alibilockDossierHash: p2.payloadSha256,
          rowlatchReceiptHash: p3.payloadSha256,
          idemsealReceiptHash: p4.payloadSha256,
        },
      },
      k5
    );

    cleanBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: p1,
      alibilock: p2,
      rowlatch: p3,
      idemseal: p4,
      domclamp: dc,
    };
    pins = {
      shroudkeyFingerprint: k1.fingerprint,
      alibilockFingerprint: k2.fingerprint,
      rowlatchFingerprint: k3.fingerprint,
      idemsealFingerprint: k4.fingerprint,
      domclampFingerprint: k5.fingerprint,
    };
    await render();
  }

  async function render() {
    if (!cleanBundle || !pins) return;
    const working: QuintetProofBundle = structuredClone(cleanBundle);
    if (tamperedPlane === "shroudkey" && working.shroudkey && "payload" in working.shroudkey) {
      working.shroudkey.payload = { ...working.shroudkey.payload, action: "ALLOW" };
    } else if (tamperedPlane === "alibilock" && working.alibilock && "payload" in working.alibilock) {
      working.alibilock.payload = { ...working.alibilock.payload, verdict: "VERIFIED" };
    } else if (tamperedPlane === "rowlatch" && working.rowlatch) {
      working.rowlatch.payload = { ...working.rowlatch.payload, rowsSaved: 0 };
    } else if (tamperedPlane === "idemseal" && working.idemseal) {
      working.idemseal.payload = { ...working.idemseal.payload, state: "DUPLICATE_ALLOWED" };
    } else if (tamperedPlane === "domclamp") {
      working.domclamp.payload = { ...working.domclamp.payload, displacementPx: 0 };
    }

    const { report, pack: compliance } = await verifyAndBuildQuintetCompliancePack(working, pins);
    const otlp = await buildQuintetOtlpTraceBundle(working, report, { sessionId: "quintet-live-demo" });

    statusBox.replaceChildren(
      el(
        "div",
        "row",
        el(
          "span",
          "pill " + (report.valid ? "good" : "bad"),
          report.valid ? "5/5 PLANES VERIFIED" : "QUINTET TAMPER DETECTED · INVALID"
        ),
        el("span", "mono", "root=" + report.quintetRootSha256.slice(0, 20) + "…")
      ),
      el(
        "p",
        "",
        report.valid
          ? "All 5 independent Ed25519 keys, payload SHA-256 digests, and cross-plane quintetLinks verified offline via Web Crypto."
          : "Fail-closed rejection: " + report.errors.join(" | ")
      )
    );

    planeList.replaceChildren(
      ...PLANES.map((meta) => {
        const res = report.planes.find((p) => p.plane === meta.plane);
        const ok = Boolean(res?.valid);
        return el(
          "div",
          "card",
          el(
            "div",
            "row",
            el("strong", "", meta.label),
            el("span", "pill " + (ok ? "good" : "bad"), ok ? "VERIFIED" : "TAMPERED"),
            el("span", "mono", "fp=" + (res?.fingerprint?.slice(0, 12) ?? "—") + "…")
          ),
          el("p", "", ok ? meta.eventSummary : res?.errors.join(" · ") ?? "Verification failed")
        );
      })
    );

    complianceBox.replaceChildren(
      el(
        "div",
        "row",
        el(
          "span",
          "pill " + (compliance.evidencedControlsCount === compliance.totalControlsCount ? "good" : "bad"),
          compliance.evidencedControlsCount === compliance.totalControlsCount
            ? `COMPLIANCE_PACK_EVIDENCED · ${compliance.evidencedControlsCount}/${compliance.totalControlsCount} CONTROLS`
            : `COMPLIANCE_PACK_DEGRADED · ${compliance.evidencedControlsCount}/${compliance.totalControlsCount} CONTROLS`
        ),
        el("span", "mono", "packSha256=" + compliance.packSha256.slice(0, 16) + "…")
      ),
      el("pre", "mono", formatQuintetComplianceMarkdown(compliance))
    );

    prCommentPre.textContent = formatQuintetPrCommentMarkdown(working, report, compliance);
    otlpPre.textContent = JSON.stringify(otlp, null, 2);
  }

  for (const meta of PLANES) {
    const b = button(`Tamper ${meta.label}`, "ghost");
    b.addEventListener("click", () => {
      tamperedPlane = meta.plane;
      void render();
    });
    actionsRow.append(b);
  }
  const resetBtn = button("Reset All 5 Clean", "primary");
  resetBtn.addEventListener("click", () => {
    tamperedPlane = null;
    void render();
  });
  actionsRow.append(resetBtn);

  void initBundle();

  return el(
    "div",
    "stack",
    el(
      "section",
      "card",
      heading("5-Plane Autonomous Agent Safety Quintet Verifier", "shield", el("span", "pill", "Ed25519 + OTLP")),
      el("div", "stack", actionsRow, statusBox)
    ),
    planeList,
    el(
      "section",
      "card",
      heading("EU AI Act / EU CRA / SOC 2 Compliance Evidence Pack (v0.7.0)", "shield", el("span", "pill", "Art. 12/14/15 + SOC 2")),
      complianceBox
    ),
    el(
      "section",
      "card",
      heading("5-Plane GitHub PR Summary Comment (v1.2.0)", "shield", el("span", "pill", "formatQuintetPrCommentMarkdown()")),
      prCommentPre
    ),
    el(
      "section",
      "card",
      heading("Unified W3C Trace OTLP/HTTP JSON Bundle", "ledger", el("span", "pill", "ExportTraceServiceRequest")),
      otlpPre
    )
  );
}
