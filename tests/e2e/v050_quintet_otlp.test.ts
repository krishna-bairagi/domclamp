import { describe, expect, test } from "bun:test";
import {
  buildQuintetOtlpTraceBundle,
  generateEd25519KeyPair,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyQuintetProofBundle,
  type QuintetProofBundle,
} from "@domclamp/core";

describe("DomClamp v0.5.0 — Unified 5-Plane Quintet OTLP Trace Exporter", () => {
  test("exports W3C trace-correlated OTLP/HTTP JSON spans across all 5 verified planes and flags tamper with ERROR status", async () => {
    const [k1, k2, k3, k4, k5] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);

    const p1 = await signExternalPlaneArtifact({ plane: "shroudkey", verdict: "DENY" }, k1);
    const p2 = await signExternalPlaneArtifact({ plane: "alibilock", verdict: "CONTRADICTED" }, k2);
    const p3 = await signExternalPlaneArtifact({ plane: "rowlatch", verdict: "HOLD_APPROVAL" }, k3);
    const p4 = await signExternalPlaneArtifact(
      { schemaVersion: "idemseal.receipt.v1", state: "SETTLED_ONCE" },
      k4,
      "idemseal.receipt.v1:"
    );
    const dc = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt-q-otlp",
        seq: 1,
        createdAt: "2026-12-28T02:45:00.000Z",
        documentTimeMs: 1766889900000,
        projectHash: "quintet-e2e",
        origin: "https://app.acme.com",
        routePath: "/admin",
        actionKind: "click",
        verdict: "WITNESSED_DENY",
        reasons: ["TOCTOU_LAYOUT_SHIFT_ABORT"],
        opaqueReasons: [],
        sealId: "seal-q-1",
        sealSha256: "b".repeat(64),
        nodeId: "btn-save",
        canonicalVisibleLabel: "Save",
        t0Rect: { x: 0, y: 0, width: 100, height: 40 },
        t1Rect: { x: 0, y: 44, width: 100, height: 40 },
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

    const bundle: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: p1,
      alibilock: p2,
      rowlatch: p3,
      idemseal: p4,
      domclamp: dc,
    };
    const pins = {
      shroudkeyFingerprint: k1.fingerprint,
      alibilockFingerprint: k2.fingerprint,
      rowlatchFingerprint: k3.fingerprint,
      idemsealFingerprint: k4.fingerprint,
      domclampFingerprint: k5.fingerprint,
    };

    const report = await verifyQuintetProofBundle(bundle, pins);
    expect(report.valid).toBe(true);
    expect(report.verifiedPlanesCount).toBe(5);

    const otlp = await buildQuintetOtlpTraceBundle(bundle, report, { sessionId: "quintet-e2e" });
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(6); // 1 root + 5 planes
    const traceId = spans[0]!.traceId;
    expect(traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(spans.every((s) => s.traceId === traceId)).toBe(true);
    expect(spans.every((s) => s.status.code === 1)).toBe(true);

    // Tamper 1 byte in RowLatch plane -> root & rowlatch span flip to ERROR (code 2)
    const tampered: QuintetProofBundle = structuredClone(bundle);
    tampered.rowlatch!.payload = { plane: "rowlatch", verdict: "ALLOW" };
    const badReport = await verifyQuintetProofBundle(tampered, pins);
    expect(badReport.valid).toBe(false);
    const badOtlp = await buildQuintetOtlpTraceBundle(tampered, badReport, { sessionId: "quintet-e2e" });
    const badSpans = badOtlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(badSpans[0]!.status.code).toBe(2);
    const rowlatchSpan = badSpans.find((s) => s.name === "quintet.plane.rowlatch");
    expect(rowlatchSpan?.status.code).toBe(2);
  });
});
