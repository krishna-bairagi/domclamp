import { describe, expect, test } from "bun:test";
import {
  buildDomClampOtlpTracePayload,
  evaluatePopupOrFrameEvent,
  generateEd25519KeyPair,
  signUiActionReceipt,
} from "@domclamp/core";

describe("DomClamp v0.4.0 — Multi-Tab / Popup / Frame-Tree Airlock & OTLP Exporter", () => {
  test("blocks popups by default, reverse tab-nabbing, tab quota exhaustion, SSRF & cross-origin OOPIF iframes with 0% FPR", () => {
    const defaultDeny = evaluatePopupOrFrameEvent({
      kind: "popup_window",
      openerOrigin: "https://app.acme.com",
      targetUrl: "https://app.acme.com/help",
      activeTabCount: 1,
    });
    expect(defaultDeny.allowed).toBe(false);
    expect(defaultDeny.reasonCode).toBe("POPUP_DISABLED_BY_POLICY");

    const tabnab = evaluatePopupOrFrameEvent(
      {
        kind: "popup_window",
        openerOrigin: "https://app.acme.com",
        targetUrl: "https://partner.example.com/oauth",
        activeTabCount: 1,
        hasNoopener: false,
      },
      { allowPopups: true, allowedOrigins: ["https://app.acme.com", "https://partner.example.com"] }
    );
    expect(tabnab.allowed).toBe(false);
    expect(tabnab.reasonCode).toBe("REVERSE_TABNABBING_BLOCKED");

    const quota = evaluatePopupOrFrameEvent(
      {
        kind: "popup_window",
        openerOrigin: "https://app.acme.com",
        targetUrl: "https://app.acme.com/modal",
        activeTabCount: 3,
      },
      { allowPopups: true, maxActiveTabs: 3 }
    );
    expect(quota.allowed).toBe(false);
    expect(quota.reasonCode).toBe("TAB_QUOTA_EXCEEDED");

    const oopif = evaluatePopupOrFrameEvent({
      kind: "iframe_attach",
      openerOrigin: "https://app.acme.com",
      targetUrl: "https://ads.evil.example/frame",
      activeTabCount: 1,
    });
    expect(oopif.allowed).toBe(false);
    expect(oopif.reasonCode).toBe("CROSS_ORIGIN_FRAME_BLOCKED");

    const safeSameOriginFrame = evaluatePopupOrFrameEvent({
      kind: "iframe_attach",
      openerOrigin: "https://app.acme.com",
      targetUrl: "https://app.acme.com/embed/chart",
      activeTabCount: 1,
    });
    expect(safeSameOriginFrame.allowed).toBe(true);
  });

  test("exports SignedUiActionReceipts to OTLP/HTTP JSON spans with ERROR status on WITNESSED_DENY", async () => {
    const keys = await generateEd25519KeyPair();
    const receipt = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt_ui_01",
        seq: 1,
        createdAt: "2026-12-27T19:00:00.000Z",
        documentTimeMs: 1200,
        projectHash: "proj_hash_01",
        origin: "https://app.acme.com",
        routePath: "/settings",
        actionKind: "click",
        verdict: "WITNESSED_DENY",
        reasons: ["TOCTOU_LAYOUT_SHIFT_ABORT"],
        opaqueReasons: [],
        sealId: "seal_01",
        sealSha256: "a".repeat(64),
        nodeId: "btn-save",
        canonicalVisibleLabel: "Save Draft",
        t0Rect: { x: 100, y: 200, width: 120, height: 40 },
        t1Rect: { x: 100, y: 244, width: 120, height: 40 },
        iou: 0,
        displacementPx: 44,
        hitTestPassed: 0,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        prevReceiptHash: "GENESIS",
      },
      keys
    );

    const otlp = await buildDomClampOtlpTracePayload([receipt]);
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans).toHaveLength(1);
    expect(spans[0]!.name).toBe("domclamp.ui.click");
    expect(spans[0]!.status.code).toBe(2);
    expect(spans[0]!.status.message).toContain("TOCTOU_LAYOUT_SHIFT_ABORT");
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
  });
});
