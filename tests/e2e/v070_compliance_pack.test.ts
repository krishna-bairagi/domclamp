import { describe, expect, test } from "bun:test";
import {
  buildQuintetCompliancePack,
  formatQuintetComplianceMarkdown,
  generateEd25519KeyPair,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyQuintetProofBundle,
  type QuintetProofBundle,
} from "../../packages/core/src/index.ts";

describe("DomClamp v0.7.0 — Deterministic EU AI Act / EU CRA / SOC 2 Compliance Evidence Pack", () => {
  test("evidences all 7 technical controls on a clean verified 5-plane bundle and fails affected controls on 1-byte tamper", async () => {
    const [k1, k2, k3, k4, k5] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);
    const sk = await signExternalPlaneArtifact({ plane: "shroudkey", decision: "ALLOW" }, k1);
    const al = await signExternalPlaneArtifact({ plane: "alibilock", verdict: "VERIFIED" }, k2);
    const rl = await signExternalPlaneArtifact({ plane: "rowlatch", verdict: "ALLOW" }, k3);
    const is = await signExternalPlaneArtifact({ schemaVersion: "idemseal.receipt.v1", state: "CONFIRMED" }, k4, "idemseal.receipt.v1:");
    const dc = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt_comp_1",
        seq: 1,
        prevReceiptHash: "0".repeat(64),
        projectHash: "proj_comp",
        createdAt: "2026-12-28T04:20:00.000Z",
        documentTimeMs: 1766895600000,
        origin: "https://app.acme.com",
        routePath: "/billing",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_1",
        sealSha256: "a".repeat(64),
        nodeId: "btn-1",
        canonicalVisibleLabel: "Confirm",
        t0Rect: { x: 0, y: 0, width: 100, height: 40 },
        t1Rect: { x: 0, y: 0, width: 100, height: 40 },
        iou: 1,
        displacementPx: 0,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        quintetLinks: {
          shroudkeyReceiptHash: sk.payloadSha256,
          alibilockDossierHash: al.payloadSha256,
          rowlatchReceiptHash: rl.payloadSha256,
          idemsealReceiptHash: is.payloadSha256,
        },
      },
      k5
    );

    const bundle: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: sk,
      alibilock: al,
      rowlatch: rl,
      idemseal: is,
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
    const pack = await buildQuintetCompliancePack(bundle, report);
    expect(pack.bundleValid).toBe(true);
    expect(pack.verifiedPlanesCount).toBe(5);
    expect(pack.evidencedControlsCount).toBe(7);
    expect(pack.totalControlsCount).toBe(7);
    expect(pack.packSha256).toMatch(/^[0-9a-f]{64}$/);
    const md = formatQuintetComplianceMarkdown(pack);
    expect(md).toContain("EU_AI_ACT_ART_12");
    expect(md).toContain("SOC2_CC8_1");
    expect(md).toContain("Technical cryptographic evidence only");

    // Tamper RowLatch -> EU_AI_ACT_ART_12, ART_14, SOC2_CC6_1, SOC2_CC8_1 must fail!
    const tampered: QuintetProofBundle = {
      ...bundle,
      rowlatch: { ...rl, payload: { plane: "rowlatch", verdict: "BYPASSED" } },
    };
    const badReport = await verifyQuintetProofBundle(tampered, pins);
    const badPack = await buildQuintetCompliancePack(tampered, badReport);
    expect(badPack.bundleValid).toBe(false);
    expect(badPack.evidencedControlsCount).toBe(0);
    const art14 = badPack.controls.find((c) => c.controlId === "EU_AI_ACT_ART_14");
    expect(art14?.status).toBe("FAILED");
    expect(art14?.missingOrInvalidPlanes).toContain("rowlatch");
  });
});
