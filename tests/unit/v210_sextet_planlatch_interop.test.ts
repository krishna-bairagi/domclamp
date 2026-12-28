import { describe, expect, test } from "bun:test";
import {
  buildQuintetOtlpTraceBundle,
  bytesToHex,
  canonicalJson,
  generateEd25519KeyPair,
  hexToBytes,
  sha256Hex,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyQuintetProofBundle,
  type ExternalPlaneArtifact,
  type QuintetProofBundle,
} from "../../packages/core/src/index.ts";

/** Exact PlanLatch v1.0.0 wire signer: Ed25519 over UTF-8("planlatch.receipt.v1:" + payloadSha256). */
async function signNativePlanLatchReceipt(
  payload: Record<string, unknown>,
  kp: Awaited<ReturnType<typeof generateEd25519KeyPair>>
): Promise<ExternalPlaneArtifact> {
  const canon = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(new TextEncoder().encode(canon));
  const privBytes = hexToBytes(kp.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const msg = new TextEncoder().encode(`planlatch.receipt.v1:${payloadSha256}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, msg));
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex: bytesToHex(sig),
  };
}

describe("DomClamp v2.1.0 — 6-Plane Autonomous Agent Safety Stack (Native PlanLatch Plane 6 Interop)", () => {
  test("verifies all 6/6 planes with native planlatch.receipt.v1, emits 7-span W3C OTLP trace, rejects 1-byte Plane 6 tamper, and preserves 5-plane compatibility", async () => {
    const [skKp, alKp, rlKp, isKp, dcKp, plKp] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);

    const sk = await signExternalPlaneArtifact({ schemaVersion: "shroudkey.test", verdict: "ALLOW" }, skKp);
    const al = await signExternalPlaneArtifact({ schemaVersion: "alibilock.test", verdict: "PASS" }, alKp);
    const rl = await signExternalPlaneArtifact({ schemaVersion: "rowlatch.receipt.v1", verdict: "ALLOW" }, rlKp);
    const is = await signExternalPlaneArtifact({ schemaVersion: "idemseal.receipt.v1", verdict: "COMMITTED" }, isKp, "idemseal.receipt.v1:");
    const pl = await signNativePlanLatchReceipt(
      {
        schemaVersion: "planlatch.receipt.v1",
        receiptId: "pl_sextet_001",
        seq: 1,
        createdAt: "2026-12-28T01:35:00.000Z",
        workspace: "prod",
        verdict: "ALLOW",
        planSha256: "a".repeat(64),
        stateLineage: "9c8a4b21-7f10-4e33-9b88-112233445566",
        stateSerial: 43,
        stateMerkleRoot: "b".repeat(64),
        findingsSummary: [],
        prevReceiptHash: "0".repeat(64),
      },
      plKp
    );

    const baseDcPayload = {
      schemaVersion: "domclamp.receipt.v1" as const,
      receiptId: "dc_sextet_001",
      seq: 1,
      createdAt: "2026-12-28T01:35:01.000Z",
      documentTimeMs: 1798421701000,
      projectHash: "p".repeat(16),
      origin: "https://console.example.com",
      routePath: "/deploys",
      actionKind: "click" as const,
      verdict: "WITNESSED_ALLOW" as const,
      reasons: [],
      opaqueReasons: [],
      sealId: "seal_1",
      sealSha256: "1".repeat(64),
      nodeId: "btn-deploy",
      canonicalVisibleLabel: "Approve Deploy",
      t0Rect: { x: 10, y: 10, width: 120, height: 40 },
      t1Rect: { x: 10, y: 10, width: 120, height: 40 },
      iou: 1,
      displacementPx: 0,
      hitTestPassed: 5,
      hitTestTotal: 5,
      domSubtreeSha256: null,
      screenshotCropSha256: null,
      quarantinedNodesHash: null,
      prevReceiptHash: "0".repeat(64),
    };

    // 1. 6-Plane Bundle verification -> 6/6 verified + 7-span W3C OTLP trace!
    const dc6 = await signUiActionReceipt(
      {
        ...baseDcPayload,
        quintetLinks: {
          shroudkeyReceiptHash: sk.payloadSha256,
          alibilockDossierHash: al.payloadSha256,
          rowlatchReceiptHash: rl.payloadSha256,
          idemsealReceiptHash: is.payloadSha256,
          planlatchReceiptHash: pl.payloadSha256,
        },
      },
      dcKp
    );
    const bundle6: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: sk,
      alibilock: al,
      rowlatch: rl,
      idemseal: is,
      planlatch: pl,
      domclamp: dc6,
    };
    const pins6 = {
      shroudkeyFingerprint: skKp.fingerprint,
      alibilockFingerprint: alKp.fingerprint,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
      planlatchFingerprint: plKp.fingerprint,
      domclampFingerprint: dcKp.fingerprint,
    };

    const rep6 = await verifyQuintetProofBundle(bundle6, pins6);
    expect(rep6.valid).toBe(true);
    expect(rep6.verifiedPlanesCount).toBe(6);
    expect(rep6.planes.length).toBe(6);
    expect(rep6.planes.find((p) => p.plane === "planlatch")?.valid).toBe(true);

    const otlp6 = await buildQuintetOtlpTraceBundle(bundle6, rep6);
    const spans = otlp6.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(7); // root + 6 planes
    expect(spans.some((s) => s.name === "quintet.plane.planlatch")).toBe(true);

    // 2. 1-byte tamper on Plane 6 (PlanLatch) MUST fail closed!
    const tamperedPl = structuredClone(pl);
    tamperedPl.payload.stateSerial = 44;
    const repTamper = await verifyQuintetProofBundle({ ...bundle6, planlatch: tamperedPl }, pins6);
    expect(repTamper.valid).toBe(false);
    expect(repTamper.planes.find((p) => p.plane === "planlatch")?.valid).toBe(false);

    // 3. Missing pinned Plane 6 fingerprint MUST fail closed!
    const repNoPin = await verifyQuintetProofBundle(bundle6, { ...pins6, planlatchFingerprint: undefined });
    expect(repNoPin.valid).toBe(false);

    // 4. Backwards compatibility: 5-plane bundle omits planlatch plane cleanly (planes.length === 5)!
    const dc5 = await signUiActionReceipt(
      {
        ...baseDcPayload,
        quintetLinks: {
          shroudkeyReceiptHash: sk.payloadSha256,
          alibilockDossierHash: al.payloadSha256,
          rowlatchReceiptHash: rl.payloadSha256,
          idemsealReceiptHash: is.payloadSha256,
        },
      },
      dcKp
    );
    const rep5 = await verifyQuintetProofBundle(
      { schemaVersion: "quintet.proof.v1", shroudkey: sk, alibilock: al, rowlatch: rl, idemseal: is, domclamp: dc5 },
      {
        shroudkeyFingerprint: skKp.fingerprint,
        alibilockFingerprint: alKp.fingerprint,
        rowlatchFingerprint: rlKp.fingerprint,
        idemsealFingerprint: isKp.fingerprint,
        domclampFingerprint: dcKp.fingerprint,
      }
    );
    expect(rep5.valid).toBe(true);
    expect(rep5.verifiedPlanesCount).toBe(5);
    expect(rep5.planes.length).toBe(5);
  });
});
