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

/** Exact PlanLatch v1.x wire signer: Ed25519 over UTF-8("planlatch.receipt.v1:" + payloadSha256). */
async function signNativeDomainHashReceipt(
  prefix: "planlatch.receipt.v1:" | "reflatch.receipt.v1:",
  payload: Record<string, unknown>,
  kp: Awaited<ReturnType<typeof generateEd25519KeyPair>>,
  shortFp = false
): Promise<ExternalPlaneArtifact> {
  const canon = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(new TextEncoder().encode(canon));
  const privBytes = hexToBytes(kp.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const msg = new TextEncoder().encode(`${prefix}${payloadSha256}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, msg));
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: shortFp ? kp.fingerprint.slice(0, 16) : kp.fingerprint,
    signatureHex: bytesToHex(sig),
  };
}

describe("DomClamp v2.2.0 — 7-Plane Autonomous Agent Safety Stack (Native RefLatch Plane 7 Interop)", () => {
  test("verifies all 7/7 planes with native reflatch.receipt.v1 (16-hex native keyFingerprint), emits 8-span W3C OTLP trace, and rejects 1-byte Plane 7 tamper", async () => {
    const [skKp, alKp, rlKp, isKp, dcKp, plKp, rfKp] = await Promise.all([
      generateEd25519KeyPair(),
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
    const pl = await signNativeDomainHashReceipt(
      "planlatch.receipt.v1:",
      {
        schemaVersion: "planlatch.receipt.v1",
        receiptId: "pl_septet_001",
        seq: 1,
        createdAt: "2026-12-28T02:45:00.000Z",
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
    const rf = await signNativeDomainHashReceipt(
      "reflatch.receipt.v1:",
      {
        schemaVersion: "reflatch.receipt.v1",
        receiptId: "rf_septet_001",
        seq: 1,
        createdAt: "2026-12-28T02:45:01.000Z",
        ecosystem: "npm",
        packageName: "@acme/sdk-core",
        version: "1.4.2",
        verdict: "ALLOW",
        artifactSha256: "c".repeat(64),
        entriesMerkleRoot: "d".repeat(64),
        findingsSummary: [],
        prevReceiptHash: "0".repeat(64),
      },
      rfKp,
      true // Native RefLatch 16-hex fingerprint!
    );

    const dc7 = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "dc_septet_001",
        seq: 1,
        createdAt: "2026-12-28T02:45:02.000Z",
        documentTimeMs: 1798425902000,
        projectHash: "p".repeat(16),
        origin: "https://console.example.com",
        routePath: "/releases",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_7",
        sealSha256: "1".repeat(64),
        nodeId: "btn-publish",
        canonicalVisibleLabel: "Publish Release",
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
        quintetLinks: {
          shroudkeyReceiptHash: sk.payloadSha256,
          alibilockDossierHash: al.payloadSha256,
          rowlatchReceiptHash: rl.payloadSha256,
          idemsealReceiptHash: is.payloadSha256,
          planlatchReceiptHash: pl.payloadSha256,
          reflatchReceiptHash: rf.payloadSha256,
        },
      },
      dcKp
    );

    const bundle7: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: sk,
      alibilock: al,
      rowlatch: rl,
      idemseal: is,
      planlatch: pl,
      reflatch: rf,
      domclamp: dc7,
    };
    const pins7 = {
      shroudkeyFingerprint: skKp.fingerprint,
      alibilockFingerprint: alKp.fingerprint,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
      planlatchFingerprint: plKp.fingerprint,
      reflatchFingerprint: rfKp.fingerprint,
      domclampFingerprint: dcKp.fingerprint,
    };

    const rep7 = await verifyQuintetProofBundle(bundle7, pins7);
    expect(rep7.valid).toBe(true);
    expect(rep7.verifiedPlanesCount).toBe(7);
    expect(rep7.planes.length).toBe(7);
    expect(rep7.planes.find((p) => p.plane === "reflatch")?.valid).toBe(true);

    const otlp7 = await buildQuintetOtlpTraceBundle(bundle7, rep7);
    const spans = otlp7.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(8); // root + 7 planes!
    expect(spans.some((s) => s.name === "quintet.plane.reflatch")).toBe(true);

    // 1-byte tamper on Plane 7 (RefLatch) MUST fail closed!
    const tamperedRf = structuredClone(rf);
    tamperedRf.payload.version = "1.4.3";
    const repTamper = await verifyQuintetProofBundle({ ...bundle7, reflatch: tamperedRf }, pins7);
    expect(repTamper.valid).toBe(false);
    expect(repTamper.planes.find((p) => p.plane === "reflatch")?.valid).toBe(false);

    // Missing pinned Plane 7 fingerprint MUST fail closed!
    const repNoPin = await verifyQuintetProofBundle(bundle7, { ...pins7, reflatchFingerprint: undefined });
    expect(repNoPin.valid).toBe(false);
  });
});
