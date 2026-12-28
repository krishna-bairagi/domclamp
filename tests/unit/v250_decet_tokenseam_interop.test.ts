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

async function signNativeDomainHashReceipt(
  prefix: "planlatch.receipt.v1:" | "reflatch.receipt.v1:" | "weightglass.receipt.v1:" | "pageglass.receipt.v1:" | "tokenseam.receipt.v1:",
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

describe("DomClamp v2.5.0 — 10-Plane Autonomous Agent & ML Safety Stack (Native TokenSeam Plane 10 Interop)", () => {
  test("verifies all 10/10 planes with native tokenseam.receipt.v1, emits 11-span W3C OTLP trace, and rejects 1-byte Plane 10 tamper", async () => {
    const [skKp, alKp, rlKp, isKp, dcKp, plKp, rfKp, wgKp, pgKp, tsKp] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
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
    const pl = await signNativeDomainHashReceipt("planlatch.receipt.v1:", { schemaVersion: "planlatch.receipt.v1", receiptId: "pl-1", seq: 1, verdict: "ALLOW" }, plKp);
    const rf = await signNativeDomainHashReceipt("reflatch.receipt.v1:", { schemaVersion: "reflatch.receipt.v1", receiptId: "rf-1", seq: 1, verdict: "ALLOW" }, rfKp, true);
    const wg = await signNativeDomainHashReceipt("weightglass.receipt.v1:", { schemaVersion: "weightglass.receipt.v1", receiptId: "wg-1", seq: 1, verdict: "ALLOW" }, wgKp);
    const pg = await signNativeDomainHashReceipt("pageglass.receipt.v1:", { schemaVersion: "pageglass.receipt.v1", receiptId: "pg-1", seq: 1, verdict: "ALLOW" }, pgKp);
    const ts = await signNativeDomainHashReceipt(
      "tokenseam.receipt.v1:",
      {
        schemaVersion: "tokenseam.receipt.v1",
        receiptId: "ts-decet-1",
        seq: 1,
        createdAt: "2026-12-28T05:00:00.000Z",
        subject: "verify-chain",
        verdict: "PASS",
        inputSha256: "e".repeat(64),
        findingsSummary: [],
        prevReceiptHash: "0".repeat(64),
      },
      tsKp
    );

    const dc = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "dc-decet-1",
        seq: 1,
        createdAt: "2026-12-28T05:00:01.000Z",
        documentTimeMs: 1200,
        projectHash: "b".repeat(64),
        origin: "https://mcp.acme.dev",
        routePath: "/authorize",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_10",
        sealSha256: "1".repeat(64),
        nodeId: "btn-approve-delegation",
        canonicalVisibleLabel: "Approve Scoped Agent Delegation",
        t0Rect: { x: 10, y: 10, width: 160, height: 40 },
        t1Rect: { x: 10, y: 10, width: 160, height: 40 },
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
          weightglassReceiptHash: wg.payloadSha256,
          pageglassReceiptHash: pg.payloadSha256,
          tokenseamReceiptHash: ts.payloadSha256,
        },
      },
      dcKp
    );

    const bundle: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: sk,
      alibilock: al,
      rowlatch: rl,
      idemseal: is,
      planlatch: pl,
      reflatch: rf,
      weightglass: wg,
      pageglass: pg,
      tokenseam: ts,
      domclamp: dc,
    };

    const pins = {
      shroudkeyFingerprint: skKp.fingerprint,
      alibilockFingerprint: alKp.fingerprint,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
      planlatchFingerprint: plKp.fingerprint,
      reflatchFingerprint: rfKp.fingerprint,
      weightglassFingerprint: wgKp.fingerprint,
      pageglassFingerprint: pgKp.fingerprint,
      tokenseamFingerprint: tsKp.fingerprint,
      domclampFingerprint: dcKp.fingerprint,
    };

    const report = await verifyQuintetProofBundle(bundle, pins);
    expect(report.valid).toBe(true);
    expect(report.verifiedPlanesCount).toBe(10);
    expect(report.planes.some((p) => p.plane === "tokenseam" && p.valid && p.linkedInDomClamp)).toBe(true);

    const otlp = await buildQuintetOtlpTraceBundle(bundle, report);
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(11);
    expect(spans.some((s) => s.name === "quintet.plane.tokenseam")).toBe(true);

    // 1-byte Plane 10 payload tamper MUST fail closed!
    const bad = await verifyQuintetProofBundle(
      { ...bundle, tokenseam: { ...ts, payload: { ...ts.payload, verdict: "FAIL" } } },
      pins
    );
    expect(bad.valid).toBe(false);
  });
});
