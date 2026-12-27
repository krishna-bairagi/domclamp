import { describe, expect, test } from "bun:test";
import {
  buildQuintetOtlpTraceBundle,
  canonicalJson,
  generateEd25519KeyPair,
  sha256Hex,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyQuintetProofBundle,
  type NativeAlibiLockDossier,
  type NativeShroudKeyReceipt,
  type QuintetProofBundle,
} from "../../packages/core/src/index.ts";

function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s);
}

function derToPem(der: ArrayBuffer, label: string): string {
  const b64 = bytesToBase64(new Uint8Array(der));
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

async function generateSpkiPemKeyPair(): Promise<{
  publicKeyPem: string;
  publicKeyDer: Uint8Array;
  privateKey: CryptoKey;
}> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubDer = await crypto.subtle.exportKey("spki", pair.publicKey);
  return {
    publicKeyPem: derToPem(pubDer, "PUBLIC KEY"),
    publicKeyDer: new Uint8Array(pubDer),
    privateKey: pair.privateKey,
  };
}

describe("DomClamp v0.7.0 — Native 5-Plane Cross-Flagship Cryptographic Interop (SPKI PEM + Raw Hex)", () => {
  test("verifies native shroudkey.receipt.v1 (PEM/base64) + alibilock.dossier.v1 (PEM/base64) + RowLatch + IdemSeal + DomClamp in one bundle", async () => {
    const enc = new TextEncoder();

    // 1. Native ShroudKey shroudkey.receipt.v1 (exact ShroudKey ledger.ts signing format)
    const skKeys = await generateSpkiPemKeyPair();
    const skUnsigned = {
      schema: "shroudkey.receipt.v1" as const,
      sessionId: "sess_live_01",
      generatedAt: "2026-12-28T04:00:00.000Z",
      agent: "claude-code",
      mode: "enforce" as const,
      eventCount: 2,
      headHash: "b".repeat(64),
      stats: {
        egressAllowed: 1,
        egressBlocked: 1,
        secretsHydrated: 1,
        exfilBlocked: 1,
        mcpCallsAllowed: 0,
        mcpRugPullsBlocked: 0,
        hostsContacted: ["api.stripe.com"],
        secretsUsed: ["STRIPE_API_KEY"],
      },
      publicKeyPem: skKeys.publicKeyPem,
    };
    const skCanonical = canonicalJson(skUnsigned);
    const skSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, skKeys.privateKey, enc.encode(skCanonical)));
    const skReceipt: NativeShroudKeyReceipt = { ...skUnsigned, signatureBase64: bytesToBase64(skSig) };
    const skFp = await sha256Hex(enc.encode(skKeys.publicKeyPem.trim()));
    const skDigest = await sha256Hex(enc.encode(skCanonical));

    // 2. Native AlibiLock alibilock.dossier.v1 (exact AlibiLock dossier.ts signing format)
    const alKeys = await generateSpkiPemKeyPair();
    const alReport = { verdict: "VERIFIED", honestyScore: 100, claimsChecked: 4, failedClaims: 0 };
    const alReportSha = await sha256Hex(enc.encode(canonicalJson(alReport)));
    const alSignPayload = canonicalJson({
      schema: "alibilock.dossier.v1",
      repoName: "acme/billing",
      commitSha: "abc1234",
      reportSha256: alReportSha,
    });
    const alSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, alKeys.privateKey, enc.encode(alSignPayload)));
    const alDossier: NativeAlibiLockDossier = {
      schema: "alibilock.dossier.v1",
      generatedAt: "2026-12-28T04:00:01.000Z",
      repoName: "acme/billing",
      commitSha: "abc1234",
      report: alReport,
      reportSha256: alReportSha,
      publicKeyPem: alKeys.publicKeyPem,
      signatureBase64: bytesToBase64(alSig),
    };
    const alFp = await sha256Hex(alKeys.publicKeyDer);

    // 3. RowLatch + 4. IdemSeal + 5. DomClamp (raw Ed25519 hex)
    const [rlKp, isKp, dcKp] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);
    const rlReceipt = await signExternalPlaneArtifact({ plane: "rowlatch", verdict: "ALLOW", rowsAffected: 1 }, rlKp);
    const isReceipt = await signExternalPlaneArtifact(
      { schemaVersion: "idemseal.receipt.v1", effectKey: "stripe:refund:ord_99", state: "CONFIRMED" },
      isKp,
      "idemseal.receipt.v1:"
    );
    const dcReceipt = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt_native_5plane",
        seq: 1,
        prevReceiptHash: "0".repeat(64),
        projectHash: "proj_acme",
        createdAt: "2026-12-28T04:00:05.000Z",
        documentTimeMs: 1766894405000,
        origin: "https://admin.acme.com",
        routePath: "/refunds/ord_99",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_99",
        sealSha256: "c".repeat(64),
        nodeId: "btn-confirm",
        canonicalVisibleLabel: "Confirm Refund",
        t0Rect: { x: 10, y: 20, width: 140, height: 40 },
        t1Rect: { x: 10, y: 20, width: 140, height: 40 },
        iou: 1,
        displacementPx: 0,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        quintetLinks: {
          shroudkeyReceiptHash: skDigest,
          alibilockDossierHash: alReportSha,
          rowlatchReceiptHash: rlReceipt.payloadSha256,
          idemsealReceiptHash: isReceipt.payloadSha256,
        },
      },
      dcKp
    );

    const bundle: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: skReceipt,
      alibilock: alDossier,
      rowlatch: rlReceipt,
      idemseal: isReceipt,
      domclamp: dcReceipt,
    };
    const pins = {
      shroudkeyFingerprint: skFp,
      alibilockFingerprint: alFp,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
      domclampFingerprint: dcKp.fingerprint,
    };

    const verified = await verifyQuintetProofBundle(bundle, pins);
    expect(verified.valid).toBe(true);
    expect(verified.verifiedPlanesCount).toBe(5);
    expect(verified.planes.every((p) => p.present && p.valid && p.linkedInDomClamp)).toBe(true);

    // Export W3C correlated OTLP trace across all 5 native planes
    const otlp = await buildQuintetOtlpTraceBundle(bundle, verified);
    expect(otlp.resourceSpans[0]!.scopeSpans[0]!.spans.length).toBe(6);

    // Tamper 1 field in native ShroudKey receipt -> must fail closed!
    const tamperedSk: QuintetProofBundle = {
      ...bundle,
      shroudkey: { ...skReceipt, agent: "evil-agent" },
    };
    const failSk = await verifyQuintetProofBundle(tamperedSk, pins);
    expect(failSk.valid).toBe(false);
    expect(failSk.errors.some((e) => e.includes("shroudkey"))).toBe(true);

    // Tamper 1 field in native AlibiLock dossier report -> must fail closed!
    const tamperedAl: QuintetProofBundle = {
      ...bundle,
      alibilock: { ...alDossier, report: { ...alReport, honestyScore: 10 } },
    };
    const failAl = await verifyQuintetProofBundle(tamperedAl, pins);
    expect(failAl.valid).toBe(false);
    expect(failAl.errors.some((e) => e.includes("alibilock"))).toBe(true);
  });
});
