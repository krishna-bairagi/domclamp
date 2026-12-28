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
  prefix:
    | "planlatch.receipt.v1:"
    | "reflatch.receipt.v1:"
    | "weightglass.receipt.v1:"
    | "pageglass.receipt.v1:"
    | "tokenseam.receipt.v1:"
    | "cageproof.receipt.v1:"
    | "regskew.receipt.v1:"
    | "ignoredrift.receipt.v1:"
    | "envclash.receipt.v1:",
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

async function signNewlineDomainReceipt(
  prefix: "natleak.receipt.v1\n" | "layerblast.receipt.v1\n",
  payload: Record<string, unknown>,
  kp: Awaited<ReturnType<typeof generateEd25519KeyPair>>
): Promise<ExternalPlaneArtifact> {
  const canon = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(new TextEncoder().encode(canon));
  const privBytes = hexToBytes(kp.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const msg = new TextEncoder().encode(`${prefix}${canon}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, msg));
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex: bytesToHex(sig),
  };
}

describe("DomClamp v2.11.0 — 16-Plane Autonomous Agent & Infrastructure Stack (Native LayerBlast Plane 16 Interop)", () => {
  test("verifies all 16/16 planes with native layerblast.receipt.v1, emits 17-span W3C OTLP trace, and rejects 1-byte Plane 16 tamper", async () => {
    const [skKp, alKp, rlKp, isKp, dcKp, plKp, rfKp, wgKp, pgKp, tsKp, cpKp, rsKp, idKp, ecKp, nlKp, lbKp] = await Promise.all([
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
    const ts = await signNativeDomainHashReceipt("tokenseam.receipt.v1:", { schemaVersion: "tokenseam.receipt.v1", receiptId: "ts-1", seq: 1, verdict: "PASS" }, tsKp);
    const cp = await signNativeDomainHashReceipt("cageproof.receipt.v1:", { schema: "cageproof.receipt.v1", status: "PASS", reportSha256: "f".repeat(64) }, cpKp);
    const rs = await signNativeDomainHashReceipt("regskew.receipt.v1:", { schema: "regskew.receipt.v1", divergentPairCount: 0, reportSha256: "e".repeat(64) }, rsKp);
    const id = await signNativeDomainHashReceipt("ignoredrift.receipt.v1:", { schema: "ignoredrift.receipt.v1", status: "CLEAN", reportSha256: "a".repeat(64) }, idKp);
    const ec = await signNativeDomainHashReceipt("envclash.receipt.v1:", { schema: "envclash.receipt.v1", status: "CLEAN", reportSha256: "b".repeat(64) }, ecKp);
    const nl = await signNewlineDomainReceipt(
      "natleak.receipt.v1\n",
      {
        schemaVersion: "natleak.receipt.v1",
        toolVersion: "1.0.0",
        createdAt: "2026-12-28T08:15:00.000Z",
        reportSha256Hex: "c".repeat(64),
        summary: { status: "SEALED", scopeHonesty: "EXACT_NETFILTER_VM", firewallBackend: "nftables", exposuresCount: 0, findingsCount: 0 },
        publicKeyPem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----",
      },
      nlKp
    );
    const lb = await signNewlineDomainReceipt(
      "layerblast.receipt.v1\n",
      {
        schemaVersion: "layerblast.receipt.v1",
        toolVersion: "1.0.0",
        createdAt: "2026-12-28T09:00:00.000Z",
        reportSha256Hex: "d".repeat(64),
        summary: {
          status: "CLEAN",
          scopeHonesty: "EXACT_BUILDKIT_LLB",
          blastRadiusPct: 0,
          mustInvalidateLayers: 0,
          mayInvalidateLayers: 0,
          findingsCount: 0,
        },
        publicKeyPem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest\n-----END PUBLIC KEY-----",
      },
      lbKp
    );

    const dc = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "dc-sexdecet-1",
        seq: 1,
        createdAt: "2026-12-28T09:00:01.000Z",
        documentTimeMs: 1200,
        projectHash: "f".repeat(64),
        origin: "https://deploy.acme.dev",
        routePath: "/build",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_16",
        sealSha256: "7".repeat(64),
        nodeId: "btn-trigger-release",
        canonicalVisibleLabel: "Ship Verified Docker Build",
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
          cageproofReceiptHash: cp.payloadSha256,
          regskewReceiptHash: rs.payloadSha256,
          ignoredriftReceiptHash: id.payloadSha256,
          envclashReceiptHash: ec.payloadSha256,
          natleakReceiptHash: nl.payloadSha256,
          layerblastReceiptHash: lb.payloadSha256,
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
      domclamp: dc,
      planlatch: pl,
      reflatch: rf,
      weightglass: wg,
      pageglass: pg,
      tokenseam: ts,
      cageproof: cp,
      regskew: rs,
      ignoredrift: id,
      envclash: ec,
      natleak: nl,
      layerblast: lb,
    };

    const pins = {
      shroudkeyFingerprint: skKp.fingerprint,
      alibilockFingerprint: alKp.fingerprint,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
      domclampFingerprint: dcKp.fingerprint,
      planlatchFingerprint: plKp.fingerprint,
      reflatchFingerprint: rfKp.fingerprint,
      weightglassFingerprint: wgKp.fingerprint,
      pageglassFingerprint: pgKp.fingerprint,
      tokenseamFingerprint: tsKp.fingerprint,
      cageproofFingerprint: cpKp.fingerprint,
      regskewFingerprint: rsKp.fingerprint,
      ignoredriftFingerprint: idKp.fingerprint,
      envclashFingerprint: ecKp.fingerprint,
      natleakFingerprint: nlKp.fingerprint,
      layerblastFingerprint: lbKp.fingerprint,
    };

    const report = await verifyQuintetProofBundle(bundle, pins);
    expect(report.valid).toBe(true);
    expect(report.verifiedPlanesCount).toBe(16);
    expect(report.planes.some((p) => p.plane === "layerblast" && p.valid && p.linkedInDomClamp)).toBe(true);

    const otlp = await buildQuintetOtlpTraceBundle(bundle, report);
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(17);
    expect(spans.some((s) => s.name === "quintet.plane.layerblast")).toBe(true);

    // 1-byte tamper on Plane 16 payload MUST fail closed!
    const bad = await verifyQuintetProofBundle(
      {
        ...bundle,
        layerblast: {
          ...lb,
          payload: { ...lb.payload, summary: { status: "CACHE_BUSTED", blastRadiusPct: 90 } },
        },
      },
      pins
    );
    expect(bad.valid).toBe(false);
  });
});
