import { canonicalJson, sha256Hex } from "./canonical.ts";
import { bytesToHex, hexToBytes, verifyUiActionReceipt, type Ed25519KeyPairHex } from "./receipts.ts";
import type { SignedUiActionReceipt } from "./types.ts";

export interface ExternalPlaneArtifact {
  payload: Record<string, unknown>;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
  /** Optional explicit domain prefix (e.g. "idemseal.receipt.v1:"). Auto-detected for IdemSeal v1 payloads if omitted. */
  domainPrefix?: string;
}

export interface NativeShroudKeyReceipt {
  schema: "shroudkey.receipt.v1";
  sessionId: string;
  generatedAt: string;
  agent: string;
  mode: "enforce" | "learn";
  eventCount: number;
  headHash: string;
  stats: Record<string, unknown>;
  publicKeyPem: string;
  signatureBase64: string;
  events?: unknown[];
}

export interface NativeAlibiLockDossier {
  schema: "alibilock.dossier.v1";
  generatedAt: string;
  repoName?: string;
  commitSha?: string;
  report: Record<string, unknown>;
  reportSha256: string;
  publicKeyPem: string;
  signatureBase64: string;
}

export type QuintetExternalPlaneInput =
  | ExternalPlaneArtifact
  | NativeShroudKeyReceipt
  | NativeAlibiLockDossier;

export interface QuintetProofBundle {
  schemaVersion: "quintet.proof.v1";
  shroudkey?: ExternalPlaneArtifact | NativeShroudKeyReceipt;
  alibilock?: ExternalPlaneArtifact | NativeAlibiLockDossier;
  rowlatch?: ExternalPlaneArtifact;
  idemseal?: ExternalPlaneArtifact;
  planlatch?: ExternalPlaneArtifact;
  reflatch?: ExternalPlaneArtifact;
  weightglass?: ExternalPlaneArtifact;
  pageglass?: ExternalPlaneArtifact;
  tokenseam?: ExternalPlaneArtifact;
  cageproof?: ExternalPlaneArtifact;
  regskew?: ExternalPlaneArtifact;
  ignoredrift?: ExternalPlaneArtifact;
  envclash?: ExternalPlaneArtifact;
  natleak?: ExternalPlaneArtifact;
  layerblast?: ExternalPlaneArtifact;
  domclamp: SignedUiActionReceipt;
}

export interface QuintetVerifyPins {
  shroudkeyFingerprint?: string;
  alibilockFingerprint?: string;
  rowlatchFingerprint?: string;
  idemsealFingerprint?: string;
  planlatchFingerprint?: string;
  reflatchFingerprint?: string;
  weightglassFingerprint?: string;
  pageglassFingerprint?: string;
  tokenseamFingerprint?: string;
  cageproofFingerprint?: string;
  regskewFingerprint?: string;
  ignoredriftFingerprint?: string;
  envclashFingerprint?: string;
  natleakFingerprint?: string;
  layerblastFingerprint?: string;
  domclampFingerprint: string;
}

export type QuintetPlaneName =
  | "shroudkey"
  | "alibilock"
  | "rowlatch"
  | "idemseal"
  | "domclamp"
  | "planlatch"
  | "reflatch"
  | "weightglass"
  | "pageglass"
  | "tokenseam"
  | "cageproof"
  | "regskew"
  | "ignoredrift"
  | "envclash"
  | "natleak"
  | "layerblast";

export interface QuintetPlaneResult {
  plane: QuintetPlaneName;
  present: boolean;
  valid: boolean;
  payloadSha256: string | null;
  fingerprint: string | null;
  linkedInDomClamp: boolean;
  errors: string[];
}

export interface QuintetVerificationReport {
  valid: boolean;
  verifiedPlanesCount: number;
  quintetRootSha256: string;
  planes: QuintetPlaneResult[];
  errors: string[];
}

/** Signs an external plane artifact using Web Crypto Ed25519 (for interoperable bundle creation / testing). */
export async function signExternalPlaneArtifact(
  payload: Record<string, unknown>,
  keyPair: Ed25519KeyPairHex,
  domainPrefix?: string
): Promise<ExternalPlaneArtifact> {
  const canonical = canonicalJson(payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const payloadSha256 = await sha256Hex(payloadBytes);
  const sigInput = domainPrefix ? new TextEncoder().encode(domainPrefix + canonical) : payloadBytes;

  const privBytes = hexToBytes(keyPair.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);

  const dataCopy = new Uint8Array(sigInput.byteLength);
  dataCopy.set(sigInput);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, dataCopy));

  return {
    payload,
    payloadSha256,
    publicKeyHex: keyPair.publicKeyHex,
    keyFingerprint: keyPair.fingerprint,
    signatureHex: bytesToHex(sig),
    ...(domainPrefix ? { domainPrefix } : {}),
  };
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return base64ToBytes(b64);
}

function isNativeShroudKeyReceipt(x: unknown): x is NativeShroudKeyReceipt {
  return Boolean(x && typeof x === "object" && (x as { schema?: unknown }).schema === "shroudkey.receipt.v1");
}

function isNativeAlibiLockDossier(x: unknown): x is NativeAlibiLockDossier {
  return Boolean(x && typeof x === "object" && (x as { schema?: unknown }).schema === "alibilock.dossier.v1");
}

async function verifyNativeShroudKeyReceipt(
  receipt: NativeShroudKeyReceipt,
  pinnedFingerprint: string | undefined
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  const errors: string[] = [];
  const signingPayload = canonicalJson({
    schema: receipt.schema,
    sessionId: receipt.sessionId,
    generatedAt: receipt.generatedAt,
    agent: receipt.agent,
    mode: receipt.mode,
    eventCount: receipt.eventCount,
    headHash: receipt.headHash,
    stats: receipt.stats,
    publicKeyPem: receipt.publicKeyPem,
  });
  const enc = new TextEncoder();
  const payloadSha256 = await sha256Hex(enc.encode(signingPayload));
  const fingerprint = receipt.publicKeyPem ? await sha256Hex(enc.encode(receipt.publicKeyPem.trim())) : "";

  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  } else if (fingerprint.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
    errors.push("Pinned fingerprint mismatch.");
  }

  try {
    const spkiDer = pemToDer(receipt.publicKeyPem);
    const spkiCopy = new Uint8Array(spkiDer.byteLength);
    spkiCopy.set(spkiDer);
    const pubKey = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
    const sig = base64ToBytes(receipt.signatureBase64);
    const sigCopy = new Uint8Array(sig.byteLength);
    sigCopy.set(sig);
    const msg = enc.encode(signingPayload);
    const msgCopy = new Uint8Array(msg.byteLength);
    msgCopy.set(msg);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, msgCopy);
    if (!ok) errors.push("Native ShroudKey Ed25519 signature verification failed.");
  } catch (err) {
    errors.push(`Native ShroudKey crypto error: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, payloadSha256, fingerprint, errors };
}

async function verifyNativeAlibiLockDossier(
  dossier: NativeAlibiLockDossier,
  pinnedFingerprint: string | undefined
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  const errors: string[] = [];
  const enc = new TextEncoder();
  const computedReportSha = await sha256Hex(enc.encode(canonicalJson(dossier.report)));
  if (computedReportSha !== dossier.reportSha256) {
    errors.push(`Native AlibiLock report SHA-256 mismatch (${dossier.reportSha256} != ${computedReportSha}).`);
  }

  let fingerprint = "";
  try {
    const spkiDer = pemToDer(dossier.publicKeyPem);
    fingerprint = await sha256Hex(spkiDer);
    if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
      errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
    } else if (fingerprint.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
      errors.push("Pinned fingerprint mismatch.");
    }

    const signedPayload = canonicalJson({
      schema: "alibilock.dossier.v1",
      repoName: dossier.repoName ?? null,
      commitSha: dossier.commitSha ?? null,
      reportSha256: dossier.reportSha256,
    });
    const spkiCopy = new Uint8Array(spkiDer.byteLength);
    spkiCopy.set(spkiDer);
    const pubKey = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
    const sig = base64ToBytes(dossier.signatureBase64);
    const sigCopy = new Uint8Array(sig.byteLength);
    sigCopy.set(sig);
    const msg = enc.encode(signedPayload);
    const msgCopy = new Uint8Array(msg.byteLength);
    msgCopy.set(msg);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, msgCopy);
    if (!ok) errors.push("Native AlibiLock Ed25519 signature verification failed.");
  } catch (err) {
    errors.push(`Native AlibiLock crypto error: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, payloadSha256: computedReportSha, fingerprint, errors };
}

async function verifyExternalPlaneArtifact(
  plane: Exclude<QuintetPlaneName, "domclamp">,
  artifact: QuintetExternalPlaneInput,
  pinnedFingerprint: string | undefined
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  if (plane === "shroudkey" && isNativeShroudKeyReceipt(artifact)) {
    return verifyNativeShroudKeyReceipt(artifact, pinnedFingerprint);
  }
  if (plane === "alibilock" && isNativeAlibiLockDossier(artifact)) {
    return verifyNativeAlibiLockDossier(artifact, pinnedFingerprint);
  }
  const ext = artifact as ExternalPlaneArtifact;
  const errors: string[] = [];
  const canonical = canonicalJson(ext.payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const computedSha = await sha256Hex(payloadBytes);
  let computedFp = "";

  if (computedSha !== ext.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (${ext.payloadSha256} != ${computedSha}).`);
  }
  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  }

  // P0-16: NEVER trust attacker-controlled ext.domainPrefix; derive strictly from verified plane + schemaVersion.
  const effectiveDomain =
    plane === "idemseal" && ext.payload.schemaVersion === "idemseal.receipt.v1"
      ? "idemseal.receipt.v1:"
      : "";

  try {
    const pubBytes = hexToBytes(ext.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length}).`);
    } else {
      computedFp = await sha256Hex(pubBytes);
      const declaredFp = String(ext.keyFingerprint ?? "").toLowerCase();
      const fpMatches =
        computedFp.toLowerCase() === declaredFp ||
        (plane === "reflatch" && /^[0-9a-f]{16}$/.test(declaredFp) && computedFp.toLowerCase().startsWith(declaredFp));
      if (!fpMatches) {
        errors.push("Key fingerprint mismatch.");
      }
      if (pinnedFingerprint && computedFp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push("Pinned fingerprint mismatch.");
      }
      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
      const sigBytes = hexToBytes(ext.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const sigInput =
        plane === "planlatch" && ext.payload.schemaVersion === "planlatch.receipt.v1"
          ? new TextEncoder().encode(`planlatch.receipt.v1:${computedSha}`)
          : plane === "reflatch" && ext.payload.schemaVersion === "reflatch.receipt.v1"
            ? new TextEncoder().encode(`reflatch.receipt.v1:${computedSha}`)
            : plane === "weightglass" && ext.payload.schemaVersion === "weightglass.receipt.v1"
              ? new TextEncoder().encode(`weightglass.receipt.v1:${computedSha}`)
              : plane === "pageglass" && ext.payload.schemaVersion === "pageglass.receipt.v1"
                ? new TextEncoder().encode(`pageglass.receipt.v1:${computedSha}`)
                : plane === "tokenseam" && ext.payload.schemaVersion === "tokenseam.receipt.v1"
                  ? new TextEncoder().encode(`tokenseam.receipt.v1:${computedSha}`)
                  : plane === "cageproof" &&
                      (ext.payload.schemaVersion === "cageproof.receipt.v1" || ext.payload.schema === "cageproof.receipt.v1")
                    ? new TextEncoder().encode(`cageproof.receipt.v1:${computedSha}`)
                    : plane === "regskew" &&
                        (ext.payload.schemaVersion === "regskew.receipt.v1" || ext.payload.schema === "regskew.receipt.v1")
                      ? new TextEncoder().encode(`regskew.receipt.v1:${computedSha}`)
                      : plane === "ignoredrift" &&
                          (ext.payload.schemaVersion === "ignoredrift.receipt.v1" || ext.payload.schema === "ignoredrift.receipt.v1")
                        ? new TextEncoder().encode(`ignoredrift.receipt.v1:${computedSha}`)
                        : plane === "envclash" &&
                            (ext.payload.schemaVersion === "envclash.receipt.v1" || ext.payload.schema === "envclash.receipt.v1")
                          ? new TextEncoder().encode(`envclash.receipt.v1:${computedSha}`)
                          : plane === "natleak" &&
                              (ext.payload.schemaVersion === "natleak.receipt.v1" || ext.payload.schema === "natleak.receipt.v1")
                            ? new TextEncoder().encode(`natleak.receipt.v1\n${canonical}`)
                            : plane === "layerblast" &&
                                (ext.payload.schemaVersion === "layerblast.receipt.v1" || ext.payload.schema === "layerblast.receipt.v1")
                              ? new TextEncoder().encode(`layerblast.receipt.v1\n${canonical}`)
                              : effectiveDomain
                    ? new TextEncoder().encode(effectiveDomain + canonical)
                    : payloadBytes;
      const dataCopy = new Uint8Array(sigInput.byteLength);
      dataCopy.set(sigInput);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
      if (!ok) {
        errors.push("Ed25519 signature verification failed.");
      }
    }
  } catch (err) {
    errors.push(`Crypto verification error: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, payloadSha256: computedSha, fingerprint: computedFp, errors };
}

/**
 * 5-Layer Autonomous Agent Safety Quintet Cryptographic Proof Verifier:
 * Offline verifies Ed25519 proofs across ALL FIVE runtime planes:
 *   1. ShroudKey (Secrets & Network Egress)
 *   2. AlibiLock (Coding-Agent Claim & Test Causality)
 *   3. RowLatch  (SQL Database Mutation & Cascade Safety)
 *   4. IdemSeal  (External SaaS Side-Effect & Saga Idempotency)
 *   5. DomClamp  (Browser / DOM Witness & Hidden-AXTree Airlock)
 * Fail-closed: requires pinned 64-hex SHA-256 key fingerprints on every present plane and
 * enforces that DomClamp's signed `quintetLinks` cryptographically commit to every linked digest.
 */
export async function verifyQuintetProofBundle(
  bundle: QuintetProofBundle,
  pins: QuintetVerifyPins
): Promise<QuintetVerificationReport> {
  const errors: string[] = [];
  const planes: QuintetPlaneResult[] = [];

  if (bundle.schemaVersion !== "quintet.proof.v1") {
    errors.push(`Unsupported quintet bundle schemaVersion '${String(bundle.schemaVersion)}'.`);
  }

  if (!pins.domclampFingerprint || !/^[0-9a-f]{64}$/i.test(pins.domclampFingerprint)) {
    errors.push("domclamp: Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  }

  const dcRes = await verifyUiActionReceipt(bundle.domclamp, { pinnedFingerprint: pins.domclampFingerprint });
  planes.push({
    plane: "domclamp",
    present: true,
    valid: dcRes.valid,
    payloadSha256: dcRes.computedPayloadSha256,
    fingerprint: dcRes.computedFingerprint,
    linkedInDomClamp: true,
    errors: dcRes.errors,
  });
  if (!dcRes.valid) errors.push(...dcRes.errors.map((e) => `domclamp: ${e}`));

  const links = bundle.domclamp.payload.quintetLinks ?? {};

  const checkLinkedPlane = async (
    plane: Exclude<QuintetPlaneName, "domclamp">,
    artifact: QuintetExternalPlaneInput | undefined,
    pin: string | undefined,
    expectedLinkHash: string | undefined
  ): Promise<void> => {
    if (!artifact && !expectedLinkHash) {
      planes.push({
        plane,
        present: false,
        valid: true,
        payloadSha256: null,
        fingerprint: null,
        linkedInDomClamp: false,
        errors: [],
      });
      return;
    }
    if (!artifact && expectedLinkHash) {
      const msg = `DomClamp receipt commits to ${plane} hash ${expectedLinkHash.slice(0, 12)}..., but ${plane} artifact is missing from bundle.`;
      planes.push({ plane, present: false, valid: false, payloadSha256: null, fingerprint: null, linkedInDomClamp: false, errors: [msg] });
      errors.push(`${plane}: ${msg}`);
      return;
    }
    const res = await verifyExternalPlaneArtifact(plane, artifact!, pin);
    const planeErrors = [...res.errors];
    const linked = Boolean(expectedLinkHash && expectedLinkHash.toLowerCase() === res.payloadSha256.toLowerCase());
    if (!expectedLinkHash) {
      planeErrors.push(`DomClamp receipt quintetLinks does not commit to ${plane} digest (unlinked artifact).`);
    } else if (!linked) {
      planeErrors.push(
        `Cross-plane hash mismatch: DomClamp quintetLinks commits to ${expectedLinkHash.slice(0, 12)}..., got ${res.payloadSha256.slice(0, 12)}...`
      );
    }
    const ok = planeErrors.length === 0;
    planes.push({
      plane,
      present: true,
      valid: ok,
      payloadSha256: res.payloadSha256,
      fingerprint: res.fingerprint,
      linkedInDomClamp: linked,
      errors: planeErrors,
    });
    if (!ok) errors.push(...planeErrors.map((e) => `${plane}: ${e}`));
  };

  await checkLinkedPlane("shroudkey", bundle.shroudkey, pins.shroudkeyFingerprint, links.shroudkeyReceiptHash);
  await checkLinkedPlane("alibilock", bundle.alibilock, pins.alibilockFingerprint, links.alibilockDossierHash);
  await checkLinkedPlane("rowlatch", bundle.rowlatch, pins.rowlatchFingerprint, links.rowlatchReceiptHash);
  await checkLinkedPlane("idemseal", bundle.idemseal, pins.idemsealFingerprint, links.idemsealReceiptHash);
  // Plane 6 (PlanLatch IaC Airlock): included when present or linked, preserving 100% bit-exact 5-plane compatibility!
  if (bundle.planlatch !== undefined || links.planlatchReceiptHash !== undefined) {
    await checkLinkedPlane("planlatch", bundle.planlatch, pins.planlatchFingerprint, links.planlatchReceiptHash);
  }
  // Plane 7 (RefLatch Release Airlock): included when present or linked, preserving 100% bit-exact 5-plane & 6-plane compatibility!
  if (bundle.reflatch !== undefined || links.reflatchReceiptHash !== undefined) {
    await checkLinkedPlane("reflatch", bundle.reflatch, pins.reflatchFingerprint, links.reflatchReceiptHash);
  }
  // Plane 8 (WeightGlass Model Artifact Airlock): included when present or linked, preserving 100% bit-exact 5/6/7-plane compatibility!
  if (bundle.weightglass !== undefined || links.weightglassReceiptHash !== undefined) {
    await checkLinkedPlane("weightglass", bundle.weightglass, pins.weightglassFingerprint, links.weightglassReceiptHash);
  }
  // Plane 9 (PageGlass Multimodal Document & VLM Perceptual-Differential X-Ray): included when present or linked, preserving 5/6/7/8-plane compatibility!
  if (bundle.pageglass !== undefined || links.pageglassReceiptHash !== undefined) {
    await checkLinkedPlane("pageglass", bundle.pageglass, pins.pageglassFingerprint, links.pageglassReceiptHash);
  }
  // Plane 10 (TokenSeam MCP OAuth 2.1, Polyglot JWT Diff & ID-JAG Trust-Graph): included when present or linked, preserving 5..9-plane compatibility!
  if (bundle.tokenseam !== undefined || links.tokenseamReceiptHash !== undefined) {
    await checkLinkedPlane("tokenseam", bundle.tokenseam, pins.tokenseamFingerprint, links.tokenseamReceiptHash);
  }
  // Plane 11 (CageProof OS-Kernel & Coding-Agent Sandbox Escape Analyzer): included when present or linked, preserving 5..10-plane compatibility!
  if (bundle.cageproof !== undefined || links.cageproofReceiptHash !== undefined) {
    await checkLinkedPlane("cageproof", bundle.cageproof, pins.cageproofFingerprint, links.cageproofReceiptHash);
  }
  // Plane 12 (RegSkew Formal Automata & Polyglot Regex Equivalence Analyzer): included when present or linked, preserving 5..11-plane compatibility!
  if (bundle.regskew !== undefined || links.regskewReceiptHash !== undefined) {
    await checkLinkedPlane("regskew", bundle.regskew, pins.regskewFingerprint, links.regskewReceiptHash);
  }
  // Plane 13 (IgnoreDrift Repository Ignore-Policy & Packaging Secret-Leak Verifier): included when present or linked, preserving 5..12-plane compatibility!
  if (bundle.ignoredrift !== undefined || links.ignoredriftReceiptHash !== undefined) {
    await checkLinkedPlane("ignoredrift", bundle.ignoredrift, pins.ignoredriftFingerprint, links.ignoredriftReceiptHash);
  }
  // Plane 14 (EnvClash 7-Dialect .env Differential & CD Preflight Analyzer): included when present or linked, preserving 5..13-plane compatibility!
  if (bundle.envclash !== undefined || links.envclashReceiptHash !== undefined) {
    await checkLinkedPlane("envclash", bundle.envclash, pins.envclashFingerprint, links.envclashReceiptHash);
  }
  // Plane 15 (NatLeak Linux Kernel Netfilter Hook-DAG VM & Docker/UFW Bypass Verifier): included when present or linked, preserving 5..14-plane compatibility!
  if (bundle.natleak !== undefined || links.natleakReceiptHash !== undefined) {
    await checkLinkedPlane("natleak", bundle.natleak, pins.natleakFingerprint, links.natleakReceiptHash);
  }
  // Plane 16 (LayerBlast Offline BuildKit LLB Cache-Invalidation DAG Verifier): included when present or linked, preserving 5..15-plane compatibility!
  if (bundle.layerblast !== undefined || links.layerblastReceiptHash !== undefined) {
    await checkLinkedPlane("layerblast", bundle.layerblast, pins.layerblastFingerprint, links.layerblastReceiptHash);
  }

  const rootInput = canonicalJson(
    planes.map((p) => ({
      plane: p.plane,
      present: p.present,
      payloadSha256: p.payloadSha256,
      fingerprint: p.fingerprint,
    }))
  );
  const quintetRootSha256 = await sha256Hex(new TextEncoder().encode(rootInput));

  const verifiedPlanesCount = planes.filter((p) => p.present && p.valid).length;
  return {
    valid: errors.length === 0 && verifiedPlanesCount >= 1,
    verifiedPlanesCount,
    quintetRootSha256,
    planes,
    errors,
  };
}

export interface QuintetOtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Array<{ key: string; value: { stringValue?: string; intValue?: string; boolValue?: boolean } }>;
  status: { code: 0 | 1 | 2; message?: string };
}

export interface QuintetOtlpExportRequest {
  resourceSpans: Array<{
    resource: { attributes: Array<{ key: string; value: { stringValue?: string; intValue?: string; boolValue?: boolean } }> };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: QuintetOtlpSpan[];
    }>;
  }>;
}

/**
 * Merges a verified 5-Plane Autonomous Agent Safety Quintet Proof Bundle
 * (ShroudKey -> AlibiLock -> RowLatch -> IdemSeal -> DomClamp) into ONE
 * W3C-trace-correlated OpenTelemetry OTLP/HTTP JSON ExportTraceServiceRequest.
 */
export async function buildQuintetOtlpTraceBundle(
  bundle: QuintetProofBundle,
  report: QuintetVerificationReport,
  opts: { serviceName?: string; sessionId?: string } = {}
): Promise<QuintetOtlpExportRequest> {
  const enc = new TextEncoder();
  const sessionKey = opts.sessionId ?? bundle.domclamp.payload.projectHash ?? "quintet-session";
  const traceId = (await sha256Hex(enc.encode(`quintet.trace.v1:${sessionKey}:${report.quintetRootSha256}`))).slice(0, 32);
  const rootSpanId = (await sha256Hex(enc.encode(`quintet.root:${traceId}`))).slice(0, 16);
  const parsedMs = Date.parse(bundle.domclamp.payload.createdAt);
  const baseMs = Math.max(0, Number.isFinite(parsedMs) ? parsedMs : Date.now());

  const spans: QuintetOtlpSpan[] = [
    {
      traceId,
      spanId: rootSpanId,
      name: "quintet.verify_5plane_bundle",
      kind: 1,
      startTimeUnixNano: (BigInt(baseMs) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(baseMs + 5) * 1_000_000n).toString(),
      attributes: [
        { key: "quintet.schema_version", value: { stringValue: bundle.schemaVersion } },
        { key: "quintet.root_sha256", value: { stringValue: report.quintetRootSha256 } },
        { key: "quintet.verified_planes", value: { intValue: String(report.verifiedPlanesCount) } },
        { key: "quintet.valid", value: { boolValue: report.valid } },
      ],
      status: report.valid
        ? { code: 1 }
        : { code: 2, message: report.errors[0] ?? "Quintet verification failed" },
    },
  ];

  let prevSpanId = rootSpanId;
  for (let i = 0; i < report.planes.length; i++) {
    const plane = report.planes[i]!;
    if (!plane.present) continue;
    const spanId = (await sha256Hex(enc.encode(`quintet.plane:${traceId}:${plane.plane}`))).slice(0, 16);
    const startNs = (BigInt(baseMs + i + 1) * 1_000_000n).toString();
    const endNs = (BigInt(baseMs + i + 2) * 1_000_000n).toString();
    spans.push({
      traceId,
      spanId,
      parentSpanId: prevSpanId,
      name: `quintet.plane.${plane.plane}`,
      kind: 3,
      startTimeUnixNano: startNs,
      endTimeUnixNano: endNs,
      attributes: [
        { key: "quintet.plane", value: { stringValue: plane.plane } },
        { key: "quintet.valid", value: { boolValue: plane.valid } },
        { key: "quintet.linked_in_domclamp", value: { boolValue: plane.linkedInDomClamp } },
        ...(plane.payloadSha256 ? [{ key: "crypto.payload_sha256", value: { stringValue: plane.payloadSha256 } }] : []),
        ...(plane.fingerprint ? [{ key: "crypto.ed25519_fingerprint", value: { stringValue: plane.fingerprint } }] : []),
      ],
      status: plane.valid
        ? { code: 1 }
        : { code: 2, message: plane.errors[0] ?? `${plane.plane} verification failed` },
    });
    prevSpanId = spanId;
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: opts.serviceName ?? "autonomous-agent-safety-quintet" } },
            { key: "service.version", value: { stringValue: "1.0.0" } },
            { key: "quintet.session_id", value: { stringValue: sessionKey } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@domclamp/core.quintet", version: "1.0.0" },
            spans,
          },
        ],
      },
    ],
  };
}
