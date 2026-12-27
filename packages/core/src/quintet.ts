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

export interface QuintetProofBundle {
  schemaVersion: "quintet.proof.v1";
  shroudkey?: ExternalPlaneArtifact;
  alibilock?: ExternalPlaneArtifact;
  rowlatch?: ExternalPlaneArtifact;
  idemseal?: ExternalPlaneArtifact;
  domclamp: SignedUiActionReceipt;
}

export interface QuintetVerifyPins {
  shroudkeyFingerprint?: string;
  alibilockFingerprint?: string;
  rowlatchFingerprint?: string;
  idemsealFingerprint?: string;
  domclampFingerprint: string;
}

export type QuintetPlaneName = "shroudkey" | "alibilock" | "rowlatch" | "idemseal" | "domclamp";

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

async function verifyExternalPlaneArtifact(
  plane: Exclude<QuintetPlaneName, "domclamp">,
  artifact: ExternalPlaneArtifact,
  pinnedFingerprint: string | undefined
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  const errors: string[] = [];
  const canonical = canonicalJson(artifact.payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const computedSha = await sha256Hex(payloadBytes);
  let computedFp = "";

  if (computedSha !== artifact.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (${artifact.payloadSha256} != ${computedSha}).`);
  }
  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  }

  // IdemSeal v0.1/v0.2 receipts use explicit domain separation `idemseal.receipt.v1:`
  const effectiveDomain =
    artifact.domainPrefix !== undefined
      ? artifact.domainPrefix
      : plane === "idemseal" && artifact.payload.schemaVersion === "idemseal.receipt.v1"
        ? "idemseal.receipt.v1:"
        : "";

  try {
    const pubBytes = hexToBytes(artifact.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length}).`);
    } else {
      computedFp = await sha256Hex(pubBytes);
      if (computedFp !== artifact.keyFingerprint) {
        errors.push("Key fingerprint mismatch.");
      }
      if (pinnedFingerprint && computedFp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push("Pinned fingerprint mismatch.");
      }
      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
      const sigBytes = hexToBytes(artifact.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const sigInput = effectiveDomain ? new TextEncoder().encode(effectiveDomain + canonical) : payloadBytes;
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
    artifact: ExternalPlaneArtifact | undefined,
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
  const baseMs = Number.isFinite(Date.parse(bundle.domclamp.payload.createdAt))
    ? Date.parse(bundle.domclamp.payload.createdAt)
    : Date.now();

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
            { key: "service.version", value: { stringValue: "0.5.0" } },
            { key: "quintet.session_id", value: { stringValue: sessionKey } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@domclamp/core.quintet", version: "0.5.0" },
            spans,
          },
        ],
      },
    ],
  };
}
