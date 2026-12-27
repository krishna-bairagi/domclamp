import { canonicalJson, normalizeLabel, sha256Hex } from "./canonical.ts";
import { bytesToHex, hexToBytes, type Ed25519KeyPairHex } from "./receipts.ts";
import type { ActionKind, SignedWysiwysUiApproval, WysiwysUiApprovalPayload } from "./types.ts";

const UI_APPROVAL_DOMAIN = "domclamp.approval.v1:";
const MAX_CLOCK_SKEW_MS = 60_000;
const MAX_APPROVAL_TTL_MS = 15 * 60_000;

function domainApprovalBytes(payload: WysiwysUiApprovalPayload): Uint8Array {
  return new TextEncoder().encode(UI_APPROVAL_DOMAIN + canonicalJson(payload));
}

/**
 * Signs a domain-separated Ed25519 WYSIWYS UI Approval binding
 * `(sealId, sealSha256, origin, actionKind, canonicalVisibleLabel, domPath, formPayloadSha256, nonce, expiresAt)`.
 */
export async function signWysiwysUiApproval(
  payload: WysiwysUiApprovalPayload,
  keyPair: Ed25519KeyPairHex
): Promise<SignedWysiwysUiApproval> {
  const payloadBytes = new TextEncoder().encode(canonicalJson(payload));
  const payloadSha256 = await sha256Hex(payloadBytes);
  const sigInput = domainApprovalBytes(payload);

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
  };
}

export interface VerifyUiApprovalOptions {
  expectedSealId: string;
  expectedSealSha256: string;
  expectedOrigin: string;
  expectedActionKind: ActionKind;
  expectedVisibleLabel: string;
  expectedDomPath: string;
  expectedFormPayloadSha256?: string | null;
  pinnedApproverFingerprint: string;
  nowMs?: number;
}

export async function verifyWysiwysUiApproval(
  approval: SignedWysiwysUiApproval,
  opts: VerifyUiApprovalOptions
): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  const payloadBytes = new TextEncoder().encode(canonicalJson(approval.payload));
  const computedSha = await sha256Hex(payloadBytes);

  if (computedSha !== approval.payloadSha256) errors.push("Approval payload SHA-256 mismatch (tampered).");
  if (approval.payload.sealId !== opts.expectedSealId) errors.push("Approval sealId mismatch.");
  if (approval.payload.sealSha256 !== opts.expectedSealSha256) errors.push("Approval sealSha256 mismatch.");
  if (approval.payload.origin !== opts.expectedOrigin) errors.push("Approval origin mismatch.");
  if (approval.payload.actionKind !== opts.expectedActionKind) errors.push("Approval actionKind mismatch.");
  if (normalizeLabel(approval.payload.canonicalVisibleLabel) !== normalizeLabel(opts.expectedVisibleLabel)) {
    errors.push(
      `WYSIWYS_LABEL_DRIFT: Approved '${approval.payload.canonicalVisibleLabel}', attempted '${opts.expectedVisibleLabel}'.`
    );
  }
  if (approval.payload.domPath !== opts.expectedDomPath) errors.push("Approval domPath mismatch.");
  if (approval.payload.formPayloadSha256 !== (opts.expectedFormPayloadSha256 ?? null)) {
    errors.push("WYSIWYS_FORM_PAYLOAD_DRIFT: Form payload digest differs from approved form.");
  }

  const now = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(approval.payload.issuedAt);
  const expiresMs = Date.parse(approval.payload.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    errors.push("Invalid issuedAt/expiresAt timestamp.");
  } else {
    if (issuedMs > now + MAX_CLOCK_SKEW_MS) errors.push("Approval issuedAt is in the future beyond allowed skew.");
    if (expiresMs <= issuedMs) errors.push("Approval expiresAt must be after issuedAt.");
    if (expiresMs - issuedMs > MAX_APPROVAL_TTL_MS) errors.push("Approval TTL exceeds 15-minute maximum.");
    if (now > expiresMs) errors.push("Approval token expired.");
  }

  try {
    const pubBytes = hexToBytes(approval.publicKeyHex);
    const computedFp = await sha256Hex(pubBytes);
    if (computedFp !== approval.keyFingerprint) errors.push("Approver key fingerprint mismatch.");
    if (!/^[0-9a-f]{64}$/i.test(opts.pinnedApproverFingerprint)) {
      errors.push("Pinned approver fingerprint must be an exact 64-hex SHA-256 digest.");
    } else if (computedFp.toLowerCase() !== opts.pinnedApproverFingerprint.toLowerCase()) {
      errors.push("Untrusted approver key: fingerprint does not match pin.");
    }

    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = hexToBytes(approval.signatureHex);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const sigInput = domainApprovalBytes(approval.payload);
    const dataCopy = new Uint8Array(sigInput.byteLength);
    dataCopy.set(sigInput);
    const sigOk = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
    if (!sigOk) errors.push("Ed25519 UI approval signature invalid.");
  } catch (err) {
    errors.push(`Crypto error: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, errors };
}
