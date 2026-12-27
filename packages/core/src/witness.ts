import { canonicalJson, normalizeLabel, sha256Hex } from "./canonical.ts";
import { computeDisplacementPx, computeIoU, isLayoutStableAcrossFrames, isPointInsideRect, isValidRect } from "./geometry.ts";
import { bytesToHex, hexToBytes, type Ed25519KeyPairHex } from "./receipts.ts";
import type {
  ActionKind,
  ClampEvaluationResult,
  ClampPolicy,
  ClipboardProvenance,
  DenyReasonCode,
  DomElementObservation,
  OpaqueSurfaceReason,
  SignedWysiwysUiApproval,
  WitnessSeal,
} from "./types.ts";
import { verifyWysiwysUiApproval } from "./wysiwys.ts";

const OBS_DOMAIN = "domclamp.obs.v1:";
const MAX_SEAL_TTL_MS = 60_000;
const REQUIRED_HIT_LABELS = ["center", "top-left", "top-right", "bottom-left", "bottom-right"] as const;
const BIDI_CONTROL_RX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
const INVISIBLE_CF_RX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u034F\u180E\u{E0000}-\u{E007F}]/gu;

/** Minimal UTS #39 confusable skeleton for Latin look-alikes (Cyrillic/Greek) defeating homoglyph bypasses (P1-1). */
const CONFUSABLE_MAP: Record<string, string> = {
  "\u0430": "a", "\u0410": "a", "\u03B1": "a",
  "\u0435": "e", "\u0415": "e", "\u03B5": "e",
  "\u043E": "o", "\u041E": "o", "\u03BF": "o",
  "\u0440": "p", "\u0420": "p", "\u03C1": "p",
  "\u0441": "c", "\u0421": "c",
  "\u0445": "x", "\u0425": "x", "\u03C7": "x",
  "\u0443": "y", "\u0423": "y",
  "\u0456": "i", "\u0406": "i", "\u03B9": "i",
  "\u043A": "k", "\u041A": "k", "\u03BA": "k",
  "\u0442": "t", "\u0422": "t", "\u03C4": "t",
  "\u043C": "m", "\u041C": "m",
  "\u043D": "h", "\u041D": "h",
  "\u0432": "b", "\u0412": "b",
};

function skeletonizeLabel(raw: string): string {
  const stripped = normalizeLabel(raw).replace(INVISIBLE_CF_RX, "");
  let out = "";
  for (const ch of stripped) {
    out += CONFUSABLE_MAP[ch] ?? ch;
  }
  return out.toLowerCase();
}

export const DEFAULT_CLAMP_POLICY: ClampPolicy = {
  minIoU: 0.8,
  maxDisplacementPx: 8,
  minHitTestConsensus: 5,
  maxPendingCls: 0.01,
  requireTwoStableFrames: true,
  maxFrameJitterPx: 1.5,
  sealTtlMs: 15_000,
  requireApprovalForDestructive: true,
  destructiveKeywords: [
    "delete",
    "destroy",
    "drop",
    "wipe",
    "purge",
    "wire",
    "transfer",
    "send $",
    "payout",
    "revoke",
    "terminate",
    "production",
    "approve wire",
    "confirm payment",
  ],
  failClosedOnOpaque: true,
  blockCrossOriginClipboardPaste: true,
};

/** Signs a DOM observation with a trusted CDP/extension observer keypair so an untrusted agent cannot forge T1 evidence (P0-1). */
export async function signDomObservation(
  obs: DomElementObservation,
  keyPair: Ed25519KeyPairHex
): Promise<DomElementObservation> {
  const { observerSignature: _ignored, ...clean } = obs;
  const bytes = new TextEncoder().encode(OBS_DOMAIN + canonicalJson(clean));
  const privBytes = hexToBytes(keyPair.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const key = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const dataCopy = new Uint8Array(bytes.byteLength);
  dataCopy.set(bytes);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, dataCopy));
  return {
    ...clean,
    observerSignature: {
      publicKeyHex: keyPair.publicKeyHex,
      keyFingerprint: keyPair.fingerprint,
      signatureHex: bytesToHex(sig),
    },
  };
}

export async function verifyDomObservationSignature(
  obs: DomElementObservation,
  pinnedObserverFingerprint: string
): Promise<boolean> {
  if (!obs.observerSignature) return false;
  if (!/^[0-9a-f]{64}$/i.test(pinnedObserverFingerprint)) return false;
  try {
    const { observerSignature, ...clean } = obs;
    const pubBytes = hexToBytes(observerSignature.publicKeyHex);
    if (pubBytes.length !== 32) return false;
    const fp = await sha256Hex(pubBytes);
    if (fp !== observerSignature.keyFingerprint || fp.toLowerCase() !== pinnedObserverFingerprint.toLowerCase()) {
      return false;
    }
    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = hexToBytes(observerSignature.signatureHex);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const bytes = new TextEncoder().encode(OBS_DOMAIN + canonicalJson(clean));
    const dataCopy = new Uint8Array(bytes.byteLength);
    dataCopy.set(bytes);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
  } catch {
    return false;
  }
}

function buildSealBody(seal: Omit<WitnessSeal, "sealSha256">) {
  const base: Record<string, unknown> = {
    schemaVersion: seal.schemaVersion,
    sealId: seal.sealId,
    origin: seal.origin,
    routePath: seal.routePath,
    frameId: seal.frameId,
    docGeneration: seal.docGeneration,
    tabId: seal.tabId,
    nodeId: seal.nodeId,
    backendNodeId: seal.backendNodeId,
    tagName: seal.tagName,
    role: seal.role,
    canonicalVisibleLabel: seal.canonicalVisibleLabel,
    canonicalAccessibleName: seal.canonicalAccessibleName,
    domPath: seal.domPath,
    formActionOrigin: seal.formActionOrigin ?? null,
    rect: seal.rect,
    contextAnchors: seal.contextAnchors,
    sealedAtMs: seal.sealedAtMs,
    expiresAtMs: seal.expiresAtMs,
  };
  return base;
}

/** Mints a deterministic RFC 8785 WitnessSeal binding the observed DOM target at T0 with UUID & bounded TTL (P0-2, P0-3). */
export async function sealDomWitness(
  obs: DomElementObservation,
  opts: { sealId?: string; sealTtlMs?: number; sealedAtMs?: number } = {}
): Promise<WitnessSeal> {
  if (!isValidRect(obs.rect)) {
    throw new Error("INVALID_RECT_GEOMETRY: Cannot mint WitnessSeal over non-finite or out-of-range rect.");
  }
  const ttl = opts.sealTtlMs ?? DEFAULT_CLAMP_POLICY.sealTtlMs;
  if (typeof ttl !== "number" || !Number.isSafeInteger(ttl) || ttl <= 0 || ttl > MAX_SEAL_TTL_MS) {
    throw new Error(`INVALID_SEAL_TTL: sealTtlMs must be a safe integer in [1, ${MAX_SEAL_TTL_MS}], got ${JSON.stringify(ttl)}.`);
  }
  const sealedAtMs = opts.sealedAtMs ?? obs.observedAtMs;
  if (typeof sealedAtMs !== "number" || !Number.isFinite(sealedAtMs)) {
    throw new Error("INVALID_SEAL_TIMESTAMP: sealedAtMs must be finite.");
  }

  const base: Omit<WitnessSeal, "sealSha256"> = {
    schemaVersion: "domclamp.seal.v1",
    sealId: opts.sealId ?? `seal_${crypto.randomUUID().slice(0, 12)}`,
    origin: obs.origin,
    routePath: obs.routePath,
    frameId: obs.frameId,
    docGeneration: obs.docGeneration,
    tabId: obs.tabId ?? "tab_main",
    nodeId: obs.nodeId,
    backendNodeId: obs.backendNodeId ?? null,
    tagName: obs.tagName.toLowerCase(),
    role: obs.role.toLowerCase(),
    canonicalVisibleLabel: normalizeLabel(obs.visibleText),
    canonicalAccessibleName: normalizeLabel(obs.accessibleName),
    domPath: obs.domPath,
    formActionOrigin: obs.formActionOrigin ?? null,
    rect: obs.rect,
    contextAnchors: obs.contextAnchors ?? {},
    sealedAtMs,
    expiresAtMs: sealedAtMs + ttl,
  };
  const sealSha256 = await sha256Hex(canonicalJson(buildSealBody(base)));
  return { ...base, sealSha256 };
}

export function isDestructiveUiLabel(label: string, accessibleName: string, keywords: string[]): boolean {
  const hay = `${skeletonizeLabel(label)} ${skeletonizeLabel(accessibleName)}`;
  return keywords.some((kw) => hay.includes(kw.toLowerCase()));
}

export interface VerifyClampActionOptions {
  actionKind: ActionKind;
  policy?: Partial<ClampPolicy>;
  clipboard?: ClipboardProvenance | null;
  approvalToken?: SignedWysiwysUiApproval;
  formPayloadSha256?: string | null;
  pinnedApproverFingerprint?: string;
  /** Optional Ed25519 fingerprint of trusted CDP/extension observer (P0-1) */
  trustedObserverFingerprint?: string;
  isNonceUsed?: (nonce: string) => boolean;
  /** Authoritative clock (daemon ALWAYS passes Date.now(); defaults to live.observedAtMs only in pure offline tests when explicitly valid, otherwise Date.now()!). */
  nowMs?: number;
  /** Max allowed clock skew between authoritative nowMs and live.observedAtMs (optional; enforced in daemon!). */
  maxClockSkewMs?: number;
}

/**
 * Pure Deterministic Zero-ML Two-Phase TOCTOU Clamp Verifier (All 19 Claude Opus Audit Fixes Applied):
 * `verdict = f(t0Seal, t1LiveObservation, policy)` — returns strict tri-state:
 * `WITNESSED_ALLOW | WITNESSED_DENY | OPAQUE_SURFACE_BLOCKED`.
 */
export async function verifyClampAction(
  seal: WitnessSeal,
  live: DomElementObservation,
  opts: VerifyClampActionOptions
): Promise<ClampEvaluationResult> {
  const policy: ClampPolicy = { ...DEFAULT_CLAMP_POLICY, ...opts.policy };
  const nowMs = opts.nowMs ?? Date.now();
  const reasons: DenyReasonCode[] = [];
  const opaqueReasons: OpaqueSurfaceReason[] = [];

  // 0. Recompute & verify sealSha256 (P1-7: blocks SQLite seal_json row tampering!)
  const { sealSha256: claimedSealSha, ...sealWithoutSha } = seal;
  let computedSealSha = "";
  try {
    computedSealSha = await sha256Hex(canonicalJson(buildSealBody(sealWithoutSha)));
  } catch {
    reasons.push("SEAL_HASH_TAMPERED");
  }
  if (!computedSealSha || computedSealSha !== claimedSealSha) {
    reasons.push("SEAL_HASH_TAMPERED");
  }

  // 0b. Optional trusted observer Ed25519 verification (P0-1)
  if (opts.trustedObserverFingerprint) {
    const obsValid = await verifyDomObservationSignature(live, opts.trustedObserverFingerprint);
    if (!obsValid) reasons.push("UNTRUSTED_OBSERVER");
  }

  // 0c. Strict rect validity (P1-6: NaN / Infinity / 1e200 overflow fail-closed!)
  const rectsValid = isValidRect(seal.rect) && isValidRect(live.rect);
  const iou = rectsValid ? computeIoU(seal.rect, live.rect) : 0;
  const displacementPx = rectsValid ? computeDisplacementPx(seal.rect, live.rect) : 999_999;
  if (!rectsValid) {
    reasons.push("INVALID_RECT_GEOMETRY");
  }

  // 1. Invariant #2 — Fail-closed Opaque Surface accounting (NEVER silently ALLOW!)
  if (live.opaque?.missingNode) opaqueReasons.push("MISSING_DOM_NODE");
  if (live.opaque?.isCrossOriginIframe) opaqueReasons.push("CROSS_ORIGIN_IFRAME");
  if (live.opaque?.isClosedShadowRoot) opaqueReasons.push("CLOSED_SHADOW_ROOT");
  if (live.opaque?.isCanvasOrWebgl) opaqueReasons.push("CANVAS_OR_WEBGL");
  if (live.opaque?.has3dTransform) opaqueReasons.push("TRANSFORM_3D_MATRIX");
  if (live.opaque?.hasRasterBackgroundImage) opaqueReasons.push("RASTER_BG_IMAGE_CONTRAST_UNVERIFIED");

  const samples = Array.isArray(live.hitTestSamples) ? live.hitTestSamples : [];
  const hitTestTotal = samples.length;
  const hitTestPassed = samples.filter((s) => s.matchesTargetOrDescendant).length;
  const stableFramesOk = policy.requireTwoStableFrames
    ? isLayoutStableAcrossFrames(live.recentFrameRects, policy.maxFrameJitterPx)
    : true;

  if (opaqueReasons.length > 0 && policy.failClosedOnOpaque) {
    return {
      verdict: "OPAQUE_SURFACE_BLOCKED",
      allowed: false,
      actionKind: opts.actionKind,
      sealId: seal.sealId,
      reasons: ["OPAQUE_SURFACE_BLOCKED"],
      opaqueReasons,
      iou,
      displacementPx,
      hitTestPassed,
      hitTestTotal,
      stableFramesOk,
      message: `OPAQUE_SURFACE_BLOCKED: Cannot deterministically witness DOM target (${opaqueReasons.join(", ")}). Failing closed.`,
      evaluatedAtMs: nowMs,
    };
  }

  // 2. Authoritative clock & seal expiration check (P0-2)
  if (!Number.isFinite(seal.expiresAtMs) || !(nowMs <= seal.expiresAtMs)) {
    reasons.push("SEAL_EXPIRED");
  }
  if (
    opts.maxClockSkewMs !== undefined &&
    (!Number.isFinite(live.observedAtMs) || Math.abs(nowMs - live.observedAtMs) > opts.maxClockSkewMs)
  ) {
    reasons.push("STALE_OBSERVATION_CLOCK");
  }

  // 3. Invariant #4 — Origin, Tab, Frame, Form-Action & Context-Anchor isolation (P1-3, P1-4)
  if (live.origin !== seal.origin || (live.tabId ?? "tab_main") !== seal.tabId || live.frameId !== seal.frameId) {
    reasons.push("ORIGIN_BOUNDARY_VIOLATION");
  }
  const liveFormAction = live.formActionOrigin ?? null;
  const sealedFormAction = seal.formActionOrigin ?? null;
  if (
    (opts.actionKind === "submit" || opts.actionKind === "click") &&
    ((liveFormAction && liveFormAction !== seal.origin) || liveFormAction !== sealedFormAction)
  ) {
    reasons.push("ORIGIN_BOUNDARY_VIOLATION");
  }
  if (live.docGeneration !== seal.docGeneration) {
    reasons.push("DOCUMENT_GENERATION_MISMATCH");
  }

  const liveAnchors = live.contextAnchors ?? {};
  for (const [k, expectedVal] of Object.entries(seal.contextAnchors)) {
    if (liveAnchors[k] !== expectedVal) {
      reasons.push("CONTEXT_ANCHOR_DRIFT");
      break;
    }
  }

  // Cross-origin clipboard paste fence (P1-5: missing clipboard provenance denies fail-closed!)
  if (opts.actionKind === "paste" && policy.blockCrossOriginClipboardPaste) {
    if (!opts.clipboard || (opts.clipboard.sensitiveSource && opts.clipboard.sourceOrigin !== live.origin)) {
      reasons.push("CROSS_ORIGIN_CLIPBOARD_BLOCK");
    }
  }

  // 4. Invariant #1 — 2-frame layout stability & pending CLS check
  const pendingCls = live.pendingLayoutShiftScore ?? 0;
  if (!stableFramesOk || !Number.isFinite(pendingCls) || !(pendingCls <= policy.maxPendingCls)) {
    reasons.push("LAYOUT_UNSTABLE_PENDING_CLS");
  }

  // 5. TOCTOU Bounding-Box Kinematics (P1-6: inverted >= / <= catches NaN!)
  if (!(iou >= policy.minIoU) || !(displacementPx <= policy.maxDisplacementPx)) {
    reasons.push("TOCTOU_LAYOUT_SHIFT_ABORT");
  }

  // 6. Strict 5-Point Compositor Hit-Test Consensus & Point-In-Rect Validation (P1-2)
  const seenLabels = new Set(samples.map((s) => s.point?.label));
  const hasAllFiveLabels = REQUIRED_HIT_LABELS.every((lbl) => seenLabels.has(lbl));
  const allPointsInRect = rectsValid && samples.every((s) => s.point && isPointInsideRect(s.point, live.rect));
  if (
    hitTestTotal !== 5 ||
    !hasAllFiveLabels ||
    !allPointsInRect ||
    hitTestPassed < policy.minHitTestConsensus
  ) {
    reasons.push("COMPOSITOR_OCCLUSION_CLICKJACK");
  }

  // 7. Live Identity & Label Invariance incl. routePath, tagName, domPath & backendNodeId (P1-3)
  const liveLabel = normalizeLabel(live.visibleText);
  const liveAxName = normalizeLabel(live.accessibleName);
  if (
    live.nodeId !== seal.nodeId ||
    live.routePath !== seal.routePath ||
    live.tagName.toLowerCase() !== seal.tagName ||
    live.domPath !== seal.domPath ||
    (seal.backendNodeId !== null && live.backendNodeId !== seal.backendNodeId) ||
    live.role.toLowerCase() !== seal.role ||
    liveLabel !== seal.canonicalVisibleLabel ||
    liveAxName !== seal.canonicalAccessibleName
  ) {
    reasons.push("TARGET_IDENTITY_DRIFT");
  }

  // 7b. BiDi override smuggling in button label -> instant DENY (P1-1)
  if (BIDI_CONTROL_RX.test(live.visibleText) || BIDI_CONTROL_RX.test(live.accessibleName)) {
    reasons.push("BIDI_LABEL_SMUGGLING");
  }

  // 8. WYSIWYS Ed25519 Approval Gate for Destructive UI Labels across ALL ActionKinds (P1-1)
  const isDestructive =
    policy.requireApprovalForDestructive &&
    isDestructiveUiLabel(liveLabel, liveAxName, policy.destructiveKeywords);

  if (isDestructive || opts.approvalToken) {
    if (!opts.approvalToken) {
      reasons.push("DESTRUCTIVE_APPROVAL_REQUIRED");
    } else if (!opts.pinnedApproverFingerprint) {
      reasons.push("WYSIWYS_APPROVAL_INVALID");
    } else if (!opts.approvalToken.payload || typeof opts.approvalToken.payload.nonce !== "string") {
      reasons.push("WYSIWYS_APPROVAL_INVALID");
    } else if (opts.isNonceUsed?.(opts.approvalToken.payload.nonce)) {
      reasons.push("APPROVAL_REPLAY_BLOCKED");
    } else {
      const check = await verifyWysiwysUiApproval(opts.approvalToken, {
        expectedSealId: seal.sealId,
        expectedSealSha256: computedSealSha || seal.sealSha256,
        expectedOrigin: live.origin,
        expectedActionKind: opts.actionKind,
        expectedVisibleLabel: liveLabel,
        expectedDomPath: live.domPath,
        expectedFormPayloadSha256: opts.formPayloadSha256 ?? null,
        pinnedApproverFingerprint: opts.pinnedApproverFingerprint,
        nowMs,
      });
      if (!check.valid) {
        reasons.push("WYSIWYS_APPROVAL_INVALID");
      }
    }
  }

  if (reasons.length > 0) {
    const uniq = Array.from(new Set(reasons));
    return {
      verdict: "WITNESSED_DENY",
      allowed: false,
      actionKind: opts.actionKind,
      sealId: seal.sealId,
      reasons: uniq,
      opaqueReasons: [],
      iou,
      displacementPx,
      hitTestPassed,
      hitTestTotal,
      stableFramesOk,
      message: `WITNESSED_DENY (${uniq.join(", ")}): IoU=${iou.toFixed(2)}, drift=${displacementPx.toFixed(1)}px, hit-test=${hitTestPassed}/${hitTestTotal}. Action aborted before delivery.`,
      evaluatedAtMs: nowMs,
    };
  }

  return {
    verdict: "WITNESSED_ALLOW",
    allowed: true,
    actionKind: opts.actionKind,
    sealId: seal.sealId,
    reasons: [],
    opaqueReasons: [],
    iou,
    displacementPx,
    hitTestPassed,
    hitTestTotal,
    stableFramesOk,
    message: `WITNESSED_ALLOW: Target '${liveLabel}' verified (IoU=${iou.toFixed(2)}, drift=${displacementPx.toFixed(1)}px, hit-test=${hitTestPassed}/${hitTestTotal}).`,
    evaluatedAtMs: nowMs,
  };
}
