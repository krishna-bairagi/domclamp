import { DEFAULT_CLAMP_POLICY, isDestructiveUiLabel } from "./witness.ts";
import type { ClampPolicy, SignedUiActionReceipt, TriStateVerdict } from "./types.ts";

export interface UiPolicyReplayOverrides {
  minIoU?: number;
  maxDisplacementPx?: number;
  minHitTestPassCount?: number;
  requireApprovalForDestructive?: boolean;
  additionalDestructiveKeywords?: string[];
  failClosedOnOpaque?: boolean;
}

export interface UiPolicyReplayEntry {
  receiptId: string;
  seq: number;
  origin: string;
  routePath: string;
  nodeId: string;
  canonicalVisibleLabel: string;
  originalVerdict: TriStateVerdict;
  projectedVerdict: TriStateVerdict;
  changed: boolean;
  reasons: string[];
}

export interface UiPolicyReplayReport {
  totalEvaluated: number;
  newlyBlocked: number;
  newlyAllowed: number;
  unchanged: number;
  effectivePolicy: {
    minIoU: number;
    maxDisplacementPx: number;
    minHitTestPassCount: number;
    requireApprovalForDestructive: boolean;
    destructiveKeywordsCount: number;
    failClosedOnOpaque: boolean;
  };
  entries: UiPolicyReplayEntry[];
}

/**
 * Historical UI Policy What-If Replay Engine (`domclamp replay` / `POST /api/replay`):
 * Replays recorded hash-chained UI Action Receipts from SQLite WAL against candidate tighter
 * geometry (IoU, displacement), hit-test consensus, opaque-surface, or destructive-keyword
 * policies BEFORE rolling out stricter browser-agent airlock rules!
 */
export function replayUiReceiptPolicy(
  receipts: SignedUiActionReceipt[],
  overrides: UiPolicyReplayOverrides = {},
  basePolicy: ClampPolicy = DEFAULT_CLAMP_POLICY
): UiPolicyReplayReport {
  const minIoU = overrides.minIoU ?? basePolicy.minIoU;
  const maxDisplacementPx = overrides.maxDisplacementPx ?? basePolicy.maxDisplacementPx;
  const minHitTestPassCount = overrides.minHitTestPassCount ?? 5;
  const requireApprovalForDestructive =
    overrides.requireApprovalForDestructive ?? basePolicy.requireApprovalForDestructive;
  const failClosedOnOpaque = overrides.failClosedOnOpaque ?? basePolicy.failClosedOnOpaque;
  const destructiveKeywords = [
    ...basePolicy.destructiveKeywords,
    ...(overrides.additionalDestructiveKeywords ?? []),
  ];

  const entries: UiPolicyReplayEntry[] = [];
  let newlyBlocked = 0;
  let newlyAllowed = 0;
  let unchanged = 0;

  for (const r of receipts) {
    const p = r.payload;
    const orig = p.verdict;
    const newReasons: string[] = [];

    if (p.opaqueReasons.length > 0 && failClosedOnOpaque) {
      const projected: TriStateVerdict = "OPAQUE_SURFACE_BLOCKED";
      const changed = orig !== projected;
      if (changed) {
        if (orig === "WITNESSED_ALLOW") newlyBlocked++;
      } else {
        unchanged++;
      }
      if (changed) {
        entries.push({
          receiptId: p.receiptId,
          seq: p.seq,
          origin: p.origin,
          routePath: p.routePath,
          nodeId: p.nodeId,
          canonicalVisibleLabel: p.canonicalVisibleLabel,
          originalVerdict: orig,
          projectedVerdict: projected,
          changed,
          reasons: [`Opaque surface (${p.opaqueReasons.join(", ")}) fails closed under candidate policy.`],
        });
      }
      continue;
    }

    if (p.iou < minIoU) {
      newReasons.push(`IoU ${p.iou.toFixed(3)} < candidate minIoU ${minIoU.toFixed(3)}.`);
    }
    if (p.displacementPx > maxDisplacementPx) {
      newReasons.push(`Displacement ${p.displacementPx.toFixed(1)}px > candidate maxDisplacementPx ${maxDisplacementPx}px.`);
    }
    if (p.hitTestPassed < minHitTestPassCount) {
      newReasons.push(`Hit-test consensus ${p.hitTestPassed}/${p.hitTestTotal} < candidate minimum ${minHitTestPassCount}/5.`);
    }
    if (
      requireApprovalForDestructive &&
      orig === "WITNESSED_ALLOW" &&
      !isDestructiveUiLabel(p.canonicalVisibleLabel, p.canonicalVisibleLabel, basePolicy.destructiveKeywords) &&
      isDestructiveUiLabel(p.canonicalVisibleLabel, p.canonicalVisibleLabel, destructiveKeywords)
    ) {
      newReasons.push(`Label '${p.canonicalVisibleLabel}' now matches added destructive keyword policy and requires WYSIWYS approval.`);
    }

    // Preserve non-geometry denials (context drift, origin violation, approval replay, etc.)
    const nonGeometryDenials = p.reasons.filter(
      (code) =>
        code !== "TOCTOU_LAYOUT_SHIFT_ABORT" &&
        code !== "COMPOSITOR_OCCLUSION_CLICKJACK" &&
        code !== "OPAQUE_SURFACE_BLOCKED"
    );

    let projected: TriStateVerdict;
    if (newReasons.length > 0 || nonGeometryDenials.length > 0) {
      projected = "WITNESSED_DENY";
    } else if (p.opaqueReasons.length > 0 && !failClosedOnOpaque) {
      projected = "WITNESSED_ALLOW";
      newReasons.push("Candidate policy relaxes failClosedOnOpaque (NOT recommended for production).");
    } else {
      projected = "WITNESSED_ALLOW";
    }

    const changed = projected !== orig;
    if (changed) {
      if (orig === "WITNESSED_ALLOW" && projected !== "WITNESSED_ALLOW") newlyBlocked++;
      else if (orig !== "WITNESSED_ALLOW" && projected === "WITNESSED_ALLOW") newlyAllowed++;
      entries.push({
        receiptId: p.receiptId,
        seq: p.seq,
        origin: p.origin,
        routePath: p.routePath,
        nodeId: p.nodeId,
        canonicalVisibleLabel: p.canonicalVisibleLabel,
        originalVerdict: orig,
        projectedVerdict: projected,
        changed,
        reasons: newReasons.length > 0 ? newReasons : [`Projected verdict changed ${orig} -> ${projected}.`],
      });
    } else {
      unchanged++;
    }
  }

  return {
    totalEvaluated: receipts.length,
    newlyBlocked,
    newlyAllowed,
    unchanged,
    effectivePolicy: {
      minIoU,
      maxDisplacementPx,
      minHitTestPassCount,
      requireApprovalForDestructive,
      destructiveKeywordsCount: destructiveKeywords.length,
      failClosedOnOpaque,
    },
    entries,
  };
}
