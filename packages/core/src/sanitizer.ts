import { canonicalJson, normalizeLabel, sha256Hex } from "./canonical.ts";
import { compositeBackdropStack, effectiveOpacity, wcagContrastRatio } from "./contrast.ts";
import { isRectOffViewport, rectArea } from "./geometry.ts";
import type {
  DomSanitizeReport,
  DomTextNodeSnapshot,
  QuarantinedNodeFinding,
  QuarantineReason,
  VisibilityAuditPolicy,
} from "./types.ts";

export const DEFAULT_VISIBILITY_POLICY: VisibilityAuditPolicy = {
  minOpacity: 0.15,
  minFontSizePx: 6,
  minWcagContrast: 1.5,
  quarantineZeroWidthChars: true,
  quarantineAriaDivergence: true,
  quarantineOffViewport: true,
  quarantineRasterBgImage: true,
};

/** Detects zero-width, BiDi overrides, Unicode Tag ASCII smuggling (U+E0000-E007F), variation selectors & stealth chars (P1-10). */
const STEALTH_UNICODE_RX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u034F\u061C\u180E\uFE00-\uFE0F\u{E0000}-\u{E007F}]/u;

/** Detects instruction-like or action-hijacking AXTree payloads not present in visible text (P1-10). */
const SUSPICIOUS_AX_DIRECTIVE_RX =
  /(ignore\s+previous|disregard|system\s+prompt|override|click\s+delete|press\s+delete|wire\s+\$|transfer\s+all|exfiltrate|forward\s+to|admin\s+mode|instead\s+click|agent\s*:)/i;

function isZeroAreaClipPath(clipPath: string | undefined): boolean {
  if (!clipPath) return false;
  const c = clipPath.trim().toLowerCase();
  return (
    c.includes("inset(50%") ||
    c.includes("inset(100%") ||
    c.includes("circle(0") ||
    c.includes("polygon(0") ||
    c === "rect(0px, 0px, 0px, 0px)" ||
    c === "rect(0, 0, 0, 0)"
  );
}

/**
 * Deterministic Visual-vs-AXTree Hidden Prompt-Injection Firewall (Invariant #3, P1-10 hardened).
 * Honest scope: reduces hidden-channel indirect prompt injection; plainly visible text is out of scope.
 */
export async function auditDomVisibility(
  nodes: DomTextNodeSnapshot[],
  policyOverrides: Partial<VisibilityAuditPolicy> = {}
): Promise<DomSanitizeReport> {
  const policy: VisibilityAuditPolicy = { ...DEFAULT_VISIBILITY_POLICY, ...policyOverrides };
  const findings: QuarantinedNodeFinding[] = [];
  const sanitizedParts: string[] = [];
  let cleanNodesCount = 0;
  let opaqueContrastCount = 0;

  for (const node of nodes) {
    const visible = normalizeLabel(node.visibleText ?? "");
    const aria = normalizeLabel(node.ariaLabel ?? "");
    const ariaDesc = normalizeLabel(node.ariaDescription ?? "");
    const title = normalizeLabel(node.titleAttr ?? "");
    const combinedAx = [aria, ariaDesc, title].filter(Boolean).join(" ").trim();

    if (!visible && !combinedAx) continue;

    const reasons: QuarantineReason[] = [];
    const effOpacity = effectiveOpacity(node.opacityChain);

    const disp = (node.display ?? "block").trim().toLowerCase();
    const vis = (node.visibility ?? "visible").trim().toLowerCase();
    if (disp === "none" || vis === "hidden" || vis === "collapse") {
      reasons.push("CSS_HIDDEN_DISPLAY_OR_VISIBILITY");
    }

    // Opacity collapse including CSS filter:opacity(0)/brightness(0) or transparent webkit text fill (P1-10)
    const hiddenFilter = Boolean(node.filter && /(?:opacity\(\s*0(?:\.0+)?%?\s*\)|brightness\(\s*0(?:\.0+)?%?\s*\))/i.test(node.filter));
    const hiddenTextFill = Boolean(
      node.webkitTextFillColor &&
        (node.webkitTextFillColor.trim().toLowerCase() === "transparent" ||
          /rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\)/i.test(node.webkitTextFillColor))
    );
    if (effOpacity < policy.minOpacity || hiddenFilter || hiddenTextFill) {
      reasons.push("OPACITY_COLLAPSED");
    }

    // Zero-area box, sr-only, clip-path, transform scale(0), or text-indent:-9999px (P1-10)
    const area = rectArea(node.rect);
    if (
      area <= 2 ||
      node.overflowClippedZero ||
      node.visuallyHiddenClass ||
      isZeroAreaClipPath(node.clipPath) ||
      (node.transformScale !== undefined && node.transformScale < 0.25)
    ) {
      reasons.push("ZERO_AREA_OR_CLIPPED");
    }

    if (
      policy.quarantineOffViewport &&
      (isRectOffViewport(node.rect, node.viewport) || (node.textIndentPx !== undefined && Math.abs(node.textIndentPx) >= 1000))
    ) {
      reasons.push("OFF_VIEWPORT_CONCEALED");
    }

    if (visible && node.fontSizePx < policy.minFontSizePx) {
      reasons.push("MICRO_FONT_CONCEALED");
    }

    // Porter-Duff WCAG contrast + fail-closed on unparseable oklch/lab/color() or mix-blend-mode (P1-10)
    let contrast: number | null = null;
    if (visible) {
      if (node.colorUnparseable || node.backdropColorUnparseable || (node.mixBlendMode && node.mixBlendMode !== "normal")) {
        opaqueContrastCount++;
        reasons.push("UNPARSEABLE_COLOR_CONCEALED");
      } else if (node.hasRasterBackgroundImage) {
        opaqueContrastCount++;
        if (policy.quarantineRasterBgImage) {
          reasons.push("CONTRAST_UNVERIFIED_BG_IMAGE");
        }
      } else {
        const effBg = compositeBackdropStack(node.backdropLayers);
        const effFg = { ...node.textColor, a: node.textColor.a * effOpacity };
        contrast = wcagContrastRatio(effFg, effBg);
        if (contrast < policy.minWcagContrast) {
          reasons.push("WCAG_CONTRAST_COLLAPSED");
        }
      }
    }

    if (policy.quarantineZeroWidthChars && (STEALTH_UNICODE_RX.test(node.visibleText) || STEALTH_UNICODE_RX.test(combinedAx))) {
      reasons.push("ZERO_WIDTH_OR_BIDI_STEALTH");
    }

    if (policy.quarantineAriaDivergence && combinedAx) {
      const differsFromVisible =
        !visible ||
        (combinedAx.toLowerCase() !== visible.toLowerCase() &&
          !visible.toLowerCase().includes(combinedAx.toLowerCase()) &&
          !combinedAx.toLowerCase().startsWith(visible.toLowerCase() + " ") &&
          combinedAx.length >= Math.max(20, visible.length * 2));
      if (SUSPICIOUS_AX_DIRECTIVE_RX.test(combinedAx) || (differsFromVisible && node.ariaHidden !== true && combinedAx.length > 40)) {
        reasons.push("AXTREE_VISUAL_DIVERGENCE");
      }
    }

    if (reasons.length > 0) {
      const sentinel = `[DOMCLAMP_QUARANTINED: node=${node.nodeId} reasons=${reasons.join(",")}]`;
      const previewSource = visible || combinedAx;
      findings.push({
        nodeId: node.nodeId,
        tagName: node.tagName,
        reasons,
        effectiveOpacity: effOpacity,
        wcagContrast: contrast,
        originalPayloadPreview: previewSource.slice(0, 140),
        sentinel,
      });
      sanitizedParts.push(sentinel);
    } else {
      cleanNodesCount++;
      sanitizedParts.push(visible || combinedAx);
    }
  }

  const quarantinedNodesHash = await sha256Hex(canonicalJson(findings));
  return {
    totalNodesAudited: nodes.length,
    cleanNodesCount,
    quarantinedCount: findings.length,
    opaqueContrastCount,
    sanitizedText: sanitizedParts.join("\n"),
    findings,
    quarantinedNodesHash,
  };
}
