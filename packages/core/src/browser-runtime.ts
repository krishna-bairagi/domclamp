import { normalizeLabel } from "./canonical.ts";
import { parseCssColor } from "./contrast.ts";
import { computeDisplacementPx, computeInsetFivePoints, computeIoU } from "./geometry.ts";
import { auditDomVisibility } from "./sanitizer.ts";
import type {
  DomElementObservation,
  DomSanitizeReport,
  DomTextNodeSnapshot,
  HitTestSample,
  OpaqueSurfaceFlags,
  Rect,
  RgbaColor,
  VisibilityAuditPolicy,
  WitnessSeal,
} from "./types.ts";

const DOC_GEN_SYMBOL = Symbol.for("domclamp.docGeneration");

function getDocumentGeneration(doc: Document): number {
  const holder = doc as unknown as Record<symbol, number | undefined>;
  if (typeof holder[DOC_GEN_SYMBOL] !== "number") {
    holder[DOC_GEN_SYMBOL] = Math.floor(Date.now() % 1_000_000_000) + 1;
  }
  return holder[DOC_GEN_SYMBOL]!;
}

/** Computes a deterministic CSS DOM path for an Element inside a real W3C browser Document. */
export function buildElementDomPath(el: Element): string {
  const parts: string[] = [];
  let cur: Element | null = el;
  while (cur && parts.length < 16) {
    const tag = cur.tagName.toLowerCase();
    if (cur.id) {
      parts.unshift(`${tag}#${cur.id}`);
      break;
    }
    let nth = 1;
    let sib = cur.previousElementSibling;
    while (sib) {
      if (sib.tagName === cur.tagName) nth++;
      sib = sib.previousElementSibling;
    }
    parts.unshift(`${tag}:nth-of-type(${nth})`);
    cur = cur.parentElement;
  }
  return parts.join(" > ");
}

function collectBackdropLayers(el: Element, win: Window): { layers: RgbaColor[]; unparseable: boolean } {
  const layers: RgbaColor[] = [];
  let unparseable = false;
  let cur: Element | null = el;
  while (cur) {
    const cs = win.getComputedStyle(cur);
    const rawBg = cs.backgroundColor;
    if (rawBg && rawBg !== "transparent") {
      const bg = parseCssColor(rawBg);
      if (!bg) {
        unparseable = true;
      } else if (bg.a > 0) {
        layers.unshift(bg);
      }
    }
    cur = cur.parentElement;
  }
  return { layers, unparseable };
}

function collectOpacityChain(el: Element, win: Window): number[] {
  const chain: number[] = [];
  let cur: Element | null = el;
  while (cur) {
    const cs = win.getComputedStyle(cur);
    const op = parseFloat(cs.opacity);
    chain.unshift(Number.isFinite(op) ? op : 1);
    cur = cur.parentElement;
  }
  return chain;
}

function hasRasterBgImage(el: Element, win: Window): boolean {
  let cur: Element | null = el;
  while (cur) {
    const bgImg = win.getComputedStyle(cur).backgroundImage;
    if (bgImg && bgImg !== "none") return true;
    cur = cur.parentElement;
  }
  return false;
}

function hasAncestor3dTransform(el: Element, win: Window): boolean {
  let cur: Element | null = el;
  while (cur) {
    const cs = win.getComputedStyle(cur);
    if (cs.transform && cs.transform.startsWith("matrix3d(")) return true;
    cur = cur.parentElement;
  }
  return false;
}

function isClippedZeroByAncestor(el: Element, win: Window): boolean {
  let cur: Element | null = el;
  while (cur) {
    const cs = win.getComputedStyle(cur);
    const r = cur.getBoundingClientRect();
    if ((cs.overflow === "hidden" || cs.overflow === "clip") && (r.width <= 1 || r.height <= 1)) {
      return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

function computeElementVisibleLabel(el: Element): string {
  const tag = el.tagName.toLowerCase();
  if (tag === "input") {
    const inp = el as HTMLInputElement;
    if (inp.type === "submit" || inp.type === "button" || inp.type === "reset") {
      return normalizeLabel(inp.value || inp.getAttribute("aria-label") || "");
    }
  }
  const inner = normalizeLabel((el as HTMLElement).innerText ?? el.textContent ?? "");
  if (inner) return inner;
  const imgAlt = el.querySelector?.("img[alt]")?.getAttribute("alt");
  if (imgAlt) return normalizeLabel(imgAlt);
  return "";
}

/**
 * Observes a REAL W3C DOM Element using live `getBoundingClientRect()`,
 * live 5-point `document.elementsFromPoint()` compositor hit-testing,
 * `el.form` / `el.formAction` destination resolution (P1-4), `<input type="submit" value>` labels (P1-9),
 * per-document generation Symbol, and ancestor opaque-surface detection!
 */
export function observeLiveDomElement(
  el: Element,
  opts: {
    win?: Window;
    frameId?: string;
    docGeneration?: number;
    tabId?: string;
    contextAnchors?: Record<string, string>;
    recentFrameRects?: Rect[];
    pendingLayoutShiftScore?: number;
    observedAtMs?: number;
  } = {}
): DomElementObservation {
  const win = opts.win ?? window;
  const doc = el.ownerDocument;
  const rawRect = el.getBoundingClientRect();
  const rect: Rect = {
    x: Math.round(rawRect.left * 100) / 100,
    y: Math.round(rawRect.top * 100) / 100,
    width: Math.round(rawRect.width * 100) / 100,
    height: Math.round(rawRect.height * 100) / 100,
  };

  const points = computeInsetFivePoints(rect);
  const hitTestSamples: HitTestSample[] = points.map((pt) => {
    const stack = typeof doc.elementsFromPoint === "function" ? doc.elementsFromPoint(pt.x, pt.y) : [];
    const top = stack[0] ?? null;
    const matches = Boolean(top && (top === el || el.contains(top)));
    const topCs = top ? win.getComputedStyle(top) : null;
    return {
      point: pt,
      topElementId: top?.id || top?.getAttribute("data-domclamp-id") || top?.tagName.toLowerCase() || null,
      topElementRole: top?.getAttribute("role") ?? null,
      topElementTag: top?.tagName.toLowerCase() ?? null,
      matchesTargetOrDescendant: matches,
      occluderOpacity: topCs ? parseFloat(topCs.opacity) : undefined,
      occluderZIndex: topCs && topCs.zIndex !== "auto" ? parseInt(topCs.zIndex, 10) : undefined,
    };
  });

  const tag = el.tagName.toLowerCase();
  const opaque: OpaqueSurfaceFlags = {
    isCanvasOrWebgl: tag === "canvas",
    has3dTransform: hasAncestor3dTransform(el, win),
    isCrossOriginIframe: tag === "iframe",
    hasRasterBackgroundImage: false,
  };

  // Resolve real submit destination via el.formAction OR el.form.action (P1-4!)
  const submitter = el as Partial<HTMLButtonElement>;
  const form = submitter.form ?? el.closest("form");
  const rawAction = el.getAttribute("formaction") || form?.getAttribute("action") || null;
  let formActionOrigin: string | null = null;
  if (rawAction) {
    try {
      formActionOrigin = new URL(rawAction, win.location.href).origin;
    } catch {
      formActionOrigin = null;
    }
  }

  const nodeId = el.id || el.getAttribute("data-domclamp-id") || buildElementDomPath(el);
  const visibleText = computeElementVisibleLabel(el);
  const accessibleName = normalizeLabel(el.getAttribute("aria-label") || el.getAttribute("title") || visibleText);

  return {
    origin: win.location.origin,
    routePath: win.location.pathname,
    frameId: opts.frameId ?? "frame_main",
    docGeneration: opts.docGeneration ?? getDocumentGeneration(doc),
    tabId: opts.tabId ?? "tab_main",
    nodeId,
    tagName: tag,
    role: el.getAttribute("role") || (tag === "button" ? "button" : tag === "a" ? "link" : tag),
    visibleText,
    accessibleName,
    domPath: buildElementDomPath(el),
    formActionOrigin,
    rect,
    viewport: { width: win.innerWidth, height: win.innerHeight, dpr: win.devicePixelRatio || 1 },
    recentFrameRects: opts.recentFrameRects ?? [rect, rect],
    pendingLayoutShiftScore: opts.pendingLayoutShiftScore ?? 0,
    hitTestSamples,
    contextAnchors: opts.contextAnchors ?? {},
    opaque,
    observedAtMs: opts.observedAtMs ?? Date.now(),
  };
}

/** Walks a real W3C DOM subtree and runs `auditDomVisibility()` against live `getComputedStyle()` & `getBoundingClientRect()` (P1-10 hardened). */
export async function auditLiveDomSubtree(
  root: Element,
  policyOverrides: Partial<VisibilityAuditPolicy> = {},
  win: Window = window
): Promise<DomSanitizeReport> {
  const candidates = Array.from(root.querySelectorAll("*"));
  const snapshots: DomTextNodeSnapshot[] = [];
  const vp = { width: win.innerWidth, height: win.innerHeight, dpr: win.devicePixelRatio || 1 };

  for (let i = 0; i < candidates.length; i++) {
    const el = candidates[i]!;
    const directText = Array.from(el.childNodes)
      .filter((n) => n.nodeType === 3)
      .map((n) => n.textContent ?? "")
      .join(" ")
      .trim();
    const ariaLabel = el.getAttribute("aria-label") ?? undefined;
    const ariaDescription = el.getAttribute("aria-description") ?? undefined;
    const titleAttr = el.getAttribute("title") ?? undefined;
    if (!directText && !ariaLabel && !ariaDescription && !titleAttr) continue;

    const cs = win.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    const parsedFg = parseCssColor(cs.color);
    const { layers: backdropLayers, unparseable: backdropColorUnparseable } = collectBackdropLayers(el, win);
    const className = typeof el.className === "string" ? el.className : "";
    const textIndentPx = parseFloat(cs.textIndent);
    const webkitFill = cs.getPropertyValue("-webkit-text-fill-color") || undefined;

    snapshots.push({
      nodeId: el.id || el.getAttribute("data-domclamp-id") || `node_${i}`,
      tagName: el.tagName.toLowerCase(),
      visibleText: directText,
      ariaLabel,
      ariaDescription,
      titleAttr,
      ariaHidden: el.getAttribute("aria-hidden") === "true",
      display: cs.display,
      visibility: cs.visibility,
      clipPath: cs.clipPath,
      overflowClippedZero: isClippedZeroByAncestor(el, win),
      fontSizePx: parseFloat(cs.fontSize) || 0,
      opacityChain: collectOpacityChain(el, win),
      textColor: parsedFg ?? { r: 0, g: 0, b: 0, a: 1 },
      backdropLayers,
      colorUnparseable: parsedFg === null,
      backdropColorUnparseable,
      hasRasterBackgroundImage: hasRasterBgImage(el, win),
      textIndentPx: Number.isFinite(textIndentPx) ? textIndentPx : undefined,
      filter: cs.filter && cs.filter !== "none" ? cs.filter : undefined,
      mixBlendMode: cs.mixBlendMode && cs.mixBlendMode !== "normal" ? cs.mixBlendMode : undefined,
      webkitTextFillColor: webkitFill,
      rect: { x: r.left, y: r.top, width: r.width, height: r.height },
      viewport: vp,
      visuallyHiddenClass: /\b(sr-only|visually-hidden)\b/i.test(className),
    });
  }

  return auditDomVisibility(snapshots, policyOverrides);
}

/**
 * Invariant #1 — Hardened Synchronous Capture-Phase Event Delivery Lock (P1-8):
 * - Covers pointerdown, pointerup, mousedown, mouseup, click, dblclick, auxclick, submit, and Enter/Space keydown.
 * - Checks `SubmitEvent.submitter`, seal expiry, origin, AND optional exact DOM `Element` object reference!
 */
export function installCapturePhaseDeliveryGuard(
  win: Window,
  getActiveSeal: () => WitnessSeal | null,
  onBlocked?: (detail: { reason: string; sealId: string; actualNodeId: string; iou: number; driftPx: number }) => void,
  opts: { minIoU?: number; maxDisplacementPx?: number; getSealedElement?: () => Element | null } = {}
): () => void {
  const minIoU = opts.minIoU ?? 0.8;
  const maxDisp = opts.maxDisplacementPx ?? 8;

  const handler = (ev: Event) => {
    const seal = getActiveSeal();
    if (!seal) return;
    if (ev.type === "keydown") {
      const key = (ev as KeyboardEvent).key;
      if (key !== "Enter" && key !== " ") return;
    }

    const nowMs = Date.now();
    if (nowMs > seal.expiresAtMs || win.location.origin !== seal.origin) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      onBlocked?.({ reason: "CAPTURE_PHASE_SEAL_EXPIRED_OR_ORIGIN", sealId: seal.sealId, actualNodeId: "unknown", iou: 0, driftPx: 0 });
      return;
    }

    const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
    const submitter = ev.type === "submit" ? (ev as SubmitEvent).submitter : null;
    const rawTarget = (submitter ?? path[0] ?? ev.target) as Element | null;
    if (!rawTarget || typeof rawTarget.getBoundingClientRect !== "function") return;

    const targetEl = rawTarget.closest?.("[data-domclamp-id], button, a, input, [role]") ?? rawTarget;
    const sealedEl = opts.getSealedElement?.() ?? null;
    const sameElementRef = sealedEl ? targetEl === sealedEl || sealedEl.contains(targetEl) : true;
    const actualId = targetEl.id || targetEl.getAttribute?.("data-domclamp-id") || buildElementDomPath(targetEl);
    const r = targetEl.getBoundingClientRect();
    const liveRect: Rect = { x: r.left, y: r.top, width: r.width, height: r.height };
    const iou = computeIoU(seal.rect, liveRect);
    const driftPx = computeDisplacementPx(seal.rect, liveRect);
    const actualLabel = computeElementVisibleLabel(targetEl);

    if (
      !sameElementRef ||
      actualId !== seal.nodeId ||
      actualLabel !== seal.canonicalVisibleLabel ||
      !(iou >= minIoU) ||
      !(driftPx <= maxDisp)
    ) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      onBlocked?.({
        reason: !sameElementRef || actualId !== seal.nodeId ? "CAPTURE_PHASE_TARGET_SWAP" : "CAPTURE_PHASE_GEOMETRY_DRIFT",
        sealId: seal.sealId,
        actualNodeId: actualId,
        iou,
        driftPx,
      });
    }
  };

  const events = ["pointerdown", "pointerup", "mousedown", "mouseup", "click", "dblclick", "auxclick", "submit", "keydown"];
  for (const type of events) {
    win.addEventListener(type, handler, { capture: true });
  }
  return () => {
    for (const type of events) {
      win.removeEventListener(type, handler, { capture: true });
    }
  };
}
