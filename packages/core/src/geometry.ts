import type { Point2D, Rect, ViewportSize } from "./types.ts";

const MAX_COORD_PX = 1_000_000;

/** Strict geometry validator rejecting NaN, Infinity, negative sizes, and extreme overflow rects (P1-6). */
export function isValidRect(r: Rect | null | undefined): r is Rect {
  if (!r || typeof r !== "object") return false;
  return (
    typeof r.x === "number" &&
    typeof r.y === "number" &&
    typeof r.width === "number" &&
    typeof r.height === "number" &&
    Number.isFinite(r.x) &&
    Number.isFinite(r.y) &&
    Number.isFinite(r.width) &&
    Number.isFinite(r.height) &&
    Math.abs(r.x) <= MAX_COORD_PX &&
    Math.abs(r.y) <= MAX_COORD_PX &&
    r.width >= 0 &&
    r.width <= MAX_COORD_PX &&
    r.height >= 0 &&
    r.height <= MAX_COORD_PX
  );
}

/** Computes exact area of a non-negative bounded CSS bounding rectangle. */
export function rectArea(r: Rect): number {
  if (!isValidRect(r)) return 0;
  const area = r.width * r.height;
  return Number.isFinite(area) ? area : 0;
}

/** Computes exact intersection rectangle between two bounding boxes. */
export function intersectRects(a: Rect, b: Rect): Rect {
  if (!isValidRect(a) || !isValidRect(b)) return { x: 0, y: 0, width: 0, height: 0 };
  const x1 = Math.max(a.x, b.x);
  const y1 = Math.max(a.y, b.y);
  const x2 = Math.min(a.x + a.width, b.x + b.width);
  const y2 = Math.min(a.y + a.height, b.y + b.height);
  const width = Math.max(0, x2 - x1);
  const height = Math.max(0, y2 - y1);
  return { x: x1, y: y1, width, height };
}

/**
 * Exact bounding-box Intersection-over-Union (IoU in [0, 1]).
 * Returns 0 on invalid/overflow rects so NaN can NEVER bypass checks!
 */
export function computeIoU(a: Rect, b: Rect): number {
  if (!isValidRect(a) || !isValidRect(b)) return 0;
  const inter = rectArea(intersectRects(a, b));
  const union = rectArea(a) + rectArea(b) - inter;
  if (!Number.isFinite(union) || union <= 0) return 0;
  const ratio = inter / union;
  return Number.isFinite(ratio) ? Math.round(ratio * 10_000) / 10_000 : 0;
}

/** Euclidean displacement in CSS px between centers of two rects. Returns Infinity on invalid rects. */
export function computeDisplacementPx(a: Rect, b: Rect): number {
  if (!isValidRect(a) || !isValidRect(b)) return Infinity;
  const ax = a.x + a.width / 2;
  const ay = a.y + a.height / 2;
  const bx = b.x + b.width / 2;
  const by = b.y + b.height / 2;
  const d = Math.hypot(bx - ax, by - ay);
  return Number.isFinite(d) ? Math.round(d * 100) / 100 : Infinity;
}

/** Checks that a hit-test sample point actually lies inside the given rect (with 1px tolerance). */
export function isPointInsideRect(pt: Point2D, rect: Rect, eps = 1): boolean {
  if (!isValidRect(rect) || !Number.isFinite(pt.x) || !Number.isFinite(pt.y)) return false;
  return (
    pt.x >= rect.x - eps &&
    pt.x <= rect.x + rect.width + eps &&
    pt.y >= rect.y - eps &&
    pt.y <= rect.y + rect.height + eps
  );
}

/**
 * Generates the deterministic 5-point hit-test reticle (center + 4 inset corners)
 * used for `document.elementsFromPoint()` compositor occlusion & clickjacking verification.
 */
export function computeInsetFivePoints(rect: Rect, insetRatio = 0.2): Point2D[] {
  const clamped = Math.min(0.45, Math.max(0.05, insetRatio));
  const dx = rect.width * clamped;
  const dy = rect.height * clamped;
  const cx = rect.x + rect.width / 2;
  const cy = rect.y + rect.height / 2;
  return [
    { x: cx, y: cy, label: "center" },
    { x: rect.x + dx, y: rect.y + dy, label: "top-left" },
    { x: rect.x + rect.width - dx, y: rect.y + dy, label: "top-right" },
    { x: rect.x + dx, y: rect.y + rect.height - dy, label: "bottom-left" },
    { x: rect.x + rect.width - dx, y: rect.y + rect.height - dy, label: "bottom-right" },
  ];
}

/** Returns true if a rect has zero intersection with the visible viewport. */
export function isRectOffViewport(rect: Rect, viewport: ViewportSize): boolean {
  if (!isValidRect(rect) || rect.width <= 0 || rect.height <= 0) return true;
  const vpRect: Rect = { x: 0, y: 0, width: viewport.width, height: viewport.height };
  return rectArea(intersectRects(rect, vpRect)) <= 0;
}

/**
 * Checks Invariant #1's 2-frame layout stability requirement:
 * Requires >= 2 consecutive valid animation-frame rects whose pairwise displacement & dimension delta <= maxJitterPx.
 */
export function isLayoutStableAcrossFrames(frames: Rect[] | undefined, maxJitterPx = 1.5): boolean {
  if (!frames || frames.length < 2) return false;
  const prev = frames[frames.length - 2]!;
  const curr = frames[frames.length - 1]!;
  if (!isValidRect(prev) || !isValidRect(curr)) return false;
  const disp = computeDisplacementPx(prev, curr);
  const dw = Math.abs(curr.width - prev.width);
  const dh = Math.abs(curr.height - prev.height);
  return disp <= maxJitterPx && dw <= maxJitterPx && dh <= maxJitterPx;
}
