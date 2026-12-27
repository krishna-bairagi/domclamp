import type { RgbaColor } from "./types.ts";

export const WHITE_BACKDROP: RgbaColor = { r: 255, g: 255, b: 255, a: 1 };

function clampByte(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.min(255, Math.max(0, n));
}

function clampAlpha(a: number): number {
  if (!Number.isFinite(a)) return 0;
  return Math.min(1, Math.max(0, a));
}

/**
 * Parses standard CSS color strings (`rgb(...)`, `rgba(...)`, `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `transparent`)
 * without requiring a browser canvas/DOM!
 */
export function parseCssColor(raw: string): RgbaColor | null {
  const s = raw.trim().toLowerCase();
  if (!s) return null;
  if (s === "transparent") return { r: 0, g: 0, b: 0, a: 0 };

  if (s.startsWith("#")) {
    const hex = s.slice(1);
    if (/^[0-9a-f]{3}$/.test(hex)) {
      return {
        r: parseInt(hex[0]! + hex[0]!, 16),
        g: parseInt(hex[1]! + hex[1]!, 16),
        b: parseInt(hex[2]! + hex[2]!, 16),
        a: 1,
      };
    }
    if (/^[0-9a-f]{4}$/.test(hex)) {
      return {
        r: parseInt(hex[0]! + hex[0]!, 16),
        g: parseInt(hex[1]! + hex[1]!, 16),
        b: parseInt(hex[2]! + hex[2]!, 16),
        a: parseInt(hex[3]! + hex[3]!, 16) / 255,
      };
    }
    if (/^[0-9a-f]{6}$/.test(hex)) {
      return {
        r: parseInt(hex.slice(0, 2), 16),
        g: parseInt(hex.slice(2, 4), 16),
        b: parseInt(hex.slice(4, 6), 16),
        a: 1,
      };
    }
    if (/^[0-9a-f]{8}$/.test(hex)) {
      return {
        r: parseInt(hex.slice(0, 2), 16),
        g: parseInt(hex.slice(2, 4), 16),
        b: parseInt(hex.slice(4, 6), 16),
        a: parseInt(hex.slice(6, 8), 16) / 255,
      };
    }
    return null;
  }

  const m = /^rgba?\(\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$/.exec(s);
  if (!m) return null;
  let alpha = 1;
  if (m[4] !== undefined) {
    alpha = m[4].endsWith("%") ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
  }
  return {
    r: clampByte(parseFloat(m[1]!)),
    g: clampByte(parseFloat(m[2]!)),
    b: clampByte(parseFloat(m[3]!)),
    a: clampAlpha(alpha),
  };
}

/**
 * Exact Porter-Duff `source-over` RGBA alpha compositing (`fg` over `bg`).
 * Walks real translucent stacking contexts instead of naive single-node color checks!
 */
export function compositeOver(fg: RgbaColor, bg: RgbaColor): RgbaColor {
  const aFg = clampAlpha(fg.a);
  const aBg = clampAlpha(bg.a);
  const aOut = aFg + aBg * (1 - aFg);
  if (aOut <= 0) return { r: 0, g: 0, b: 0, a: 0 };
  return {
    r: clampByte((fg.r * aFg + bg.r * aBg * (1 - aFg)) / aOut),
    g: clampByte((fg.g * aFg + bg.g * aBg * (1 - aFg)) / aOut),
    b: clampByte((fg.b * aFg + bg.b * aBg * (1 - aFg)) / aOut),
    a: aOut,
  };
}

/** Composites an ordered stack of RGBA background layers (bottom -> top) over a solid viewport backdrop. */
export function compositeBackdropStack(layers: RgbaColor[], base: RgbaColor = WHITE_BACKDROP): RgbaColor {
  let acc = base;
  for (const layer of layers) {
    acc = compositeOver(layer, acc);
  }
  return acc;
}

/** Exact W3C WCAG 2.x sRGB channel linearization & relative luminance L in [0, 1]. */
export function relativeLuminance(color: RgbaColor): number {
  const lin = (channel: number): number => {
    const s = clampByte(channel) / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(color.r) + 0.7152 * lin(color.g) + 0.0722 * lin(color.b);
}

/**
 * Exact W3C WCAG 2.x contrast ratio `(Lmax + 0.05) / (Lmin + 0.05)` in `[1.0, 21.0]`,
 * automatically compositing translucent foreground text over the effective backdrop first!
 */
export function wcagContrastRatio(fg: RgbaColor, effectiveBackdrop: RgbaColor): number {
  const solidBg = effectiveBackdrop.a < 1 ? compositeOver(effectiveBackdrop, WHITE_BACKDROP) : effectiveBackdrop;
  const solidFg = fg.a < 1 ? compositeOver(fg, solidBg) : fg;
  const l1 = relativeLuminance(solidFg);
  const l2 = relativeLuminance(solidBg);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}

/** Computes cumulative effective opacity along an ancestor opacity chain. */
export function effectiveOpacity(chain: number[]): number {
  if (chain.length === 0) return 1;
  let prod = 1;
  for (const o of chain) {
    prod *= clampAlpha(o);
  }
  return Math.round(prod * 10_000) / 10_000;
}
