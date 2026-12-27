import {
  auditDomVisibility,
  DEFAULT_CLAMP_POLICY,
  evaluateDownloadArtifact,
  evaluateFileUploadPaths,
  evaluateNavigationTarget,
  sealDomWitness,
  verifyClampAction,
  type ActionKind,
  type ClampEvaluationResult,
  type ClampPolicy,
  type ClipboardProvenance,
  type DomElementObservation,
  type DomSanitizeReport,
  type DomTextNodeSnapshot,
  type DownloadPolicy,
  type DownloadVerdict,
  type FileUploadPolicy,
  type FileUploadVerdict,
  type NavigationPolicy,
  type NavigationVerdict,
  type QuintetLinks,
  type SignedUiActionReceipt,
  type SignedWysiwysUiApproval,
  type VisibilityAuditPolicy,
  type WitnessSeal,
} from "@domclamp/core";
import type { SqliteWitnessStore } from "./store.ts";

/** Structural Playwright Locator interface (zero runtime dependency on playwright-core). */
export interface PlaywrightLocatorLike {
  click(options?: { timeout?: number; force?: boolean }): Promise<void>;
  setInputFiles?(files: string | string[]): Promise<void>;
}

/** Structural Playwright Page interface (compatible with playwright / playwright-core Page). */
export interface PlaywrightPageLike {
  addInitScript(script: string | { content: string }): Promise<void>;
  evaluate<R, Arg = unknown>(pageFunction: ((arg: Arg) => R | Promise<R>) | string, arg?: Arg): Promise<R>;
  locator(selector: string): PlaywrightLocatorLike;
  goto?(url: string, options?: { timeout?: number; waitUntil?: string }): Promise<unknown>;
}

export interface ClampedPageOptions {
  policy?: Partial<ClampPolicy>;
  sealTtlMs?: number;
  tabId?: string;
  frameId?: string;
}

export interface ClampedClickOptions {
  seal?: WitnessSeal;
  actionKind?: ActionKind;
  approvalToken?: SignedWysiwysUiApproval;
  clipboard?: ClipboardProvenance | null;
  formPayloadSha256?: string | null;
  contextAnchors?: Record<string, string>;
  policy?: Partial<ClampPolicy>;
  quintetLinks?: QuintetLinks;
  clickTimeoutMs?: number;
}

export interface ClampedActionOutcome {
  allowed: boolean;
  clicked: boolean;
  guardIntercepted: boolean;
  guardReason: string | null;
  seal: WitnessSeal;
  observation: DomElementObservation;
  evaluation: ClampEvaluationResult;
  receipt: SignedUiActionReceipt;
}

/**
 * Injected into real Chromium via `page.addInitScript()` AND `page.evaluate()` so every click/submit
 * gets a synchronous capture-phase event delivery lock (blocks even sub-millisecond mid-click layout shifts!).
 */
export const DOMCLAMP_PLAYWRIGHT_INIT_SCRIPT = `
(() => {
  if (window.__domclampGuardInstalled) return;
  window.__domclampGuardInstalled = true;
  if (typeof window.__domclampDocGen !== "number") {
    window.__domclampDocGen = Math.floor(Date.now() % 1000000000) + 1;
  }
  const state = {
    armed: null,
    intercepted: false,
    reason: null,
  };
  function iou(a, b) {
    const x1 = Math.max(a.x, b.x);
    const y1 = Math.max(a.y, b.y);
    const x2 = Math.min(a.x + a.width, b.x + b.width);
    const y2 = Math.min(a.y + a.height, b.y + b.height);
    const inter = Math.max(0, x2 - x1) * Math.max(0, y2 - y1);
    const union = a.width * a.height + b.width * b.height - inter;
    return union <= 0 ? 0 : inter / union;
  }
  function disp(a, b) {
    const acx = a.x + a.width / 2, acy = a.y + a.height / 2;
    const bcx = b.x + b.width / 2, bcy = b.y + b.height / 2;
    return Math.hypot(bcx - acx, bcy - acy);
  }
  function onCapture(ev) {
    const g = state.armed;
    if (!g) return;
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) return;
    const el = document.querySelector(g.selector);
    if (!el || (el !== target && !el.contains(target))) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      state.intercepted = true;
      state.reason = "CAPTURE_GUARD_TARGET_MISMATCH";
      return;
    }
    const r = el.getBoundingClientRect();
    const cur = { x: r.left, y: r.top, width: r.width, height: r.height };
    if (iou(g.rect, cur) < g.minIoU || disp(g.rect, cur) > g.maxDisplacementPx) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      state.intercepted = true;
      state.reason = "CAPTURE_GUARD_MIDCLICK_LAYOUT_SHIFT";
    }
  }
  document.addEventListener("click", onCapture, { capture: true });
  document.addEventListener("submit", onCapture, { capture: true });
  window.__domclampGuard = {
    arm(spec) {
      state.armed = spec;
      state.intercepted = false;
      state.reason = null;
    },
    disarm() {
      const out = { intercepted: state.intercepted, reason: state.reason };
      state.armed = null;
      return out;
    },
  };
})();
`;

async function observeInBrowser(
  page: PlaywrightPageLike,
  selector: string,
  opts: { tabId: string; frameId: string; contextAnchors: Record<string, string> }
): Promise<DomElementObservation> {
  const obs = await page.evaluate<
    DomElementObservation | null,
    { selector: string; tabId: string; frameId: string; contextAnchors: Record<string, string> }
  >(
    ({ selector: sel, tabId, frameId, contextAnchors }) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      if (typeof (window as unknown as { __domclampDocGen?: number }).__domclampDocGen !== "number") {
        (window as unknown as { __domclampDocGen?: number }).__domclampDocGen =
          Math.floor(Date.now() % 1_000_000_000) + 1;
      }
      const docGeneration = (window as unknown as { __domclampDocGen: number }).__domclampDocGen;

      const buildPath = (node: Element): string => {
        const parts: string[] = [];
        let cur: Element | null = node;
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
      };

      const norm = (s: string) => s.normalize("NFKC").replace(/\s+/g, " ").trim();
      const raw = el.getBoundingClientRect();
      const rect = {
        x: Math.round(raw.left * 100) / 100,
        y: Math.round(raw.top * 100) / 100,
        width: Math.round(raw.width * 100) / 100,
        height: Math.round(raw.height * 100) / 100,
      };
      const insetX = Math.max(1, Math.min(rect.width * 0.15, rect.width / 4));
      const insetY = Math.max(1, Math.min(rect.height * 0.15, rect.height / 4));
      const points: { x: number; y: number; label: "center" | "top-left" | "top-right" | "bottom-left" | "bottom-right" }[] = [
        { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2, label: "center" },
        { x: rect.x + insetX, y: rect.y + insetY, label: "top-left" },
        { x: rect.x + rect.width - insetX, y: rect.y + insetY, label: "top-right" },
        { x: rect.x + insetX, y: rect.y + rect.height - insetY, label: "bottom-left" },
        { x: rect.x + rect.width - insetX, y: rect.y + rect.height - insetY, label: "bottom-right" },
      ];
      const hitTestSamples = points.map((point) => {
        const stack = document.elementsFromPoint(point.x, point.y);
        const top = stack[0] ?? null;
        const matches = Boolean(top && (top === el || el.contains(top)));
        const topCs = top ? window.getComputedStyle(top) : null;
        return {
          point,
          topElementId: top?.id || top?.getAttribute("data-domclamp-id") || top?.tagName.toLowerCase() || null,
          topElementRole: top?.getAttribute("role") ?? null,
          topElementTag: top?.tagName.toLowerCase() ?? null,
          matchesTargetOrDescendant: matches,
          occluderOpacity: topCs ? parseFloat(topCs.opacity) : undefined,
          occluderZIndex: topCs && topCs.zIndex !== "auto" ? parseInt(topCs.zIndex, 10) : undefined,
        };
      });

      const tag = el.tagName.toLowerCase();
      let has3d = false;
      let cur: Element | null = el;
      while (cur) {
        const tr = window.getComputedStyle(cur).transform;
        if (tr && tr.startsWith("matrix3d(")) {
          has3d = true;
          break;
        }
        cur = cur.parentElement;
      }

      const submitter = el as Partial<HTMLButtonElement>;
      const form = submitter.form ?? el.closest("form");
      const rawAction = el.getAttribute("formaction") || form?.getAttribute("action") || null;
      let formActionOrigin: string | null = null;
      if (rawAction) {
        try {
          formActionOrigin = new URL(rawAction, window.location.href).origin;
        } catch {
          formActionOrigin = null;
        }
      }

      let visibleText = "";
      if (tag === "input") {
        const inp = el as HTMLInputElement;
        if (inp.type === "submit" || inp.type === "button" || inp.type === "reset") {
          visibleText = norm(inp.value || inp.getAttribute("aria-label") || "");
        }
      }
      if (!visibleText) {
        visibleText = norm((el as HTMLElement).innerText ?? el.textContent ?? "");
      }
      if (!visibleText) {
        const imgAlt = el.querySelector("img[alt]")?.getAttribute("alt");
        if (imgAlt) visibleText = norm(imgAlt);
      }

      const domPath = buildPath(el);
      const nodeId = el.id || el.getAttribute("data-domclamp-id") || domPath;
      const accessibleName = norm(el.getAttribute("aria-label") || el.getAttribute("title") || visibleText);

      return {
        origin: window.location.origin,
        routePath: window.location.pathname,
        frameId,
        docGeneration,
        tabId,
        nodeId,
        tagName: tag,
        role: el.getAttribute("role") || (tag === "button" ? "button" : tag === "a" ? "link" : tag),
        visibleText,
        accessibleName,
        domPath,
        formActionOrigin,
        rect,
        viewport: { width: window.innerWidth, height: window.innerHeight, dpr: window.devicePixelRatio || 1 },
        recentFrameRects: [rect, rect],
        pendingLayoutShiftScore: 0,
        hitTestSamples,
        contextAnchors,
        opaque: {
          isCanvasOrWebgl: tag === "canvas",
          has3dTransform: has3d,
          isCrossOriginIframe: tag === "iframe",
          hasRasterBackgroundImage: false,
        },
        observedAtMs: Date.now(),
      };
    },
    { selector, ...opts }
  );

  if (!obs) {
    throw new Error(`DomClamp Playwright adapter: selector '${selector}' not found in live DOM.`);
  }
  return obs;
}

/**
 * Wraps a real Playwright `Page` with the DomClamp two-phase WitnessSeal Airlock:
 *  - Injects a synchronous capture-phase event delivery guard into Chromium
 *  - Observes live `getBoundingClientRect()` & 5-point `elementsFromPoint()` compositor stacks
 *  - Enforces T0/T1 TOCTOU verification & WYSIWYS approvals before dispatching any real click/submit
 *  - Persists hash-chained Ed25519 UI Action Receipts in SQLite WAL (even for blocked clicks!)
 */
export class ClampedPlaywrightPage {
  private readonly tabId: string;
  private readonly frameId: string;
  private readonly defaultPolicy: ClampPolicy;
  private readonly sealTtlMs: number;
  private guardInstalled = false;

  constructor(
    readonly page: PlaywrightPageLike,
    readonly store: SqliteWitnessStore,
    opts: ClampedPageOptions = {}
  ) {
    this.tabId = opts.tabId ?? "tab_playwright";
    this.frameId = opts.frameId ?? "frame_main";
    this.defaultPolicy = { ...DEFAULT_CLAMP_POLICY, ...(opts.policy ?? {}) };
    this.sealTtlMs = opts.sealTtlMs ?? 15_000;
  }

  /** Installs the synchronous capture-phase event delivery guard for future navigations and the current document. */
  async installGuard(): Promise<void> {
    if (!this.guardInstalled) {
      await this.page.addInitScript(DOMCLAMP_PLAYWRIGHT_INIT_SCRIPT);
      this.guardInstalled = true;
    }
    await this.page.evaluate(DOMCLAMP_PLAYWRIGHT_INIT_SCRIPT);
  }

  /** Observes a live element in Chromium and persists an immutable T0 WitnessSeal in SQLite WAL. */
  async observeAndSeal(
    selector: string,
    opts: { contextAnchors?: Record<string, string>; sealTtlMs?: number } = {}
  ): Promise<{ seal: WitnessSeal; observation: DomElementObservation }> {
    await this.installGuard();
    const observation = await observeInBrowser(this.page, selector, {
      tabId: this.tabId,
      frameId: this.frameId,
      contextAnchors: opts.contextAnchors ?? {},
    });
    const seal = await sealDomWitness(observation, {
      sealTtlMs: opts.sealTtlMs ?? this.sealTtlMs,
      sealedAtMs: Date.now(),
    });
    this.store.saveSeal(seal);
    return { seal, observation };
  }

  /** Runs live Porter-Duff RGBA + WCAG 2.x Hidden-DOM visibility audit directly inside real Chromium. */
  async auditSubtreeVisibility(
    rootSelector = "body",
    policyOverrides: Partial<VisibilityAuditPolicy> = {}
  ): Promise<DomSanitizeReport> {
    const snapshots = await this.page.evaluate<DomTextNodeSnapshot[], { rootSelector: string }>(
      ({ rootSelector: rootSel }) => {
        const root = document.querySelector(rootSel);
        if (!root) return [];
        const parseRgba = (raw: string): { r: number; g: number; b: number; a: number } | null => {
          const m = /^rgba?\(\s*([\d.]+)\s*[,\s]\s*([\d.]+)\s*[,\s]\s*([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/i.exec(
            raw.trim()
          );
          if (!m) return null;
          let a = 1;
          if (m[4]) a = m[4].endsWith("%") ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
          return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a };
        };

        const vp = { width: window.innerWidth, height: window.innerHeight, dpr: window.devicePixelRatio || 1 };
        const els = Array.from(root.querySelectorAll("*"));
        const out: DomTextNodeSnapshot[] = [];

        for (let i = 0; i < els.length; i++) {
          const el = els[i]!;
          const directText = Array.from(el.childNodes)
            .filter((n) => n.nodeType === 3)
            .map((n) => n.textContent ?? "")
            .join(" ")
            .trim();
          const ariaLabel = el.getAttribute("aria-label") ?? undefined;
          const ariaDescription = el.getAttribute("aria-description") ?? undefined;
          const titleAttr = el.getAttribute("title") ?? undefined;
          if (!directText && !ariaLabel && !ariaDescription && !titleAttr) continue;

          const cs = window.getComputedStyle(el);
          const r = el.getBoundingClientRect();
          const fg = parseRgba(cs.color);
          const backdropLayers: { r: number; g: number; b: number; a: number }[] = [];
          const opacityChain: number[] = [];
          let bgUnparseable = false;
          let hasRasterBg = false;
          let clippedZero = false;

          let cur: Element | null = el;
          while (cur) {
            const c = window.getComputedStyle(cur);
            const op = parseFloat(c.opacity);
            opacityChain.unshift(Number.isFinite(op) ? op : 1);
            if (c.backgroundColor && c.backgroundColor !== "transparent") {
              const bg = parseRgba(c.backgroundColor);
              if (!bg) bgUnparseable = true;
              else if (bg.a > 0) backdropLayers.unshift(bg);
            }
            if (c.backgroundImage && c.backgroundImage !== "none") hasRasterBg = true;
            const cr = cur.getBoundingClientRect();
            if ((c.overflow === "hidden" || c.overflow === "clip") && (cr.width <= 1 || cr.height <= 1)) {
              clippedZero = true;
            }
            cur = cur.parentElement;
          }

          const className = typeof el.className === "string" ? el.className : "";
          const textIndent = parseFloat(cs.textIndent);
          out.push({
            nodeId: el.id || el.getAttribute("data-domclamp-id") || `${el.tagName.toLowerCase()}-${i}`,
            tagName: el.tagName.toLowerCase(),
            visibleText: directText,
            ariaLabel,
            ariaDescription,
            titleAttr,
            ariaHidden: el.getAttribute("aria-hidden") === "true",
            display: cs.display,
            visibility: cs.visibility,
            clipPath: cs.clipPath,
            overflowClippedZero: clippedZero,
            fontSizePx: parseFloat(cs.fontSize) || 14,
            opacityChain,
            textColor: fg ?? { r: 0, g: 0, b: 0, a: 1 },
            colorUnparseable: fg === null,
            backdropLayers: backdropLayers.length > 0 ? backdropLayers : [{ r: 255, g: 255, b: 255, a: 1 }],
            backdropColorUnparseable: bgUnparseable,
            hasRasterBackgroundImage: hasRasterBg,
            textIndentPx: Number.isFinite(textIndent) ? textIndent : 0,
            filter: cs.filter,
            mixBlendMode: cs.mixBlendMode,
            webkitTextFillColor: cs.getPropertyValue("-webkit-text-fill-color") || undefined,
            rect: { x: r.left, y: r.top, width: r.width, height: r.height },
            viewport: vp,
            visuallyHiddenClass: /\b(sr-only|visually-hidden)\b/i.test(className),
          });
        }
        return out;
      },
      { rootSelector }
    );

    return auditDomVisibility(snapshots, policyOverrides);
  }

  /**
   * Executes a DomClamp-protected click or submit in real Chromium:
   *  1. Re-observes live T1 geometry & 5-point compositor hit-test
   *  2. Verifies T0 WitnessSeal + WYSIWYS approval
   *  3. Arms synchronous capture-phase delivery lock BEFORE clicking
   *  4. Signs & appends an immutable Ed25519 UI Action Receipt into SQLite WAL
   */
  async click(selector: string, opts: ClampedClickOptions = {}): Promise<ClampedActionOutcome> {
    await this.installGuard();
    const seal = opts.seal ?? (await this.observeAndSeal(selector, { contextAnchors: opts.contextAnchors })).seal;
    const actionKind: ActionKind = opts.actionKind ?? "click";
    const mergedPolicy: ClampPolicy = { ...this.defaultPolicy, ...(opts.policy ?? {}) };

    const observation = await observeInBrowser(this.page, selector, {
      tabId: this.tabId,
      frameId: this.frameId,
      contextAnchors: opts.contextAnchors ?? seal.contextAnchors,
    });

    const approverKp = await this.store.getOrCreateApproverKeyPair();
    const evaluation = await verifyClampAction(seal, observation, {
      actionKind,
      policy: mergedPolicy,
      clipboard: opts.clipboard ?? null,
      approvalToken: opts.approvalToken,
      formPayloadSha256: opts.formPayloadSha256 ?? null,
      pinnedApproverFingerprint: approverKp.fingerprint,
      isNonceUsed: (n) => this.store.hasUsedApprovalNonce(n),
      nowMs: Date.now(),
      maxClockSkewMs: 10_000,
    });

    if (evaluation.allowed && opts.approvalToken?.payload?.nonce) {
      if (!this.store.consumeApprovalNonce(opts.approvalToken.payload.nonce)) {
        evaluation.allowed = false;
        evaluation.verdict = "WITNESSED_DENY";
        evaluation.reasons.push("APPROVAL_REPLAY_BLOCKED");
      }
    }

    let clicked = false;
    let guardIntercepted = false;
    let guardReason: string | null = null;

    if (evaluation.allowed) {
      await this.page.evaluate(
        (spec) => {
          (window as unknown as { __domclampGuard?: { arm: (s: unknown) => void } }).__domclampGuard?.arm(spec);
        },
        {
          selector,
          rect: seal.rect,
          minIoU: mergedPolicy.minIoU,
          maxDisplacementPx: mergedPolicy.maxDisplacementPx,
        }
      );

      try {
        await this.page.locator(selector).click({ timeout: opts.clickTimeoutMs ?? 5_000 });
        clicked = true;
      } finally {
        const res = await this.page.evaluate<{ intercepted: boolean; reason: string | null }>(() => {
          return (
            (window as unknown as {
              __domclampGuard?: { disarm: () => { intercepted: boolean; reason: string | null } };
            }).__domclampGuard?.disarm() ?? { intercepted: false, reason: null }
          );
        });
        guardIntercepted = res.intercepted;
        guardReason = res.reason;
      }

      if (guardIntercepted) {
        clicked = false;
        evaluation.allowed = false;
        evaluation.verdict = "WITNESSED_DENY";
        if (!evaluation.reasons.includes("TOCTOU_LAYOUT_SHIFT_ABORT")) {
          evaluation.reasons.push("TOCTOU_LAYOUT_SHIFT_ABORT");
        }
        evaluation.message = `Synchronous capture-phase guard aborted mid-click mutation (${guardReason ?? "shift"}).`;
      }
    }

    const receipt = await this.store.appendActionReceipt({
      createdAt: new Date().toISOString(),
      documentTimeMs: observation.observedAtMs,
      origin: observation.origin,
      routePath: observation.routePath,
      actionKind,
      verdict: evaluation.verdict,
      reasons: evaluation.reasons,
      opaqueReasons: evaluation.opaqueReasons,
      sealId: seal.sealId,
      sealSha256: seal.sealSha256,
      nodeId: observation.nodeId,
      canonicalVisibleLabel: observation.visibleText,
      t0Rect: seal.rect,
      t1Rect: observation.rect,
      iou: evaluation.iou,
      displacementPx: evaluation.displacementPx,
      hitTestPassed: evaluation.hitTestPassed,
      hitTestTotal: evaluation.hitTestTotal,
      domSubtreeSha256: observation.domSubtreeSha256 ?? null,
      screenshotCropSha256: observation.screenshotCropSha256 ?? null,
      quarantinedNodesHash: null,
      quintetLinks: opts.quintetLinks,
    });

    return {
      allowed: evaluation.allowed,
      clicked,
      guardIntercepted,
      guardReason,
      seal,
      observation,
      evaluation,
      receipt,
    };
  }

  /**
   * Guarded Playwright navigation: enforces scheme, SSRF private/metadata IP, punycode homograph,
   * and allowlisted origin policies BEFORE calling `page.goto()`.
   */
  async safeGoto(
    url: string,
    policy: NavigationPolicy = {},
    gotoOptions?: { timeout?: number; waitUntil?: string }
  ): Promise<{ verdict: NavigationVerdict; navigated: boolean }> {
    const verdict = evaluateNavigationTarget(url, policy);
    if (!verdict.allowed) {
      return { verdict, navigated: false };
    }
    if (typeof this.page.goto === "function") {
      await this.page.goto(url, gotoOptions);
      return { verdict, navigated: true };
    }
    return { verdict, navigated: false };
  }

  /**
   * Guarded Playwright file-upload: canonicalizes paths (`../`) and fail-closed blocks sensitive
   * credential/key/system files (`.env`, `.ssh`, `.aws`, `.pem`, `/etc/`) BEFORE `locator.setInputFiles()`.
   */
  async safeSetInputFiles(
    selector: string,
    files: string | string[],
    policy: FileUploadPolicy = {}
  ): Promise<{ verdict: FileUploadVerdict; attached: boolean }> {
    const list = Array.isArray(files) ? files : [files];
    const verdict = evaluateFileUploadPaths(list, policy);
    if (!verdict.allowed) {
      return { verdict, attached: false };
    }
    const loc = this.page.locator(selector);
    if (typeof loc.setInputFiles === "function") {
      await loc.setInputFiles(list);
      return { verdict, attached: true };
    }
    return { verdict, attached: false };
  }

  /** Deterministic check for browser download events (blocks executables, double extensions, path traversal). */
  checkDownload(filename: string, mimeType = "", policy: DownloadPolicy = {}): DownloadVerdict {
    return evaluateDownloadArtifact(filename, mimeType, policy);
  }
}

export function clampPlaywrightPage(
  page: PlaywrightPageLike,
  store: SqliteWitnessStore,
  opts: ClampedPageOptions = {}
): ClampedPlaywrightPage {
  return new ClampedPlaywrightPage(page, store, opts);
}
