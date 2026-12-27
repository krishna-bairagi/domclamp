/**
 * DomClamp v0.4.0 — Multi-Tab / Popup / Frame-Tree Origin Airlock
 * & OpenTelemetry OTLP/HTTP JSON UI-Action Trace Exporter.
 *
 * Pure zero-dependency TypeScript (Web Crypto) — runs identically in Bun, Node, and Browser!
 */

import { evaluateNavigationTarget, type NavigationPolicy } from "./navigation-guard.ts";
import type { SignedUiActionReceipt } from "./types.ts";

export interface PopupFramePolicy extends NavigationPolicy {
  /** Allow opening new popup tabs at all (default: false — fail closed against tab-nabbing!). */
  allowPopups?: boolean;
  /** Maximum active tabs/popups permitted in a single agent session (default: 3). */
  maxActiveTabs?: number;
  /** Allow cross-origin child iframes (default: false — OOPIFs fail closed!). */
  allowCrossOriginFrames?: boolean;
}

export interface PopupFrameEvent {
  kind: "popup_window" | "iframe_attach";
  openerOrigin: string;
  targetUrl: string;
  activeTabCount: number;
  hasNoopener?: boolean;
}

export interface PopupFrameVerdict {
  allowed: boolean;
  reasonCode:
    | "POPUP_FRAME_ALLOWED"
    | "POPUP_DISABLED_BY_POLICY"
    | "TAB_QUOTA_EXCEEDED"
    | "REVERSE_TABNABBING_BLOCKED"
    | "CROSS_ORIGIN_FRAME_BLOCKED"
    | "NAVIGATION_POLICY_BLOCKED";
  reason: string;
}

/**
 * Deterministic Multi-Tab / Popup / Frame-Tree Origin Guard.
 * Stops prompt-injected pages from spawning hidden popups, reverse-tabnabbing
 * the opener window, exhausting browser tabs, or injecting cross-origin OOPIF iframes.
 */
export function evaluatePopupOrFrameEvent(
  event: PopupFrameEvent,
  policy: PopupFramePolicy = {}
): PopupFrameVerdict {
  const maxTabs = policy.maxActiveTabs ?? 3;
  if (event.kind === "popup_window") {
    if (!policy.allowPopups) {
      return {
        allowed: false,
        reasonCode: "POPUP_DISABLED_BY_POLICY",
        reason: `Popup window to ${event.targetUrl} blocked (allowPopups=false fail-closed default).`,
      };
    }
    if (event.activeTabCount >= maxTabs) {
      return {
        allowed: false,
        reasonCode: "TAB_QUOTA_EXCEEDED",
        reason: `Popup blocked: activeTabCount=${event.activeTabCount} reached maxActiveTabs=${maxTabs}.`,
      };
    }
  }

  const nav = evaluateNavigationTarget(event.targetUrl, policy);
  if (!nav.allowed || !nav.normalizedOrigin) {
    return {
      allowed: false,
      reasonCode: "NAVIGATION_POLICY_BLOCKED",
      reason: `Blocked ${event.kind} target (${nav.reasonCode}): ${nav.reason}`,
    };
  }

  const sameOrigin = nav.normalizedOrigin.toLowerCase() === event.openerOrigin.trim().toLowerCase();
  if (event.kind === "popup_window" && !sameOrigin && !event.hasNoopener) {
    return {
      allowed: false,
      reasonCode: "REVERSE_TABNABBING_BLOCKED",
      reason: `Cross-origin popup (${event.openerOrigin} -> ${nav.normalizedOrigin}) without rel=noopener blocked against reverse tab-nabbing.`,
    };
  }

  if (event.kind === "iframe_attach" && !sameOrigin && !policy.allowCrossOriginFrames) {
    return {
      allowed: false,
      reasonCode: "CROSS_ORIGIN_FRAME_BLOCKED",
      reason: `Cross-origin iframe (${nav.normalizedOrigin} inside ${event.openerOrigin}) blocked (OOPIF opaque surface boundary).`,
    };
  }

  return {
    allowed: true,
    reasonCode: "POPUP_FRAME_ALLOWED",
    reason: `Verified ${event.kind} target ${nav.normalizedOrigin} within policy.`,
  };
}

export interface DomOtlpKeyValue {
  key: string;
  value: { stringValue?: string; intValue?: string; doubleValue?: number };
}

export interface DomOtlpExportRequest {
  resourceSpans: Array<{
    resource: { attributes: DomOtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: Array<{
        traceId: string;
        spanId: string;
        name: string;
        kind: number;
        startTimeUnixNano: string;
        endTimeUnixNano: string;
        attributes: DomOtlpKeyValue[];
        status: { code: 0 | 1 | 2; message?: string };
      }>;
    }>;
  }>;
}

const enc = new TextEncoder();

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const kvStr = (key: string, v: string): DomOtlpKeyValue => ({ key, value: { stringValue: v } });
const kvInt = (key: string, v: number): DomOtlpKeyValue => ({ key, value: { intValue: String(Math.trunc(v)) } });
const kvNum = (key: string, v: number): DomOtlpKeyValue => ({ key, value: { doubleValue: v } });

/**
 * Export hash-chained DomClamp Signed UI Action Receipts as OpenTelemetry OTLP/HTTP JSON spans.
 */
export async function buildDomClampOtlpTracePayload(
  receipts: SignedUiActionReceipt[],
  opts: { serviceName?: string; sessionId?: string } = {}
): Promise<DomOtlpExportRequest> {
  const sessionKey = opts.sessionId ?? receipts[0]?.payload.projectHash ?? "domclamp-session";
  const traceId = (await sha256Hex(`domclamp.trace:${sessionKey}`)).slice(0, 32);

  const spans = [];
  for (const r of receipts) {
    const p = r.payload;
    const spanId = (await sha256Hex(`domclamp.span:${p.receiptId}:${p.seq}`)).slice(0, 16);
    const ms = Number.isFinite(Date.parse(p.createdAt)) ? Date.parse(p.createdAt) : Date.now();
    const isErr = p.verdict !== "WITNESSED_ALLOW";
    spans.push({
      traceId,
      spanId,
      name: `domclamp.ui.${p.actionKind}`,
      kind: 3,
      startTimeUnixNano: (BigInt(ms) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(ms + 1) * 1_000_000n).toString(),
      attributes: [
        kvStr("domclamp.receipt.id", p.receiptId),
        kvInt("domclamp.receipt.seq", p.seq),
        kvStr("domclamp.verdict", p.verdict),
        kvStr("domclamp.origin", p.origin),
        kvStr("domclamp.route_path", p.routePath),
        kvStr("domclamp.node_id", p.nodeId),
        kvStr("domclamp.visible_label", p.canonicalVisibleLabel),
        kvNum("domclamp.iou", p.iou),
        kvNum("domclamp.displacement_px", p.displacementPx),
        kvInt("domclamp.hittest.passed", p.hitTestPassed),
        kvInt("domclamp.hittest.total", p.hitTestTotal),
        kvStr("domclamp.receipt.sha256", r.payloadSha256),
        ...(p.reasons.length ? [kvStr("domclamp.deny_reasons", p.reasons.join(","))] : []),
      ],
      status: isErr
        ? { code: 2 as const, message: `${p.verdict}: ${p.reasons.join(", ") || p.opaqueReasons.join(", ")}` }
        : { code: 1 as const },
    });
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            kvStr("service.name", opts.serviceName ?? "domclamp-airlock"),
            kvStr("service.version", "0.4.0"),
            kvStr("telemetry.sdk.name", "domclamp"),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@domclamp/core", version: "0.4.0" },
            spans,
          },
        ],
      },
    ],
  };
}
