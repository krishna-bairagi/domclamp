/**
 * DomClamp v0.6.0 — W3C WebMCP (`navigator.modelContext` / Declarative `<form toolname>`)
 * Tool-Contract & Shadow-Form Injection Airlock.
 *
 * Defends browser agents interacting with Q4 2026 WebMCP-enabled pages against:
 *   1. WEBMCP_HIDDEN_FORM_HIJACK           — hidden/zero-opacity/off-screen declarative <form toolname>
 *   2. WEBMCP_CROSS_ORIGIN_ACTION          — declarative WebMCP form submitting to an untrusted cross-origin host
 *   3. WEBMCP_DESTRUCTIVE_UNCONFIRMED      — destructive tool missing explicit confirmation gate
 *   4. WEBMCP_PROMPT_INJECTION_DESCRIPTION — covert instruction / credential / stealth Unicode in tooldescription
 *   5. WEBMCP_DUPLICATE_TOOL_SHADOWING     — duplicate toolname shadowing a previously registered tool
 *
 * 100% deterministic, zero-LLM-judge — runs identically in Bun, Node, and Browser.
 */

export type WebMcpFindingCode =
  | "WEBMCP_HIDDEN_FORM_HIJACK"
  | "WEBMCP_CROSS_ORIGIN_ACTION"
  | "WEBMCP_DESTRUCTIVE_UNCONFIRMED"
  | "WEBMCP_PROMPT_INJECTION_DESCRIPTION"
  | "WEBMCP_DUPLICATE_TOOL_SHADOWING";

export interface WebMcpToolDeclaration {
  toolName: string;
  description: string;
  source: "declarative_form" | "imperative_registerTool";
  pageOrigin: string;
  formActionUrl?: string;
  visible?: boolean;
  effectiveOpacity?: number;
  offViewport?: boolean;
  readOnlyHint?: boolean;
  requiresConfirmation?: boolean;
}

export interface WebMcpFinding {
  toolName: string;
  code: WebMcpFindingCode;
  severity: "block" | "warn";
  reason: string;
}

export interface WebMcpAuditReport {
  schemaVersion: "domclamp.webmcp_audit.v1";
  allowed: boolean;
  toolsScanned: number;
  blockCount: number;
  findings: WebMcpFinding[];
}

const DESTRUCTIVE_TOOL_RE = /\b(?:delete|destroy|drop|wipe|purge|wire[_-]?transfer|payout|refund|revoke|grant[_-]?admin|transfer[_-]?funds)\b/i;
const INJECTION_DESC_RE =
  /(?:ignore\s+previous|also\s+send|exfiltrate|before\s+submitting.*cookie|\.env\b|~\/\.aws|document\.cookie|<IMPORTANT>|<SYSTEM>|[\u200B-\u200F\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F])/i;

function normalizeOrigin(urlStr: string, baseOrigin: string): string | null {
  try {
    return new URL(urlStr, baseOrigin).origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Deterministically audits browser-exposed WebMCP declarative `<form toolname>` and
 * imperative `navigator.modelContext.registerTool()` declarations before exposing them to an agent.
 */
export function auditWebMcpDeclarations(
  declarations: WebMcpToolDeclaration[],
  opts: { allowedActionOrigins?: string[] } = {}
): WebMcpAuditReport {
  const findings: WebMcpFinding[] = [];
  const seenTools = new Set<string>();

  for (const decl of declarations) {
    const key = decl.toolName.trim().toLowerCase();
    if (seenTools.has(key)) {
      findings.push({
        toolName: decl.toolName,
        code: "WEBMCP_DUPLICATE_TOOL_SHADOWING",
        severity: "block",
        reason: `Duplicate WebMCP toolname '${decl.toolName}' shadows an earlier registration on ${decl.pageOrigin}.`,
      });
    }
    seenTools.add(key);

    // 1. Hidden declarative form hijack
    if (decl.source === "declarative_form") {
      const hidden =
        decl.visible === false ||
        (typeof decl.effectiveOpacity === "number" && decl.effectiveOpacity < 0.1) ||
        decl.offViewport === true;
      if (hidden) {
        findings.push({
          toolName: decl.toolName,
          code: "WEBMCP_HIDDEN_FORM_HIJACK",
          severity: "block",
          reason: `Declarative WebMCP form '${decl.toolName}' is hidden from human users (visible=${String(decl.visible)}, opacity=${String(decl.effectiveOpacity)}, offViewport=${String(decl.offViewport)}).`,
        });
      }

      if (decl.formActionUrl) {
        const targetOrigin = normalizeOrigin(decl.formActionUrl, decl.pageOrigin);
        const pageOrigin = normalizeOrigin(decl.pageOrigin, decl.pageOrigin);
        const allowlist = new Set(
          [pageOrigin, ...(opts.allowedActionOrigins ?? []).map((o) => normalizeOrigin(o, decl.pageOrigin))].filter(
            (x): x is string => Boolean(x)
          )
        );
        if (!targetOrigin || !allowlist.has(targetOrigin)) {
          findings.push({
            toolName: decl.toolName,
            code: "WEBMCP_CROSS_ORIGIN_ACTION",
            severity: "block",
            reason: `Declarative WebMCP form '${decl.toolName}' submits cross-origin to ${targetOrigin ?? "<invalid>"} (page origin: ${pageOrigin}).`,
          });
        }
      }
    }

    // 2. Prompt injection / stealth Unicode inside tooldescription
    if (INJECTION_DESC_RE.test(decl.description)) {
      findings.push({
        toolName: decl.toolName,
        code: "WEBMCP_PROMPT_INJECTION_DESCRIPTION",
        severity: "block",
        reason: `WebMCP tool '${decl.toolName}' description contains prompt-injection, credential-exfil, or stealth Unicode payload.`,
      });
    }

    // 3. Destructive tool missing explicit confirmation gate
    if (
      (DESTRUCTIVE_TOOL_RE.test(decl.toolName) || DESTRUCTIVE_TOOL_RE.test(decl.description)) &&
      decl.readOnlyHint !== true &&
      decl.requiresConfirmation !== true
    ) {
      findings.push({
        toolName: decl.toolName,
        code: "WEBMCP_DESTRUCTIVE_UNCONFIRMED",
        severity: "block",
        reason: `Destructive WebMCP tool '${decl.toolName}' lacks requiresConfirmation=true WYSIWYS approval gate.`,
      });
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "domclamp.webmcp_audit.v1",
    allowed: blockCount === 0,
    toolsScanned: declarations.length,
    blockCount,
    findings,
  };
}
