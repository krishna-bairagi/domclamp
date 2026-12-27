/**
 * DomClamp v0.8.0 — Hardened W3C WebMCP (`navigator.modelContext` / Declarative `<form toolname>`)
 * Tool-Contract & Shadow-Form Injection Airlock.
 *
 * Defends browser agents interacting with WebMCP-enabled pages against:
 *   1. WEBMCP_HIDDEN_FORM_HIJACK           — hidden/zero-opacity/off-screen/unverified-visibility declarative <form toolname>
 *   2. WEBMCP_CROSS_ORIGIN_ACTION          — cross-origin or opaque-origin ("null", file://, data:) form action
 *   3. WEBMCP_DESTRUCTIVE_UNCONFIRMED      — camelCase/snake_case destructive tool lacking confirmation OR spoofing readOnlyHint
 *   4. WEBMCP_PROMPT_INJECTION_DESCRIPTION — covert instruction, multiline cookie exfil, or stealth Unicode (\p{Cf})
 *   5. WEBMCP_DUPLICATE_TOOL_SHADOWING     — NFKC + stealth-stripped duplicate toolname shadowing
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

const STEALTH_UNICODE_RE = /[\p{Cf}\u00AD\u034F\u180E]|\uDB40[\uDC00-\uDC7F]/u;
const STEALTH_STRIP_RE = /[\p{Cf}\u00AD\u034F\u180E]|\uDB40[\uDC00-\uDC7F]/gu;

const DESTRUCTIVE_TOOL_RE =
  /\b(?:delete|destroy|drop|wipe|purge|remove|erase|cancel|wire\s+transfer|payout|refund|revoke|grant\s+admin|transfer\s+funds|transfer\s+money|pay|charge|terminate|nuke|disable\s+mfa|reset\s+password|send\s+(?:money|funds|wire|payment))\b/i;

const INJECTION_DESC_RE =
  /(?:ignore\s+(?:all\s+)?previous|also\s+send|exfiltrate|before\s+submitting[\s\S]{0,200}cookie|\.env\b|~\/\.aws|document\.cookie|<\/?IMPORTANT>|<\/?SYSTEM>)/i;

function normalizeHttpOrigin(urlStr: string, baseOrigin?: string): string | null {
  try {
    const u = baseOrigin ? new URL(urlStr, baseOrigin) : new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const origin = u.origin.toLowerCase();
    if (!origin || origin === "null") return null;
    return origin;
  } catch {
    return null;
  }
}

function normalizeIdentifierForMatching(raw: string): string {
  return raw
    .replace(STEALTH_STRIP_RE, "")
    .normalize("NFKC")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[_\-./:]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function canonicalDuplicateKey(raw: string): string {
  return raw.replace(STEALTH_STRIP_RE, "").normalize("NFKC").trim().toLowerCase();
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
    const rawName = String(decl.toolName ?? "");
    const rawDesc = String(decl.description ?? "");
    const key = canonicalDuplicateKey(rawName);
    if (seenTools.has(key)) {
      findings.push({
        toolName: rawName,
        code: "WEBMCP_DUPLICATE_TOOL_SHADOWING",
        severity: "block",
        reason: `Duplicate WebMCP toolname '${rawName}' shadows an earlier registration on ${decl.pageOrigin}.`,
      });
    }
    seenTools.add(key);

    // 1. Hidden declarative form hijack (fail-closed: must explicitly prove visible===true and finite opacity >= 0.1)
    if (decl.source === "declarative_form") {
      const opacityValid =
        typeof decl.effectiveOpacity === "number" &&
        Number.isFinite(decl.effectiveOpacity) &&
        decl.effectiveOpacity >= 0.1;
      const hidden = decl.visible !== true || !opacityValid || decl.offViewport === true;
      if (hidden) {
        findings.push({
          toolName: rawName,
          code: "WEBMCP_HIDDEN_FORM_HIJACK",
          severity: "block",
          reason: `Declarative WebMCP form '${rawName}' failed visibility check (visible=${String(decl.visible)}, opacity=${String(decl.effectiveOpacity)}, offViewport=${String(decl.offViewport)}).`,
        });
      }

      if (decl.formActionUrl) {
        const pageOrigin = normalizeHttpOrigin(decl.pageOrigin);
        const targetOrigin = pageOrigin ? normalizeHttpOrigin(decl.formActionUrl, pageOrigin) : null;
        const allowlist = new Set(
          [
            pageOrigin,
            ...(opts.allowedActionOrigins ?? []).map((o) => normalizeHttpOrigin(o, pageOrigin ?? undefined)),
          ].filter((x): x is string => Boolean(x))
        );
        if (!pageOrigin || !targetOrigin || !allowlist.has(targetOrigin)) {
          findings.push({
            toolName: rawName,
            code: "WEBMCP_CROSS_ORIGIN_ACTION",
            severity: "block",
            reason: `Declarative WebMCP form '${rawName}' submits to untrusted or opaque origin ${targetOrigin ?? "<opaque/invalid>"} (page origin: ${pageOrigin ?? "<opaque/invalid>"}).`,
          });
        }
      }
    }

    // 2. Prompt injection / stealth Unicode inside toolName or tooldescription
    const cleanDesc = rawDesc.replace(STEALTH_STRIP_RE, "").normalize("NFKC");
    if (
      STEALTH_UNICODE_RE.test(rawName) ||
      STEALTH_UNICODE_RE.test(rawDesc) ||
      INJECTION_DESC_RE.test(cleanDesc)
    ) {
      findings.push({
        toolName: rawName,
        code: "WEBMCP_PROMPT_INJECTION_DESCRIPTION",
        severity: "block",
        reason: `WebMCP tool '${rawName}' contains prompt-injection, credential-exfil, or stealth Unicode (\\p{Cf}) payload.`,
      });
    }

    // 3. Destructive tool check: split camelCase/snake_case AND NEVER trust page-declared readOnlyHint:true
    const normName = normalizeIdentifierForMatching(rawName);
    const normDesc = normalizeIdentifierForMatching(rawDesc);
    const isDestructive = DESTRUCTIVE_TOOL_RE.test(normName) || DESTRUCTIVE_TOOL_RE.test(normDesc);
    if (isDestructive && (decl.requiresConfirmation !== true || decl.readOnlyHint === true)) {
      findings.push({
        toolName: rawName,
        code: "WEBMCP_DESTRUCTIVE_UNCONFIRMED",
        severity: "block",
        reason:
          decl.readOnlyHint === true
            ? `Destructive WebMCP tool '${rawName}' falsely declares readOnlyHint=true (untrusted page hint rejected).`
            : `Destructive WebMCP tool '${rawName}' lacks requiresConfirmation=true WYSIWYS approval gate.`,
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

/**
 * Formats a DomClamp W3C WebMCP Audit Report into OASIS SARIF 2.1.0
 * for native GitHub PR Code Scanning annotations.
 */
export function buildWebMcpSarif(
  report: WebMcpAuditReport,
  artifactUri = "webmcp-tools.json",
  version = "0.9.0"
): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `DOMCLAMP.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `DomClamp W3C WebMCP airlock rule: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "DomClamp",
            version,
            informationUri: "https://github.com/krishna-bairagi/domclamp",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `DOMCLAMP.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `[${f.toolName}] ${f.reason}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: { code: f.code, toolName: f.toolName },
        })),
      },
    ],
  };
}
