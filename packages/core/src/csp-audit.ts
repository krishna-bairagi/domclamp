/**
 * DomClamp v1.8.0 — Deterministic CSP & Iframe-Sandbox Hardening Auditor (`auditCspAndFramePolicy`).
 *
 * Audits HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`) and HTML `<iframe sandbox>`
 * attributes on web apps operated by browser agents:
 *   - `CSP_UNSAFE_INLINE_OR_EVAL`: `script-src` / `default-src` permits `'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:`, or `http:`
 *   - `CSP_MISSING_CLICKJACK_PROTECTION`: Lacks `frame-ancestors` AND lacks `X-Frame-Options: DENY|SAMEORIGIN`
 *   - `CSP_MISSING_BASE_OR_FORM_ACTION`: Lacks `base-uri` or `form-action` directive (enables `<base>` / `<form>` hijack)
 *   - `IFRAME_SANDBOX_ESCAPE`: `<iframe sandbox>` combines `allow-scripts` AND `allow-same-origin` (can remove its own sandbox!)
 */

export type CspAuditRuleCode =
  | "CSP_UNSAFE_INLINE_OR_EVAL"
  | "CSP_MISSING_CLICKJACK_PROTECTION"
  | "CSP_MISSING_BASE_OR_FORM_ACTION"
  | "IFRAME_SANDBOX_ESCAPE";

export interface CspAndFrameAuditInput {
  url?: string;
  headers?: Record<string, string>;
  html?: string;
}

export interface CspAuditFinding {
  code: CspAuditRuleCode;
  severity: "block" | "warn";
  target: string;
  reason: string;
  remediation: string;
}

export interface CspAuditReport {
  schemaVersion: "domclamp.csp_audit.v1";
  passed: boolean;
  blockCount: number;
  directivesParsed: number;
  findings: CspAuditFinding[];
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0]!.toLowerCase();
    // Per W3C CSP3, duplicate directives are ignored (first wins)
    if (!map.has(name)) {
      map.set(name, tokens.slice(1).map((t) => t.toLowerCase()));
    }
  }
  return map;
}

const UNSAFE_SCRIPT_TOKENS = new Set(["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "http://*"]);

export function auditCspAndFramePolicy(input: CspAndFrameAuditInput): CspAuditReport {
  const findings: CspAuditFinding[] = [];
  const targetUrl = input.url ?? "page";

  // Normalize headers case-insensitively
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    if (typeof v === "string") lowerHeaders[k.toLowerCase()] = v;
  }

  const cspRaw = lowerHeaders["content-security-policy"] ?? "";
  const xfoRaw = (lowerHeaders["x-frame-options"] ?? "").trim().toUpperCase();
  const directives = parseCspDirectives(cspRaw);

  // 1. Unsafe script execution sources
  const scriptTokens = directives.get("script-src") ?? directives.get("default-src");
  if (!cspRaw.trim()) {
    findings.push({
      code: "CSP_UNSAFE_INLINE_OR_EVAL",
      severity: "block",
      target: targetUrl,
      reason: "Response has no Content-Security-Policy header (arbitrary inline scripts & cross-origin script loads allowed).",
      remediation: "Set a strict Content-Security-Policy with `default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.",
    });
  } else if (!scriptTokens || scriptTokens.some((t) => UNSAFE_SCRIPT_TOKENS.has(t))) {
    const bad = (scriptTokens ?? ["<missing>"]).filter((t) => t === "<missing>" || UNSAFE_SCRIPT_TOKENS.has(t)).join(", ");
    findings.push({
      code: "CSP_UNSAFE_INLINE_OR_EVAL",
      severity: "block",
      target: `${targetUrl} [script-src]`,
      reason: `CSP script policy allows unsafe execution source(s): ${bad}.`,
      remediation: "Remove 'unsafe-inline', 'unsafe-eval', '*', 'data:', and 'http:' from script-src/default-src; use 'self' or cryptographic nonces.",
    });
  }

  // 2. Clickjacking protection (frame-ancestors or X-Frame-Options)
  const frameAncestors = directives.get("frame-ancestors");
  const hasStrictFrameAncestors =
    Boolean(frameAncestors && frameAncestors.length > 0 && !frameAncestors.includes("*") && !frameAncestors.includes("http:"));
  const hasStrictXfo = xfoRaw === "DENY" || xfoRaw === "SAMEORIGIN";
  if (!hasStrictFrameAncestors && !hasStrictXfo) {
    findings.push({
      code: "CSP_MISSING_CLICKJACK_PROTECTION",
      severity: "block",
      target: `${targetUrl} [frame-ancestors]`,
      reason: "Page lacks strict `frame-ancestors` CSP directive and `X-Frame-Options: DENY|SAMEORIGIN` (vulnerable to transparent clickjacking).",
      remediation: "Add `frame-ancestors 'none'` (or `'self'`) to Content-Security-Policy and `X-Frame-Options: DENY`.",
    });
  }

  // 3. Missing base-uri or form-action (CSP does NOT fall back to default-src for these!)
  if (cspRaw.trim()) {
    const baseUri = directives.get("base-uri");
    const formAction = directives.get("form-action");
    if (!baseUri || baseUri.includes("*") || !formAction || formAction.includes("*")) {
      const missing: string[] = [];
      if (!baseUri || baseUri.includes("*")) missing.push("base-uri");
      if (!formAction || formAction.includes("*")) missing.push("form-action");
      findings.push({
        code: "CSP_MISSING_BASE_OR_FORM_ACTION",
        severity: "block",
        target: `${targetUrl} [${missing.join(", ")}]`,
        reason: `CSP is missing strict ${missing.join(" and ")} directive(s) (neither falls back to default-src, enabling base-tag or cross-origin form hijack).`,
        remediation: "Explicitly set `base-uri 'none'` and `form-action 'self'` (or `'none'`) in Content-Security-Policy.",
      });
    }
  }

  // 4. HTML <iframe sandbox="allow-scripts allow-same-origin"> escape check
  if (typeof input.html === "string" && input.html.length > 0) {
    const iframeRe = /<iframe\b([^>]{0,2048})>/gi;
    let m: RegExpExecArray | null;
    while ((m = iframeRe.exec(input.html)) !== null) {
      const attrs = m[1] ?? "";
      const sandboxMatch = /\bsandbox\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
      if (!sandboxMatch) continue;
      const val = (sandboxMatch[1] ?? sandboxMatch[2] ?? sandboxMatch[3] ?? "").toLowerCase();
      const tokens = new Set(val.split(/\s+/).filter(Boolean));
      if (tokens.has("allow-scripts") && tokens.has("allow-same-origin")) {
        findings.push({
          code: "IFRAME_SANDBOX_ESCAPE",
          severity: "block",
          target: `${targetUrl} [<iframe sandbox>]`,
          reason: "Iframe combines `allow-scripts` with `allow-same-origin` (same-origin script can strip its own sandbox attribute).",
          remediation: "Never combine `allow-scripts` and `allow-same-origin` on untrusted iframes; host untrusted content on an isolated origin without `allow-same-origin`.",
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "domclamp.csp_audit.v1",
    passed: blockCount === 0,
    blockCount,
    directivesParsed: directives.size,
    findings,
  };
}

export function buildCspAuditSarif(report: CspAuditReport, artifactUri = "csp-snapshot.json", version = "1.8.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `DOMCLAMP.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `DomClamp CSP & frame hardening rule: ${f.code}` },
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
            name: "DomClamp CSP & Frame-Policy Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/domclamp",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `DOMCLAMP.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.reason} ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        })),
      },
    ],
  };
}
