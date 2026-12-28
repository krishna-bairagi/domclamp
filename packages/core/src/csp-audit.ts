/**
 * DomClamp v1.9.0 — Red-Team Hardened CSP3 & Iframe-Sandbox Auditor (`auditCspAndFramePolicy`).
 *
 * Hardened against ALL 4th Independent Red-Team Audit findings (P0-DC-1..4, P1-DC-1):
 *   - P0-DC-1: Audits CSP3 `script-src-elem`, `script-src-attr`, `script-src`, `default-src`, `worker-src`, AND `object-src`.
 *   - P0-DC-2: Full CSP source-expression classifier blocking wildcard schemes (`https:`, `http:`, `data:`, `blob:`, `filesystem:`,
 *     `javascript:`), wildcard hosts (`*`, `*:*`, `https://*`, `*.com`), cleartext `http://` origins, `'unsafe-hashes'`, and `'wasm-unsafe-eval'`.
 *   - P0-DC-3: Supports `string | string[]` multi-value headers, case-variant duplicate headers, comma-joined multi-policy CSP3 §3.1
 *     intersection semantics, ASCII-only whitespace splitting, AND `<meta http-equiv="Content-Security-Policy">` (ignoring `frame-ancestors`).
 *   - P0-DC-4: Linear quote-aware HTML tokenizer for `<iframe>` (zero 2048-char truncation, handles `>` inside attributes,
 *     ignores `data-sandbox`/`title="sandbox=none"` decoys, decodes numeric & named HTML entities, skips comments/`<script>`/`<textarea>`/`<code>`,
 *     and flags `allow-scripts` + `allow-same-origin` / `allow-top-navigation` / `allow-popups-to-escape-sandbox`).
 *   - P1-DC-1: Honors CSP3 strong `'nonce-...'`/`'sha(256|384|512)-...'` ignoring `'unsafe-inline'` (while STILL blocking `'unsafe-eval'`)
 *     and `'strict-dynamic'` ignoring scheme/host fallbacks, plus treats empty `frame-ancestors;` as `'none'`.
 */

export type CspAuditRuleCode =
  | "CSP_UNSAFE_INLINE_OR_EVAL"
  | "CSP_MISSING_CLICKJACK_PROTECTION"
  | "CSP_MISSING_BASE_OR_FORM_ACTION"
  | "IFRAME_SANDBOX_ESCAPE";

export interface CspAndFrameAuditInput {
  url?: string;
  headers?: Record<string, string | string[]>;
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

type DirectiveMap = Map<string, string[]>;

const STRONG_NONCE_OR_HASH_RE = /^'(?:nonce-[A-Za-z0-9+/=_-]{16,}|sha(?:256|384|512)-[A-Za-z0-9+/=_-]{32,})'$/i;
const WILDCARD_SCHEME_RE = /^(?:https?|data|blob|filesystem|javascript|ws|wss):$/i;

function isUnsafeSourceExpr(token: string, opts: { allowNonceInline: boolean; allowStrictDynamicHost: boolean }): boolean {
  const t = token.toLowerCase();
  if (t === "'unsafe-eval'" || t === "'wasm-unsafe-eval'" || t === "'unsafe-hashes'") return true;
  if (t === "'unsafe-inline'") return !opts.allowNonceInline;
  if (WILDCARD_SCHEME_RE.test(t)) {
    if (opts.allowStrictDynamicHost && (t === "https:" || t === "http:")) return false;
    return true;
  }
  if (t === "*" || t === "*:*" || t.startsWith("http://") || /^https?:\/\/\*/i.test(t) || /^\*\./.test(t) || /^[^/']*\*/.test(t)) {
    if (opts.allowStrictDynamicHost && (t === "https://*" || t === "*")) return false;
    return true;
  }
  return false;
}

function parseSingleCspPolicy(csp: string): DirectiveMap {
  const map: DirectiveMap = new Map();
  for (const part of csp.split(";")) {
    const tokens = part.trim().split(/[ \t\n\f\r]+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0]!.toLowerCase();
    // Per W3C CSP3, first occurrence of a directive wins
    if (!map.has(name)) {
      map.set(name, tokens.slice(1).map((t) => t.toLowerCase()));
    }
  }
  return map;
}

function splitCspPolicies(headerValues: string[]): DirectiveMap[] {
  const policies: DirectiveMap[] = [];
  for (const raw of headerValues) {
    // Per RFC 7230 / W3C CSP3 §3.1, comma separates independent CSP policies
    for (const seg of raw.split(",")) {
      const trimmed = seg.trim();
      if (!trimmed) continue;
      const parsed = parseSingleCspPolicy(trimmed);
      if (parsed.size > 0) policies.push(parsed);
    }
  }
  return policies;
}

function decodeHtmlEntities(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#([0-9]+);?/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

interface ParsedHtmlTag {
  name: string;
  attrs: Map<string, string>;
}

/** P0-DC-4: Linear O(n) quote-aware HTML tokenizer skipping comments, `<script>`, `<style>`, `<textarea>`, and `<code>`. */
function extractHtmlTags(html: string, wantedTags: Set<string>): ParsedHtmlTag[] {
  const results: ParsedHtmlTag[] = [];
  const n = html.length;
  let i = 0;

  while (i < n) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    i = lt;

    // Skip HTML comments <!-- ... -->
    if (html.startsWith("<!--", i)) {
      const end = html.indexOf("-->", i + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }

    // Read tag name
    let pos = i + 1;
    if (pos >= n || !/[A-Za-z]/.test(html[pos]!)) {
      i = pos;
      continue;
    }
    const nameStart = pos;
    while (pos < n && /[A-Za-z0-9-]/.test(html[pos]!)) pos++;
    const tagName = html.slice(nameStart, pos).toLowerCase();

    // Parse attributes with full quote awareness (handles `>` inside quotes and arbitrary length!)
    const attrs = new Map<string, string>();
    while (pos < n) {
      while (pos < n && /\s/.test(html[pos]!)) pos++;
      if (pos >= n || html[pos] === ">") {
        pos++;
        break;
      }
      if (html[pos] === "/" && html[pos + 1] === ">") {
        pos += 2;
        break;
      }
      const aStart = pos;
      while (pos < n && !/[\s=/>]/.test(html[pos]!)) pos++;
      const attrName = html.slice(aStart, pos).toLowerCase();
      while (pos < n && /\s/.test(html[pos]!)) pos++;

      let attrVal = "";
      if (html[pos] === "=") {
        pos++;
        while (pos < n && /\s/.test(html[pos]!)) pos++;
        if (html[pos] === '"' || html[pos] === "'") {
          const q = html[pos]!;
          pos++;
          const vStart = pos;
          const vEnd = html.indexOf(q, pos);
          if (vEnd === -1) {
            attrVal = html.slice(vStart);
            pos = n;
          } else {
            attrVal = html.slice(vStart, vEnd);
            pos = vEnd + 1;
          }
        } else {
          const vStart = pos;
          while (pos < n && !/[\s>]/.test(html[pos]!)) pos++;
          attrVal = html.slice(vStart, pos);
        }
      }
      // HTML5 spec: first attribute wins on duplicate attribute names
      if (attrName && !attrs.has(attrName)) {
        attrs.set(attrName, decodeHtmlEntities(attrVal));
      }
    }

    i = pos;

    // Skip raw-text / code container contents so example snippets never false-positive
    if (tagName === "script" || tagName === "style" || tagName === "textarea" || tagName === "code") {
      const closeRe = new RegExp(`<\\/${tagName}\\s*>`, "i");
      const m = closeRe.exec(html.slice(i));
      i = m ? i + m.index + m[0].length : n;
      continue;
    }

    if (wantedTags.has(tagName)) {
      results.push({ name: tagName, attrs });
    }
  }
  return results;
}

function evaluateScriptTokens(tokens: string[]): string[] {
  const hasStrongNonceOrHash = tokens.some((t) => STRONG_NONCE_OR_HASH_RE.test(t));
  const hasStrictDynamic = hasStrongNonceOrHash && tokens.includes("'strict-dynamic'");
  return tokens.filter((t) =>
    isUnsafeSourceExpr(t, { allowNonceInline: hasStrongNonceOrHash, allowStrictDynamicHost: hasStrictDynamic })
  );
}

export function auditCspAndFramePolicy(input: CspAndFrameAuditInput): CspAuditReport {
  const findings: CspAuditFinding[] = [];
  const targetUrl = input.url ?? "page";

  // Collect all CSP and X-Frame-Options header values across case variants and string[] arrays
  const cspHeaderValues: string[] = [];
  const xfoValues: string[] = [];
  for (const [k, rawVal] of Object.entries(input.headers ?? {})) {
    const lk = k.toLowerCase();
    const arr = Array.isArray(rawVal) ? rawVal : typeof rawVal === "string" ? [rawVal] : [];
    if (lk === "content-security-policy") cspHeaderValues.push(...arr);
    else if (lk === "x-frame-options") xfoValues.push(...arr);
  }

  const htmlTags =
    typeof input.html === "string" && input.html.length > 0
      ? extractHtmlTags(input.html, new Set(["iframe", "meta"]))
      : [];

  // Also parse `<meta http-equiv="Content-Security-Policy" content="...">` (except frame-ancestors!)
  const metaCspValues: string[] = [];
  for (const t of htmlTags) {
    if (t.name === "meta" && (t.attrs.get("http-equiv") ?? "").trim().toLowerCase() === "content-security-policy") {
      const content = t.attrs.get("content");
      if (content) metaCspValues.push(content);
    }
  }

  const headerPolicies = splitCspPolicies(cspHeaderValues);
  const metaPolicies = splitCspPolicies(metaCspValues);
  const allPolicies = [...headerPolicies, ...metaPolicies];
  const directivesParsed = allPolicies.reduce((sum, p) => sum + p.size, 0);

  // 1. Script execution policy across CSP3 hierarchy (script-src-elem, script-src-attr, script-src, worker-src, object-src)
  if (allPolicies.length === 0) {
    findings.push({
      code: "CSP_UNSAFE_INLINE_OR_EVAL",
      severity: "block",
      target: targetUrl,
      reason: "Response has no Content-Security-Policy header or meta policy (arbitrary inline scripts & cross-origin script loads allowed).",
      remediation:
        "Set a strict Content-Security-Policy with `default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.",
    });
  } else {
    // Intersection semantics across multiple enforcing policies: a directive surface is safe if at least one policy strictly restricts it
    const checkSurface = (label: string, getEffective: (p: DirectiveMap) => string[] | undefined) => {
      let strictlyConstrainedByAtLeastOne = false;
      const badReasons: string[] = [];
      for (const pol of allPolicies) {
        const eff = getEffective(pol);
        if (!eff) continue;
        const bad = evaluateScriptTokens(eff);
        if (bad.length === 0) {
          strictlyConstrainedByAtLeastOne = true;
          break;
        }
        badReasons.push(bad.join(", "));
      }
      if (!strictlyConstrainedByAtLeastOne) {
        findings.push({
          code: "CSP_UNSAFE_INLINE_OR_EVAL",
          severity: "block",
          target: `${targetUrl} [${label}]`,
          reason: badReasons.length
            ? `CSP ${label} allows unsafe execution source(s): ${badReasons[0]}.`
            : `CSP is missing ${label} / default-src restriction.`,
          remediation:
            "Remove 'unsafe-inline' (unless paired with strong nonces/hashes), 'unsafe-eval', '*', wildcard schemes (https:/data:/blob:), and cleartext http:// origins.",
        });
      }
    };

    checkSurface("script-src-elem", (p) => p.get("script-src-elem") ?? p.get("script-src") ?? p.get("default-src"));
    checkSurface("script-src-attr", (p) => p.get("script-src-attr") ?? p.get("script-src") ?? p.get("default-src"));
    checkSurface("worker-src", (p) => p.get("worker-src") ?? p.get("child-src") ?? p.get("script-src") ?? p.get("default-src"));
    checkSurface("object-src", (p) => p.get("object-src") ?? p.get("default-src"));
  }

  // 2. Clickjacking protection (ONLY HTTP header frame-ancestors — <meta> frame-ancestors is ignored by browsers! — or X-Frame-Options)
  const hasStrictFrameAncestors = headerPolicies.some((p) => {
    const fa = p.get("frame-ancestors");
    if (fa === undefined) return false;
    // Empty `frame-ancestors;` in CSP3 means `'none'`!
    if (fa.length === 0) return true;
    return fa.every((t) => !isUnsafeSourceExpr(t, { allowNonceInline: false, allowStrictDynamicHost: false }));
  });
  const hasStrictXfo = xfoValues.some((v) => {
    const u = v.trim().toUpperCase();
    return u === "DENY" || u === "SAMEORIGIN";
  });
  if (!hasStrictFrameAncestors && !hasStrictXfo) {
    findings.push({
      code: "CSP_MISSING_CLICKJACK_PROTECTION",
      severity: "block",
      target: `${targetUrl} [frame-ancestors]`,
      reason: "Page lacks strict HTTP `frame-ancestors` CSP directive and `X-Frame-Options: DENY|SAMEORIGIN` (vulnerable to transparent clickjacking).",
      remediation: "Add `frame-ancestors 'none'` (or `'self'`) to HTTP Content-Security-Policy and `X-Frame-Options: DENY`.",
    });
  }

  // 3. Missing or overly permissive base-uri / form-action (neither falls back to default-src!)
  if (allPolicies.length > 0) {
    const strictBase = allPolicies.some((p) => {
      const b = p.get("base-uri");
      return b !== undefined && b.every((t) => !isUnsafeSourceExpr(t, { allowNonceInline: false, allowStrictDynamicHost: false }));
    });
    const strictForm = allPolicies.some((p) => {
      const f = p.get("form-action");
      return f !== undefined && f.every((t) => !isUnsafeSourceExpr(t, { allowNonceInline: false, allowStrictDynamicHost: false }));
    });
    if (!strictBase || !strictForm) {
      const missing: string[] = [];
      if (!strictBase) missing.push("base-uri");
      if (!strictForm) missing.push("form-action");
      findings.push({
        code: "CSP_MISSING_BASE_OR_FORM_ACTION",
        severity: "block",
        target: `${targetUrl} [${missing.join(", ")}]`,
        reason: `CSP is missing strict ${missing.join(" and ")} directive(s) (neither falls back to default-src, enabling base-tag or cross-origin form hijack).`,
        remediation: "Explicitly set `base-uri 'none'` and `form-action 'self'` (or `'none'`) in Content-Security-Policy.",
      });
    }
  }

  // 4. HTML <iframe sandbox> escape audit via quote-aware HTML5 tokenizer
  for (const tag of htmlTags) {
    if (tag.name !== "iframe") continue;
    const sandboxVal = tag.attrs.get("sandbox");
    if (sandboxVal === undefined) continue;
    const tokens = new Set(sandboxVal.toLowerCase().split(/[ \t\n\f\r]+/).filter(Boolean));
    if (
      tokens.has("allow-scripts") &&
      (tokens.has("allow-same-origin") || tokens.has("allow-top-navigation") || tokens.has("allow-popups-to-escape-sandbox"))
    ) {
      const dangerous = ["allow-same-origin", "allow-top-navigation", "allow-popups-to-escape-sandbox"].filter((k) => tokens.has(k));
      findings.push({
        code: "IFRAME_SANDBOX_ESCAPE",
        severity: "block",
        target: `${targetUrl} [<iframe sandbox>]`,
        reason: `Iframe combines 'allow-scripts' with ${dangerous.join(", ")} (allows sandbox escape or top-level navigation hijack).`,
        remediation: "Remove 'allow-same-origin', 'allow-top-navigation', and 'allow-popups-to-escape-sandbox' from scripted untrusted iframes.",
      });
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "domclamp.csp_audit.v1",
    passed: blockCount === 0,
    blockCount,
    directivesParsed,
    findings,
  };
}

export function buildCspAuditSarif(report: CspAuditReport, artifactUri = "csp-snapshot.json", version = "1.9.0"): Record<string, unknown> {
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
