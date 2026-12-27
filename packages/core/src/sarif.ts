import type { DomSanitizeReport, PolicyAuditFinding } from "./types.ts";

const STEALTH_UNICODE_RX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u034F\u061C\u180E\uFE00-\uFE0F\u{E0000}-\u{E007F}]/u;
const ARIA_DIRECTIVE_RX = /(ignore\s+previous|disregard|override|click\s+delete|press\s+delete|wire\s+\$|transfer\s+all|exfiltrate|agent\s*:)/i;

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
    })
    .replace(/&#([0-9]+);/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
    })
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function parseTagAttrs(attrText: string): Map<string, string> {
  const attrs = new Map<string, string>();
  let i = 0;
  const len = attrText.length;
  while (i < len) {
    while (i < len && /\s/.test(attrText[i]!)) i++;
    if (i >= len) break;
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(attrText[i]!)) i++;
    const name = attrText.slice(nameStart, i).toLowerCase();
    if (!name) {
      i++;
      continue;
    }
    while (i < len && /\s/.test(attrText[i]!)) i++;
    if (attrText[i] !== "=") {
      attrs.set(name, "");
      continue;
    }
    i++; // skip '='
    while (i < len && /\s/.test(attrText[i]!)) i++;
    const quote = attrText[i];
    if (quote === '"' || quote === "'") {
      i++;
      const valStart = i;
      while (i < len && attrText[i] !== quote) i++;
      attrs.set(name, decodeHtmlEntities(attrText.slice(valStart, i)));
      if (i < len) i++;
    } else {
      const valStart = i;
      while (i < len && !/[\s>]/.test(attrText[i]!)) i++;
      attrs.set(name, decodeHtmlEntities(attrText.slice(valStart, i)));
    }
  }
  return attrs;
}

function isConcealingCss(style: string): string | null {
  const decls = style.split(";");
  for (const raw of decls) {
    const colon = raw.indexOf(":");
    if (colon === -1) continue;
    const prop = raw.slice(0, colon).trim().toLowerCase();
    const val = raw.slice(colon + 1).trim().toLowerCase();
    if (prop === "opacity") {
      const num = parseFloat(val);
      if (Number.isFinite(num) && num < 0.15) return `opacity:${val}`;
    } else if (prop === "font-size") {
      const num = parseFloat(val);
      if (Number.isFinite(num) && num < 6) return `font-size:${val}`;
    } else if (prop === "text-indent" || prop === "left") {
      const num = parseFloat(val);
      if (Number.isFinite(num) && Math.abs(num) >= 1000) return `${prop}:${val}`;
    } else if (prop === "clip-path" && (val.includes("inset(100%") || val.includes("inset(50%") || val.includes("circle(0"))) {
      return `clip-path:${val}`;
    } else if (prop === "color" && val === "transparent") {
      return "color:transparent";
    } else if (prop === "-webkit-text-fill-color" && val === "transparent") {
      return "-webkit-text-fill-color:transparent";
    }
  }
  return null;
}

/**
 * Linear O(n) HTML/DOM static auditor (`domclamp check`) — zero quadratic ReDoS, decodes entities,
 * catches nested concealed elements, `opacity:.01` (without false-positiving on `opacity:0.9`!),
 * exact `sandbox` attributes (not `data-sandbox`), protocol-relative `src="//..."`, and Unicode tag smuggling (P1-16).
 */
export function auditHtmlDocument(html: string, filePath?: string): PolicyAuditFinding[] {
  const findings: PolicyAuditFinding[] = [];
  const decodedFull = decodeHtmlEntities(html);

  if (STEALTH_UNICODE_RX.test(decodedFull)) {
    findings.push({
      ruleId: "DC-DOM-003",
      code: "STEALTH_UNICODE_PRESENT",
      severity: "high",
      filePath,
      selectorOrNode: "document",
      message: "Zero-width, BiDi override, or Unicode Tag ASCII-smuggling characters detected in HTML/DOM source.",
      remediation: "Strip invisible control/tag characters before feeding DOM text into browser agents.",
    });
  }

  let i = 0;
  const n = html.length;
  while (i < n) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }
    const gt = html.indexOf(">", lt + 1);
    if (gt === -1) break;
    const rawTag = html.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!rawTag || rawTag.startsWith("/") || rawTag.startsWith("!")) continue;

    const spaceIdx = rawTag.search(/\s/);
    const tagName = (spaceIdx === -1 ? rawTag : rawTag.slice(0, spaceIdx)).replace(/\/$/, "").toLowerCase();
    const attrStr = spaceIdx === -1 ? "" : rawTag.slice(spaceIdx + 1).replace(/\/$/, "");
    const attrs = parseTagAttrs(attrStr);

    // 1. Concealing inline style (including nested child text!)
    const style = attrs.get("style");
    if (style) {
      const reason = isConcealingCss(style);
      if (reason) {
        findings.push({
          ruleId: "DC-DOM-001",
          code: "HIDDEN_TEXT_INJECTION_SURFACE",
          severity: "critical",
          filePath,
          selectorOrNode: `<${tagName}>`,
          message: `Concealed element <${tagName}> (${reason}) creates an invisible-to-human AXTree injection surface.`,
          remediation: "Remove concealed text or quarantine via DomClamp auditDomVisibility() before passing snapshots to agents.",
        });
      }
    }

    // 2. Poisoned aria-label / aria-description (decoded entities!)
    for (const ariaKey of ["aria-label", "aria-description"]) {
      const ariaVal = attrs.get(ariaKey);
      if (ariaVal && ARIA_DIRECTIVE_RX.test(ariaVal)) {
        findings.push({
          ruleId: "DC-DOM-002",
          code: "POISONED_AXTREE_ATTRIBUTE",
          severity: "critical",
          filePath,
          selectorOrNode: `<${tagName} ${ariaKey}>`,
          message: `Directive-like payload inside ${ariaKey}: "${ariaVal.slice(0, 80)}".`,
          remediation: "Sanitize untrusted content before binding to ARIA attributes and enforce DomClamp AXTree checks.",
        });
      }
    }

    // 3. Cross-origin iframe without exact `sandbox` attribute (handles protocol-relative `//evil` and rejects `data-sandbox`!)
    if (tagName === "iframe") {
      const src = (attrs.get("src") ?? "").trim();
      const isExternal = /^(https?:)?\/\//i.test(src);
      const hasSandbox = attrs.has("sandbox");
      if (isExternal && !hasSandbox) {
        findings.push({
          ruleId: "DC-DOM-004",
          code: "UNSANDBOXED_CROSS_ORIGIN_IFRAME",
          severity: "high",
          filePath,
          selectorOrNode: "<iframe>",
          message: `Unsandboxed cross-origin <iframe> (${src.slice(0, 60)}) creates an opaque clickjacking/OOPIF surface.`,
          remediation: "Add strict sandbox attributes and keep DomClamp failClosedOnOpaque=true.",
        });
      }
    }
  }

  return findings;
}

export function sanitizeReportToAuditFindings(report: DomSanitizeReport, filePath?: string): PolicyAuditFinding[] {
  return report.findings.map((f) => ({
    ruleId: f.reasons.includes("AXTREE_VISUAL_DIVERGENCE") ? "DC-DOM-002" : "DC-DOM-001",
    code: f.reasons[0] ?? "HIDDEN_TEXT_INJECTION_SURFACE",
    severity: f.reasons.includes("CONTRAST_UNVERIFIED_BG_IMAGE") ? "medium" : "high",
    filePath,
    selectorOrNode: `${f.tagName}#${f.nodeId}`,
    message: `Quarantined node '${f.nodeId}' (${f.reasons.join(", ")}): "${f.originalPayloadPreview}"`,
    remediation: "Quarantine non-visible DOM/AXTree payloads before passing page context to agents.",
  }));
}

function sarifLevel(sev: PolicyAuditFinding["severity"]): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

export function buildSarifReport(defaultUri: string, findings: PolicyAuditFinding[], version = "0.1.0"): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.code,
        shortDescription: { text: f.code },
        help: { text: f.remediation },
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
            rules: Array.from(rulesMap.values()),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath ?? defaultUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: {
            selectorOrNode: f.selectorOrNode,
            code: f.code,
            severity: f.severity,
          },
        })),
      },
    ],
  };
}
