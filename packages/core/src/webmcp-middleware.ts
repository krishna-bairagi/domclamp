/**
 * DomClamp v1.1.0 — W3C WebMCP `navigator.modelContext` Runtime Proxy Middleware
 * & Unified 5-Plane Quintet GitHub PR Summary Comment Formatter.
 *
 * 1. `createWebMcpModelContextProxy(target, opts)`:
 *    Drop-in wrapper around W3C `navigator.modelContext` (`registerTool` / `provideContext`)
 *    that deterministically audits EVERY page-registered tool via `auditWebMcpDeclarations()`
 *    before exposing it to an autonomous browser agent — blocking hidden forms, spoofed
 *    `readOnlyHint: true` destructive tools, stealth Unicode (`\p{Cf}`), and duplicate shadowing.
 *
 * 2. `formatQuintetPrCommentMarkdown(bundle, report, pack)`:
 *    Compiles an offline-verified 5-Plane Quintet Proof Bundle + Compliance Evidence Pack
 *    into a single, injection-safe GitHub PR Summary Comment table covering all 5 planes.
 */

import type { QuintetComplianceEvidencePack } from "./quintet-compliance.ts";
import type { QuintetProofBundle, QuintetVerificationReport } from "./quintet.ts";
import { auditWebMcpDeclarations, type WebMcpAuditReport, type WebMcpToolDeclaration } from "./webmcp-guard.ts";

export class DomClampWebMcpBlockedError extends Error {
  readonly report: WebMcpAuditReport;

  constructor(report: WebMcpAuditReport) {
    const first = report.findings[0];
    super(`[DomClamp:${first?.code ?? "WEBMCP_BLOCKED"}] ${first?.reason ?? "WebMCP tool registration blocked"}`);
    this.name = "DomClampWebMcpBlockedError";
    this.report = report;
  }
}

export interface WebMcpRegistrationInput {
  name: string;
  description: string;
  annotations?: {
    readOnlyHint?: boolean;
    requiresConfirmation?: boolean;
  };
  execute?: (...args: unknown[]) => unknown;
}

export interface NavigatorModelContextLike {
  registerTool(tool: WebMcpRegistrationInput): void;
  provideContext?(ctx: { tools: WebMcpRegistrationInput[] }): void;
}

export interface WebMcpProxyOptions {
  pageOrigin: string;
  allowedActionOrigins?: string[];
  onBlocked?: (report: WebMcpAuditReport) => void;
}

/**
 * Wraps a browser `navigator.modelContext` object so untrusted page scripts cannot register
 * prompt-injected, shadowed, or unconfirmed destructive WebMCP tools.
 */
export function createWebMcpModelContextProxy<T extends NavigatorModelContextLike>(
  target: T,
  opts: WebMcpProxyOptions
): T & { getRegisteredDeclarations(): WebMcpToolDeclaration[] } {
  const registered: WebMcpToolDeclaration[] = [];

  const toDecl = (tool: WebMcpRegistrationInput): WebMcpToolDeclaration => ({
    toolName: String(tool.name ?? ""),
    description: String(tool.description ?? ""),
    source: "imperative_registerTool",
    pageOrigin: opts.pageOrigin,
    readOnlyHint: tool.annotations?.readOnlyHint,
    requiresConfirmation: tool.annotations?.requiresConfirmation,
  });

  const validateBatch = (incoming: WebMcpRegistrationInput[], replaceExisting: boolean): WebMcpToolDeclaration[] => {
    const nextDecls = incoming.map(toDecl);
    const combined = replaceExisting ? nextDecls : [...registered, ...nextDecls];
    const report = auditWebMcpDeclarations(combined, { allowedActionOrigins: opts.allowedActionOrigins });
    if (!report.allowed) {
      opts.onBlocked?.(report);
      throw new DomClampWebMcpBlockedError(report);
    }
    return nextDecls;
  };

  const proxyObj = {
    registerTool(tool: WebMcpRegistrationInput): void {
      const validated = validateBatch([tool], false);
      target.registerTool(tool);
      registered.push(...validated);
    },
    provideContext(ctx: { tools: WebMcpRegistrationInput[] }): void {
      const tools = Array.isArray(ctx?.tools) ? ctx.tools : [];
      const validated = validateBatch(tools, true);
      if (typeof target.provideContext === "function") {
        target.provideContext(ctx);
      } else {
        for (const t of tools) target.registerTool(t);
      }
      registered.length = 0;
      registered.push(...validated);
    },
    getRegisteredDeclarations(): WebMcpToolDeclaration[] {
      return [...registered];
    },
  };

  return proxyObj as unknown as T & { getRegisteredDeclarations(): WebMcpToolDeclaration[] };
}

function escapeMd(s: string): string {
  return String(s ?? "")
    .replace(/[\r\n]+/g, " ")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
}

const PLANE_LABELS: Record<string, string> = {
  shroudkey: "Plane 1 · ShroudKey (Egress & Secrets)",
  alibilock: "Plane 2 · AlibiLock (Code & CI Truth)",
  rowlatch: "Plane 3 · RowLatch (SQL & Migrations)",
  idemseal: "Plane 4 · IdemSeal (External APIs & Spend)",
  domclamp: "Plane 5 · DomClamp (Browser & WebMCP)",
};

/**
 * Formats an offline-verified 5-Plane Autonomous Agent Safety Quintet Bundle and
 * Compliance Evidence Pack into an injection-safe GitHub PR Summary Comment.
 */
export function formatQuintetPrCommentMarkdown(
  bundle: QuintetProofBundle,
  report: QuintetVerificationReport,
  pack: QuintetComplianceEvidencePack
): string {
  const badge = report.valid ? "VERIFIED" : "BLOCKED / INVALID";
  const lines: string[] = [
    `<!-- quintet-safety-summary -->`,
    `## 5-Plane Autonomous Agent Safety Quintet — ${badge}`,
    ``,
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Bundle Schema** | \`${escapeMd(bundle.schemaVersion)}\` |`,
    `| **Verified Planes** | **${report.verifiedPlanesCount}/5** |`,
    `| **Compliance Controls Evidenced** | **${pack.evidencedControlsCount}/${pack.totalControlsCount}** (EU AI Act Art. 12/14/15 · EU CRA · SOC 2) |`,
    `| **Quintet Merkle Root** | \`${escapeMd(report.quintetRootSha256)}\` |`,
    `| **Compliance Pack SHA-256** | \`${escapeMd(pack.packSha256)}\` |`,
    ``,
    `### Cryptographic Plane Verification`,
    ``,
    `| Plane | Present | Linked | Status | Key Fingerprint |`,
    `| :--- | :---: | :---: | :---: | :--- |`,
  ];

  for (const p of report.planes) {
    const label = PLANE_LABELS[p.plane] ?? p.plane;
    const status = !p.present ? "MISSING" : p.valid ? "PASS" : "FAIL";
    const fp = p.fingerprint ? `\`${escapeMd(p.fingerprint.slice(0, 16))}…\`` : "—";
    lines.push(
      `| ${escapeMd(label)} | ${p.present ? "yes" : "no"} | ${p.linkedInDomClamp ? "yes" : "no"} | **${status}** | ${fp} |`
    );
  }

  lines.push(
    ``,
    `### Regulatory & Audit Control Mapping`,
    ``,
    `| Control | Framework | Status |`,
    `| :--- | :--- | :---: |`
  );
  for (const c of pack.controls) {
    lines.push(`| \`${escapeMd(c.controlId)}\` | ${escapeMd(c.framework)} | **${escapeMd(c.status)}** |`);
  }

  if (report.errors.length > 0) {
    lines.push(``, `### Verification Failures`, ``);
    for (const err of report.errors) {
      lines.push(`- ${escapeMd(err)}`);
    }
  }

  lines.push(``, `> ${escapeMd(pack.scopeDisclaimer)}`, ``);
  return lines.join("\n");
}
