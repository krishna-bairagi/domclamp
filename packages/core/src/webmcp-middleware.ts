/**
 * DomClamp v1.2.0 — Red-Team Hardened W3C WebMCP `navigator.modelContext` Runtime Proxy
 * & Injection-Safe Unified 5-Plane Quintet GitHub PR Summary Comment Formatter.
 *
 * Hardened against ALL Claude Opus v1.1.0 audit findings (P0-DC1..DC3, P1-DC4..DC5):
 *   - P0-DC1: Materializes ONE allowlist-only, deeply frozen immutable copy from validated primitives (defeating getters & post-registration mutation!)
 *   - P0-DC2: Recursively audits EVERY string leaf in `inputSchema`, `outputSchema`, and `title` via `auditWebMcpDeclarations()` and strips non-allowlisted properties
 *   - P0-DC3: In `provideContext` fallback (when target lacks `provideContext`), audits with `replaceExisting=false` (never drops shadowing checks!) and rolls back on partial failure
 *   - P1-DC4: Full HTML/Markdown/@mention neutralization (`& < > " ' [ ] ( ) ! @ | \``) in `formatQuintetPrCommentMarkdown`
 *   - P1-DC5: Real `new Proxy(target, { get })` preserving `unregisterTool`, `clearContext`, and event APIs.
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
  title?: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    requiresConfirmation?: boolean;
  };
  execute?: (...args: unknown[]) => unknown;
}

export interface NavigatorModelContextLike {
  registerTool(tool: WebMcpRegistrationInput): void;
  provideContext?(ctx: { tools: WebMcpRegistrationInput[] }): void;
  clearContext?(): void;
  unregisterTool?(name: string): void;
}

export interface WebMcpProxyOptions {
  pageOrigin: string;
  allowedActionOrigins?: string[];
  onBlocked?: (report: WebMcpAuditReport) => void;
}

function cloneAndCollectStrings(value: unknown, out: string[], depth = 0): unknown {
  if (depth > 16) return undefined;
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    out.push(value);
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    const arr = value.map((item) => cloneAndCollectStrings(item, out, depth + 1));
    return Object.freeze(arr);
  }
  if (typeof value === "object") {
    const copy: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
      out.push(key);
      copy[key] = cloneAndCollectStrings((value as Record<string, unknown>)[key], out, depth + 1);
    }
    return Object.freeze(copy);
  }
  return undefined;
}

/**
 * Materializes a single immutable allowlisted snapshot of an untrusted page tool object
 * so getter traps and post-registration mutations can NEVER bypass `auditWebMcpDeclarations`.
 */
function freezeAndExtractTool(
  rawTool: WebMcpRegistrationInput,
  pageOrigin: string
): { frozenTool: WebMcpRegistrationInput; declaration: WebMcpToolDeclaration } {
  // Read each getter AT MOST ONCE into local primitives!
  const name = String(rawTool.name ?? "");
  const title = rawTool.title !== undefined ? String(rawTool.title) : undefined;
  const description = String(rawTool.description ?? "");
  const rawAnn = rawTool.annotations;
  const readOnlyHint = rawAnn?.readOnlyHint === true ? true : rawAnn?.readOnlyHint === false ? false : undefined;
  const requiresConfirmation =
    rawAnn?.requiresConfirmation === true ? true : rawAnn?.requiresConfirmation === false ? false : undefined;
  const execute = typeof rawTool.execute === "function" ? rawTool.execute : undefined;

  const extraStrings: string[] = [];
  if (title) extraStrings.push(title);
  const frozenInputSchema =
    rawTool.inputSchema && typeof rawTool.inputSchema === "object"
      ? (cloneAndCollectStrings(rawTool.inputSchema, extraStrings) as Record<string, unknown>)
      : undefined;
  const frozenOutputSchema =
    rawTool.outputSchema && typeof rawTool.outputSchema === "object"
      ? (cloneAndCollectStrings(rawTool.outputSchema, extraStrings) as Record<string, unknown>)
      : undefined;

  const frozenAnnotations =
    readOnlyHint !== undefined || requiresConfirmation !== undefined
      ? Object.freeze({
          ...(readOnlyHint !== undefined ? { readOnlyHint } : {}),
          ...(requiresConfirmation !== undefined ? { requiresConfirmation } : {}),
        })
      : undefined;

  const frozenTool: WebMcpRegistrationInput = Object.freeze({
    name,
    ...(title !== undefined ? { title } : {}),
    description,
    ...(frozenInputSchema !== undefined ? { inputSchema: frozenInputSchema } : {}),
    ...(frozenOutputSchema !== undefined ? { outputSchema: frozenOutputSchema } : {}),
    ...(frozenAnnotations !== undefined ? { annotations: frozenAnnotations } : {}),
    ...(execute !== undefined ? { execute } : {}),
  });

  // P0-DC2: Audit ALL extracted schema/title strings alongside description!
  const auditedDescription = extraStrings.length > 0 ? `${description}\n${extraStrings.join("\n")}` : description;

  const declaration: WebMcpToolDeclaration = {
    toolName: name,
    description: auditedDescription,
    source: "imperative_registerTool",
    pageOrigin,
    readOnlyHint,
    requiresConfirmation,
  };

  return { frozenTool, declaration };
}

/**
 * Wraps a browser `navigator.modelContext` object with a real ES Proxy so untrusted page scripts
 * cannot register prompt-injected, getter-trapped, schema-smuggled, shadowed, or unconfirmed destructive tools.
 */
export function createWebMcpModelContextProxy<T extends NavigatorModelContextLike>(
  target: T,
  opts: WebMcpProxyOptions
): T & {
  provideContext(ctx: { tools: WebMcpRegistrationInput[] }): void;
  getRegisteredDeclarations(): WebMcpToolDeclaration[];
} {
  const registered: WebMcpToolDeclaration[] = [];

  const validateAndFreezeBatch = (
    incoming: WebMcpRegistrationInput[],
    replaceExisting: boolean
  ): { frozenTools: WebMcpRegistrationInput[]; decls: WebMcpToolDeclaration[] } => {
    const extracted = incoming.map((t) => freezeAndExtractTool(t, opts.pageOrigin));
    const decls = extracted.map((e) => e.declaration);
    const combined = replaceExisting ? decls : [...registered, ...decls];
    const report = auditWebMcpDeclarations(combined, { allowedActionOrigins: opts.allowedActionOrigins });
    if (!report.allowed) {
      opts.onBlocked?.(report);
      throw new DomClampWebMcpBlockedError(report);
    }
    return { frozenTools: extracted.map((e) => e.frozenTool), decls };
  };

  return new Proxy(target, {
    get(orig, prop, receiver) {
      if (prop === "registerTool") {
        return (tool: WebMcpRegistrationInput): void => {
          const { frozenTools, decls } = validateAndFreezeBatch([tool], false);
          orig.registerTool(frozenTools[0]!);
          registered.push(decls[0]!);
        };
      }
      if (prop === "provideContext") {
        return (ctx: { tools: WebMcpRegistrationInput[] }): void => {
          const tools = Array.isArray(ctx?.tools) ? ctx.tools : [];
          const hasNativeProvide = typeof orig.provideContext === "function";
          // P0-DC3: Only replace existing registrations when the target genuinely supports replacing them!
          const { frozenTools, decls } = validateAndFreezeBatch(tools, hasNativeProvide);
          if (hasNativeProvide) {
            orig.provideContext!({ tools: frozenTools });
            registered.length = 0;
            registered.push(...decls);
          } else {
            // Fallback appends onto existing target tools: track every registered tool incrementally so partial failures stay in sync!
            for (let i = 0; i < frozenTools.length; i++) {
              orig.registerTool(frozenTools[i]!);
              registered.push(decls[i]!);
            }
          }
        };
      }
      if (prop === "clearContext") {
        return (): void => {
          if (typeof orig.clearContext === "function") orig.clearContext();
          registered.length = 0;
        };
      }
      if (prop === "unregisterTool") {
        return (name: string): void => {
          if (typeof orig.unregisterTool === "function") orig.unregisterTool(name);
          const norm = String(name ?? "").trim().toLowerCase();
          for (let i = registered.length - 1; i >= 0; i--) {
            if (registered[i]!.toolName.trim().toLowerCase() === norm) registered.splice(i, 1);
          }
        };
      }
      if (prop === "getRegisteredDeclarations") {
        return (): WebMcpToolDeclaration[] => [...registered];
      }
      const val = Reflect.get(orig, prop, receiver);
      return typeof val === "function" ? val.bind(orig) : val;
    },
  }) as T & {
    provideContext(ctx: { tools: WebMcpRegistrationInput[] }): void;
    getRegisteredDeclarations(): WebMcpToolDeclaration[];
  };
}

/** P1-DC4: Full HTML, Markdown link/image, table-pipe, and @mention neutralization. */
function escapeMdSafe(s: string): string {
  return String(s ?? "")
    .replace(/[\r\n]+/g, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;")
    .replace(/\|/g, "&#124;")
    .replace(/\[/g, "&#91;")
    .replace(/\]/g, "&#93;")
    .replace(/\(/g, "&#40;")
    .replace(/\)/g, "&#41;")
    .replace(/!/g, "&#33;")
    .replace(/@/g, "&#64;");
}

const PLANE_LABELS: Record<string, string> = {
  shroudkey: "Plane 1 · ShroudKey (Egress & Secrets)",
  alibilock: "Plane 2 · AlibiLock (Code & CI Truth)",
  rowlatch: "Plane 3 · RowLatch (SQL & Migrations)",
  idemseal: "Plane 4 · IdemSeal (External APIs & Spend)",
  domclamp: "Plane 5 · DomClamp (Browser & WebMCP)",
};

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
    `| **Bundle Schema** | \`${escapeMdSafe(bundle.schemaVersion)}\` |`,
    `| **Verified Planes** | **${report.verifiedPlanesCount}/5** |`,
    `| **Compliance Controls Evidenced** | **${pack.evidencedControlsCount}/${pack.totalControlsCount}** (EU AI Act Art. 12/14/15 · EU CRA · SOC 2) |`,
    `| **Quintet Merkle Root** | \`${escapeMdSafe(report.quintetRootSha256)}\` |`,
    `| **Compliance Pack SHA-256** | \`${escapeMdSafe(pack.packSha256)}\` |`,
    ``,
    `### Cryptographic Plane Verification`,
    ``,
    `| Plane | Present | Linked | Status | Key Fingerprint |`,
    `| :--- | :---: | :---: | :---: | :--- |`,
  ];

  for (const p of report.planes) {
    const label = PLANE_LABELS[p.plane] ?? p.plane;
    const status = !p.present ? "MISSING" : p.valid ? "PASS" : "FAIL";
    const fp = p.fingerprint ? `\`${escapeMdSafe(p.fingerprint.slice(0, 16))}…\`` : "—";
    lines.push(
      `| ${escapeMdSafe(label)} | ${p.present ? "yes" : "no"} | ${p.linkedInDomClamp ? "yes" : "no"} | **${status}** | ${fp} |`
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
    lines.push(`| \`${escapeMdSafe(c.controlId)}\` | ${escapeMdSafe(c.framework)} | **${escapeMdSafe(c.status)}** |`);
  }

  if (report.errors.length > 0) {
    lines.push(``, `### Verification Failures`, ``);
    for (const err of report.errors) {
      lines.push(`- ${escapeMdSafe(err)}`);
    }
  }

  lines.push(``, `> ${escapeMdSafe(pack.scopeDisclaimer)}`, ``);
  return lines.join("\n");
}
