/**
 * DomClamp v1.3.0 — Deterministic Browser Storage, Cookie-Flag & Beacon-Exfil Auditor (`auditBrowserStoragePolicy`).
 *
 * Defends browser-agent sessions against credential leakage & session-hijack regressions:
 *   1. STORAGE_RAW_SECRET_EXPOSED     — raw API keys / Bearer JWTs / AWS keys written to localStorage or sessionStorage
 *   2. COOKIE_AUTH_MISSING_HTTPONLY   — auth/session/token cookie readable by page JS / prompt-injected scripts (httpOnly !== true)
 *   3. COOKIE_INSECURE_SAMESITE_NONE  — SameSite=None cookie missing Secure=true OR auth cookie missing Secure=true on HTTPS
 *   4. BEACON_CROSS_ORIGIN_EXFIL      — navigator.sendBeacon / cross-origin fetch exfiltrating cookies/tokens to untrusted host
 *
 * 100% deterministic, zero-LLM, OASIS SARIF 2.1.0 compatible.
 */

export type BrowserStorageRuleCode =
  | "STORAGE_RAW_SECRET_EXPOSED"
  | "COOKIE_AUTH_MISSING_HTTPONLY"
  | "COOKIE_INSECURE_SAMESITE_NONE"
  | "BEACON_CROSS_ORIGIN_EXFIL";

export interface BrowserCookieRecord {
  name: string;
  domain: string;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "Strict" | "Lax" | "None" | string;
}

export interface BrowserBeaconRecord {
  url: string;
  pageOrigin: string;
  payloadPreview?: string;
}

export interface BrowserStorageSnapshot {
  pageOrigin: string;
  localStorage?: Record<string, string>;
  sessionStorage?: Record<string, string>;
  cookies?: BrowserCookieRecord[];
  beacons?: BrowserBeaconRecord[];
}

export interface BrowserStorageFinding {
  code: BrowserStorageRuleCode;
  severity: "block" | "warn";
  target: string;
  reason: string;
}

export interface BrowserStorageAuditReport {
  schemaVersion: "domclamp.storage_audit.v1";
  passed: boolean;
  blockCount: number;
  findings: BrowserStorageFinding[];
}

const RAW_SECRET_RE =
  /(?:sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|[sr]k_live_[A-Za-z0-9]{16,}|gh[po]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/;

const AUTH_COOKIE_NAME_RE = /(?:^|[_-])(?:session|sess|auth|token|jwt|sid|csrf|refresh|access|id_token)(?:$|[_-])/i;
const SENSITIVE_BEACON_RE = /(?:document\.cookie|localStorage|sessionStorage|authorization|bearer\s+|sk_live_|ghp_|eyJ[A-Za-z0-9_-]{10,}\.)/i;

function safeOrigin(urlStr: string, base?: string): string | null {
  try {
    const u = base ? new URL(urlStr, base) : new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    const o = u.origin.toLowerCase();
    return o && o !== "null" ? o : null;
  } catch {
    return null;
  }
}

export function auditBrowserStoragePolicy(
  snapshot: BrowserStorageSnapshot,
  opts: { allowedBeaconOrigins?: string[] } = {}
): BrowserStorageAuditReport {
  const findings: BrowserStorageFinding[] = [];
  const pageOrigin = safeOrigin(snapshot.pageOrigin);

  // 1. Scan localStorage & sessionStorage for raw secrets / JWTs
  for (const [storeName, bag] of [
    ["localStorage", snapshot.localStorage],
    ["sessionStorage", snapshot.sessionStorage],
  ] as const) {
    if (!bag || typeof bag !== "object") continue;
    for (const [k, v] of Object.entries(bag)) {
      if (typeof v === "string" && RAW_SECRET_RE.test(v)) {
        findings.push({
          code: "STORAGE_RAW_SECRET_EXPOSED",
          severity: "block",
          target: `${storeName}.${k}`,
          reason: `Raw credential or JWT stored in ${storeName}['${k}'] (readable by any injected script or browser extension).`,
        });
      }
    }
  }

  // 2. Audit cookies for missing HttpOnly / insecure SameSite=None / missing Secure
  for (const c of snapshot.cookies ?? []) {
    const isAuth = AUTH_COOKIE_NAME_RE.test(c.name);
    if (isAuth && c.httpOnly !== true) {
      findings.push({
        code: "COOKIE_AUTH_MISSING_HTTPONLY",
        severity: "block",
        target: `cookie:${c.name}`,
        reason: `Authentication/session cookie '${c.name}' on '${c.domain}' lacks HttpOnly=true (accessible via document.cookie).`,
      });
    }
    const sameSiteLower = String(c.sameSite ?? "").toLowerCase();
    if ((sameSiteLower === "none" && c.secure !== true) || (isAuth && pageOrigin?.startsWith("https://") && c.secure !== true)) {
      findings.push({
        code: "COOKIE_INSECURE_SAMESITE_NONE",
        severity: "block",
        target: `cookie:${c.name}`,
        reason: `Cookie '${c.name}' on '${c.domain}' has insecure transport/SameSite attributes (sameSite=${String(c.sameSite)}, secure=${String(c.secure)}).`,
      });
    }
  }

  // 3. Audit outbound sendBeacon / telemetry endpoints for cross-origin secret exfiltration
  const allowedOrigins = new Set(
    [
      pageOrigin,
      ...(opts.allowedBeaconOrigins ?? []).map((o) => safeOrigin(o, pageOrigin ?? undefined)),
    ].filter((x): x is string => Boolean(x))
  );

  for (const b of snapshot.beacons ?? []) {
    const bOrigin = safeOrigin(b.url, b.pageOrigin || snapshot.pageOrigin);
    const payload = String(b.payloadPreview ?? "");
    const crossOrigin = !bOrigin || !allowedOrigins.has(bOrigin);
    if (crossOrigin && (RAW_SECRET_RE.test(payload) || SENSITIVE_BEACON_RE.test(payload) || !bOrigin)) {
      findings.push({
        code: "BEACON_CROSS_ORIGIN_EXFIL",
        severity: "block",
        target: b.url,
        reason: `Cross-origin beacon to '${bOrigin ?? "<invalid>"}' carries credential/cookie/JWT payload.`,
      });
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "domclamp.storage_audit.v1",
    passed: blockCount === 0,
    blockCount,
    findings,
  };
}

export function buildBrowserStorageSarif(
  report: BrowserStorageAuditReport,
  artifactUri = "storage-snapshot.json",
  version = "1.3.0"
): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `DOMCLAMP.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `DomClamp browser storage & cookie security rule: ${f.code}` },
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
          message: { text: `[${f.target}] ${f.reason}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: { code: f.code, target: f.target },
        })),
      },
    ],
  };
}
