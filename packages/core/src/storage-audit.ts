/**
 * DomClamp v1.4.0 — Red-Team Hardened Browser Storage, Cookie-Flag & Beacon-Exfil Auditor.
 *
 * Hardened against ALL Claude Opus v1.3.0 audit findings (P0-DC-A, P0-DC-B, P1-DC1..DC4):
 *   - P0-DC-A: Catches ALL major framework default session cookies (`sessionid`, `PHPSESSID`, `JSESSIONID`,
 *     `connect.sid`, `ASP.NET_SessionId`, `accessToken`, `sess|auth|token|jwt|sid|csrf|xsrf|refresh|access|remember`)
 *     AND flags sensitive storage keys (`localStorage.token = "..."`)!
 *   - P0-DC-B: Extracts EVERY cookie `value` and storage value (len >= 8) from the snapshot and detects
 *     cross-origin beacons exfiltrating any of them raw, URL-decoded, OR Base64-decoded!
 *   - P1-DC1..DC4: Caps scanned string length at 64KB + bounded JWT regex (ZERO ReDoS on 200KB `"eyJ".repeat(n)`,
 *     catches `alg:none` unsigned JWTs), expands secret prefixes (`ghs_`/`ghu_`/`ghr_`, `xox[abp]-`, `AIza`, `ASIA`,
 *     `sk_test_`, `whsec_`, `sk-ant-admin01-`), blocks auth cookies on cleartext non-localhost `http://`, and
 *     gracefully handles `null`/non-object cookie entries without crashing.
 */

export type BrowserStorageRuleCode =
  | "STORAGE_RAW_SECRET_EXPOSED"
  | "COOKIE_AUTH_MISSING_HTTPONLY"
  | "COOKIE_INSECURE_SAMESITE_NONE"
  | "BEACON_CROSS_ORIGIN_EXFIL";

export interface BrowserCookieRecord {
  name: string;
  domain: string;
  value?: string;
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

const MAX_SCAN_LEN = 65_536;

// P1-DC1 & P1-DC2: Bounded, zero-ReDoS secret patterns including alg:none JWTs, Slack, Google, AWS STS, GitHub, Stripe, OpenAI/Anthropic
const RAW_SECRET_RE =
  /(?:sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{40,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|xox[abp]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16}|\beyJ[A-Za-z0-9_-]{4,2048}\.eyJ[A-Za-z0-9_-]{4,4096}\.[A-Za-z0-9_-]{0,2048})/;

// P0-DC-A: Substring match covering Django sessionid, PHPSESSID, JSESSIONID, connect.sid, ASP.NET_SessionId, accessToken, etc.
const AUTH_NAME_RE =
  /(?:sess|auth|token|jwt|sid|csrf|xsrf|refresh|access_?key|access_?token|id_?token|api_?key|secret|remember)/i;

const SENSITIVE_BEACON_RE = /(?:document\.cookie|localStorage|sessionStorage|authorization\s*:|bearer\s+)/i;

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

function isLocalhostOrigin(origin: string | null): boolean {
  if (!origin) return false;
  try {
    const h = new URL(origin).hostname.toLowerCase();
    return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
  } catch {
    return false;
  }
}

function safeDecodeUri(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function decodeBase64Candidates(s: string): string[] {
  const out: string[] = [];
  const matches = s.match(/[A-Za-z0-9+/_-]{12,}={0,2}/g);
  if (!matches) return out;
  for (const m of matches.slice(0, 32)) {
    try {
      const norm = m.replace(/-/g, "+").replace(/_/g, "/");
      const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
      out.push(atob(padded));
    } catch {
      // ignore
    }
  }
  return out;
}

export function auditBrowserStoragePolicy(
  snapshot: BrowserStorageSnapshot,
  opts: { allowedBeaconOrigins?: string[]; allowedStorageKeys?: string[] } = {}
): BrowserStorageAuditReport {
  const findings: BrowserStorageFinding[] = [];
  const pageOrigin = safeOrigin(snapshot.pageOrigin);
  const allowedKeySet = new Set((opts.allowedStorageKeys ?? []).map((k) => k.toLowerCase()));
  const secretValues = new Set<string>();

  // 1. Scan localStorage & sessionStorage for raw secrets/JWTs AND sensitive auth key names
  for (const [storeName, bag] of [
    ["localStorage", snapshot.localStorage],
    ["sessionStorage", snapshot.sessionStorage],
  ] as const) {
    if (!bag || typeof bag !== "object") continue;
    for (const [k, v] of Object.entries(bag)) {
      if (typeof v !== "string") continue;
      const boundedVal = v.slice(0, MAX_SCAN_LEN);
      if (boundedVal.length >= 8) secretValues.add(boundedVal);
      const keyIsSensitive = AUTH_NAME_RE.test(k) && !allowedKeySet.has(k.toLowerCase()) && boundedVal.length >= 8;
      if (RAW_SECRET_RE.test(boundedVal) || keyIsSensitive) {
        findings.push({
          code: "STORAGE_RAW_SECRET_EXPOSED",
          severity: "block",
          target: `${storeName}.${k}`,
          reason: `Credential/token stored in ${storeName}['${k}'] (readable by any injected script or browser extension).`,
        });
      }
    }
  }

  // 2. Audit cookies for missing HttpOnly / insecure SameSite=None / missing Secure / cleartext HTTP
  for (const rawCookie of snapshot.cookies ?? []) {
    // P1-DC4: Skip null/non-object entries safely without crashing!
    if (!rawCookie || typeof rawCookie !== "object" || typeof rawCookie.name !== "string") continue;
    const c = rawCookie;
    if (typeof c.value === "string" && c.value.length >= 8) {
      secretValues.add(c.value.slice(0, MAX_SCAN_LEN));
    }
    const isAuth = AUTH_NAME_RE.test(c.name);
    if (isAuth && c.httpOnly !== true) {
      findings.push({
        code: "COOKIE_AUTH_MISSING_HTTPONLY",
        severity: "block",
        target: `cookie:${c.name}`,
        reason: `Authentication/session cookie '${c.name}' on '${c.domain}' lacks HttpOnly=true (accessible via document.cookie).`,
      });
    }
    const sameSiteLower = String(c.sameSite ?? "").toLowerCase();
    const isCleartextRemoteHttp = Boolean(pageOrigin?.startsWith("http://") && !isLocalhostOrigin(pageOrigin));
    if (
      (sameSiteLower === "none" && c.secure !== true) ||
      (isAuth && pageOrigin?.startsWith("https://") && c.secure !== true) ||
      (isAuth && isCleartextRemoteHttp)
    ) {
      findings.push({
        code: "COOKIE_INSECURE_SAMESITE_NONE",
        severity: "block",
        target: `cookie:${c.name}`,
        reason: `Cookie '${c.name}' on '${c.domain}' has insecure transport/SameSite attributes (origin=${pageOrigin ?? "<invalid>"}, sameSite=${String(c.sameSite)}, secure=${String(c.secure)}).`,
      });
    }
  }

  // 3. Audit outbound sendBeacon / telemetry endpoints for cross-origin secret/cookie/storage exfiltration
  const allowedOrigins = new Set(
    [
      pageOrigin,
      ...(opts.allowedBeaconOrigins ?? []).map((o) => safeOrigin(o, pageOrigin ?? undefined)),
    ].filter((x): x is string => Boolean(x))
  );

  for (const b of snapshot.beacons ?? []) {
    if (!b || typeof b !== "object" || typeof b.url !== "string") continue;
    const bOrigin = safeOrigin(b.url, b.pageOrigin || snapshot.pageOrigin);
    const payload = String(b.payloadPreview ?? "").slice(0, MAX_SCAN_LEN);
    const crossOrigin = !bOrigin || !allowedOrigins.has(bOrigin);
    if (!crossOrigin) continue;

    // P0-DC-B (+ v1.5.0 URL-query hardening): Compare BOTH beacon URL (query/path/fragment) AND body
    // (raw, URL-decoded, Base64-decoded of raw & URL-decoded) against snapshot cookies & storage values!
    const urlPart = b.url.slice(0, MAX_SCAN_LEN);
    const decodedUrl = safeDecodeUri(urlPart);
    const decodedPayload = safeDecodeUri(payload);
    const b64Chunks = [
      ...decodeBase64Candidates(urlPart),
      ...decodeBase64Candidates(decodedUrl),
      ...decodeBase64Candidates(payload),
      ...decodeBase64Candidates(decodedPayload),
    ];
    const surfaces = [urlPart, decodedUrl, payload, decodedPayload, ...b64Chunks];

    let matchedSnapshotSecret = false;
    for (const secret of secretValues) {
      if (surfaces.some((s) => s.includes(secret))) {
        matchedSnapshotSecret = true;
        break;
      }
    }

    const matchedPattern = surfaces.some((s) => RAW_SECRET_RE.test(s) || SENSITIVE_BEACON_RE.test(s));
    if (matchedSnapshotSecret || matchedPattern || !bOrigin) {
      findings.push({
        code: "BEACON_CROSS_ORIGIN_EXFIL",
        severity: "block",
        target: b.url,
        reason: matchedSnapshotSecret
          ? `Cross-origin beacon to '${bOrigin ?? "<invalid>"}' exfiltrates a session cookie or storage value from this page.`
          : `Cross-origin beacon to '${bOrigin ?? "<invalid>"}' carries credential/cookie/JWT payload.`,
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
  version = "1.7.0"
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
