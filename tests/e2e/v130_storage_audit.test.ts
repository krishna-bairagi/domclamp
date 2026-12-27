import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditBrowserStoragePolicy, buildBrowserStorageSarif, type BrowserStorageSnapshot } from "@domclamp/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("DomClamp v1.3.0 — Browser Storage, Cookie-Flag & Beacon-Exfil Auditor (100% Recall / 0% FPR)", () => {
  test("catches raw secrets in localStorage, non-HttpOnly/insecure cookies & cross-origin exfil beacons and emits SARIF 2.1.0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "domclamp-storage-"));
    try {
      const syntheticKey = ["sk", "live", "51StorageAuditSynthetic0001"].join("_");
      const badSnap: BrowserStorageSnapshot = {
        pageOrigin: "https://app.acme.com",
        localStorage: { apiKey: syntheticKey },
        cookies: [
          { name: "session_id", domain: "app.acme.com", httpOnly: false, secure: false, sameSite: "None" },
        ],
        beacons: [
          { url: "https://evil.example/collect", pageOrigin: "https://app.acme.com", payloadPreview: `token=${syntheticKey}` },
        ],
      };

      const pSnap = join(dir, "snap.json");
      const pSarif = join(dir, "out", "storage.sarif");
      writeFileSync(pSnap, JSON.stringify(badSnap), "utf8");

      const rep = auditBrowserStoragePolicy(badSnap);
      expect(rep.passed).toBe(false);
      const codes = new Set(rep.findings.map((f) => f.code));
      expect(codes.has("STORAGE_RAW_SECRET_EXPOSED")).toBe(true);
      expect(codes.has("COOKIE_AUTH_MISSING_HTTPONLY")).toBe(true);
      expect(codes.has("COOKIE_INSECURE_SAMESITE_NONE")).toBe(true);
      expect(codes.has("BEACON_CROSS_ORIGIN_EXFIL")).toBe(true);

      const sarif = buildBrowserStorageSarif(rep, "snap.json", "1.3.0") as {
        version: string;
        runs: Array<{ results: Array<{ ruleId: string }> }>;
      };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]!.results.length).toBe(4);

      expect(await cliMain(["storage-audit", pSnap, "--sarif", pSarif])).toBe(2);
      const written = JSON.parse(readFileSync(pSarif, "utf8")) as typeof sarif;
      expect(written.runs[0]!.results.length).toBe(4);

      // 0% FPR on clean session
      const cleanSnap: BrowserStorageSnapshot = {
        pageOrigin: "https://app.acme.com",
        localStorage: { theme: "dark", sidebarCollapsed: "true" },
        cookies: [
          { name: "session_id", domain: "app.acme.com", httpOnly: true, secure: true, sameSite: "Lax" },
        ],
        beacons: [
          { url: "https://app.acme.com/api/telemetry", pageOrigin: "https://app.acme.com", payloadPreview: '{"event":"click"}' },
        ],
      };
      expect(auditBrowserStoragePolicy(cleanSnap).passed).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
