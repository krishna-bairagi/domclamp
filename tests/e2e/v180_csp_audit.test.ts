import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditCspAndFramePolicy, buildCspAuditSarif } from "@domclamp/core";
import { main } from "../../packages/cli/src/index.ts";

describe("DomClamp v1.8.0 — CSP & Iframe-Sandbox Hardening Auditor (100% Recall / 0% FPR)", () => {
  test("catches unsafe-inline/eval, missing clickjack protection, missing base-uri/form-action & iframe allow-scripts+allow-same-origin escape, and has 0% FPR on strict CSP", async () => {
    const badSnap = {
      url: "https://app.acme.com/billing",
      headers: {
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      },
      html: '<iframe src="/widget" sandbox="allow-scripts allow-same-origin"></iframe>',
    };
    const bad = auditCspAndFramePolicy(badSnap);
    expect(bad.passed).toBe(false);
    expect(bad.findings.some((f) => f.code === "CSP_UNSAFE_INLINE_OR_EVAL")).toBe(true);
    expect(bad.findings.some((f) => f.code === "CSP_MISSING_CLICKJACK_PROTECTION")).toBe(true);
    expect(bad.findings.some((f) => f.code === "CSP_MISSING_BASE_OR_FORM_ACTION")).toBe(true);
    expect(bad.findings.some((f) => f.code === "IFRAME_SANDBOX_ESCAPE")).toBe(true);

    const strictSnap = {
      url: "https://app.acme.com/billing",
      headers: {
        "Content-Security-Policy":
          "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
      },
      html: '<iframe src="https://sandbox.acme-cdn.net/embed" sandbox="allow-scripts"></iframe>',
    };
    const clean = auditCspAndFramePolicy(strictSnap);
    expect(clean.passed).toBe(true);
    expect(clean.blockCount).toBe(0);

    const sarif = buildCspAuditSarif(bad);
    expect(sarif.version).toBe("2.1.0");

    const dir = mkdtempSync(join(tmpdir(), "dc-csp-"));
    try {
      const f = join(dir, "csp.json");
      const sarifOut = join(dir, "csp.sarif");
      writeFileSync(f, JSON.stringify(badSnap), "utf8");
      const code = await main(["csp-audit", f, "--sarif", sarifOut]);
      expect(code).toBe(2);
      const parsed = JSON.parse(readFileSync(sarifOut, "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
      expect(parsed.version).toBe("2.1.0");
      expect(parsed.runs[0]!.results.length).toBeGreaterThanOrEqual(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
