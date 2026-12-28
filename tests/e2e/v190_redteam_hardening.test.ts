import { describe, expect, test } from "bun:test";
import { auditCspAndFramePolicy } from "@domclamp/core";

describe("DomClamp v1.9.0 — 4th Red-Team Audit Regressions on CSP & Frame Auditor (P0-DC-1..4, P1-DC-1)", () => {
  test("closes P0-DC-1..4 & P1-DC-1: script-src-elem/attr, https:/blob:/http:// wildcards, comma multi-policy, decoy/entity/gt iframe attrs, nonce+strict-dynamic & comment 0% FPR", () => {
    // P0-DC-1: script-src-elem & script-src-attr bypasses MUST be caught!
    const r1 = auditCspAndFramePolicy({
      headers: {
        "Content-Security-Policy":
          "default-src 'none'; script-src 'self'; script-src-elem 'unsafe-inline' https://evil.tld; script-src-attr 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      },
    });
    expect(r1.passed).toBe(false);
    expect(r1.findings.some((f) => f.code === "CSP_UNSAFE_INLINE_OR_EVAL")).toBe(true);

    // P0-DC-2: Wildcard schemes `https:`, `blob:`, and cleartext `http://evil.com` MUST be caught!
    const r2 = auditCspAndFramePolicy({
      headers: {
        "Content-Security-Policy":
          "default-src 'none'; script-src https: blob:; base-uri https:; form-action http://evil.com; frame-ancestors https:",
      },
    });
    expect(r2.passed).toBe(false);
    expect(r2.findings.some((f) => f.code === "CSP_UNSAFE_INLINE_OR_EVAL")).toBe(true);
    expect(r2.findings.some((f) => f.code === "CSP_MISSING_CLICKJACK_PROTECTION")).toBe(true);
    expect(r2.findings.some((f) => f.code === "CSP_MISSING_BASE_OR_FORM_ACTION")).toBe(true);

    // P0-DC-3: Comma-separated multi-policy `'unsafe-inline',` MUST NOT evade token matching!
    const r3 = auditCspAndFramePolicy({
      headers: {
        "Content-Security-Policy": "script-src 'unsafe-inline', base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      },
    });
    expect(r3.passed).toBe(false);

    // P0-DC-4: Decoy `title="sandbox=none"`, `>` inside attribute, and HTML entity `&#97;llow-scripts` MUST all be caught!
    const r4 = auditCspAndFramePolicy({
      headers: {
        "Content-Security-Policy":
          "default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      },
      html: '<iframe title="a > b sandbox=none" sandbox="&#97;llow-scripts allow-same-origin" src="https://example.com"></iframe>',
    });
    expect(r4.passed).toBe(false);
    expect(r4.findings.some((f) => f.code === "IFRAME_SANDBOX_ESCAPE")).toBe(true);

    // P1-DC-1: CSP3 nonce + strict-dynamic + empty `frame-ancestors;` + commented `<iframe>` MUST have 0% FPR!
    const clean = auditCspAndFramePolicy({
      headers: {
        "Content-Security-Policy":
          "default-src 'none'; script-src 'nonce-AbCdEf1234567890GhIj' 'unsafe-inline' 'strict-dynamic' https:; base-uri 'none'; form-action 'self'; frame-ancestors;",
      },
      html: '<!-- <iframe sandbox="allow-scripts allow-same-origin"></iframe> --><code><iframe sandbox="allow-scripts allow-same-origin"></iframe></code>',
    });
    expect(clean.passed).toBe(true);
  });
});
