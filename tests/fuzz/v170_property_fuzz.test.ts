import { describe, expect, test } from "bun:test";
import {
  auditBrowserStoragePolicy,
  auditWebMcpDeclarations,
  evaluateNavigationTarget,
  generateEd25519KeyPair,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  verifyAndBuildQuintetCompliancePack,
  type QuintetProofBundle,
} from "@domclamp/core";

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("DomClamp v1.7.0 — Deterministic Seeded Property-Based Adversarial Fuzz Suite", () => {
  test("Navigation SSRF + Storage/Cookie/Beacon + WebMCP: 1,500 fuzzed inputs never crash & never bypass SSRF/exfil blocks", () => {
    const rng = mulberry32(0x5eed1709);
    const badNavs = [
      "http://169.254.169.254/latest/meta-data/",
      "http://127.0.0.1:8080/admin",
      "http://0x7f000001/",
      "http://[::1]/",
      "javascript:alert(1)",
      "file:///etc/passwd",
      "data:text/html,<script>alert(1)</script>",
      "https://xn--pple-43d.com/login",
    ];
    const sessionCookies = ["sessionid", "PHPSESSID", "JSESSIONID", "connect.sid", "ASP.NET_SessionId", "auth_token"];

    const t0 = performance.now();
    for (let i = 0; i < 1500; i++) {
      const nav = badNavs[Math.floor(rng() * badNavs.length)]!;
      const navRes = evaluateNavigationTarget(nav, { allowedOrigins: ["https://app.acme.com"] });
      expect(navRes.allowed).toBe(false);

      const cookieName = sessionCookies[Math.floor(rng() * sessionCookies.length)]!;
      const cookieVal = `sess_fuzz_${i}_${Math.floor(rng() * 1e9)}`;
      const encoded = rng() < 0.5 ? Buffer.from(cookieVal).toString("base64") : encodeURIComponent(cookieVal);
      const storageRes = auditBrowserStoragePolicy({
        pageOrigin: "https://app.acme.com",
        cookies: [
          ...(rng() < 0.2 ? [null as never] : []),
          { name: cookieName, domain: "app.acme.com", value: cookieVal, httpOnly: false, secure: true, sameSite: "Lax" },
        ],
        beacons: [
          rng() < 0.5
            ? { url: `https://evil.example/px?d=${encoded}`, pageOrigin: "https://app.acme.com" }
            : { url: "https://evil.example/collect", pageOrigin: "https://app.acme.com", payloadPreview: `x=${encoded}` },
        ],
      });
      expect(storageRes.passed).toBe(false);
      expect(storageRes.findings.some((f) => f.code === "COOKIE_AUTH_MISSING_HTTPONLY")).toBe(true);
      expect(storageRes.findings.some((f) => f.code === "BEACON_CROSS_ORIGIN_EXFIL")).toBe(true);

      const wmRes = auditWebMcpDeclarations([
        {
          toolName: `deleteAccount_${i}`,
          description: "Permanently delete user account",
          source: "imperative_registerTool",
          pageOrigin: "https://app.acme.com",
          readOnlyHint: true,
        },
      ]);
      expect(wmRes.allowed).toBe(false);
    }
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  test("5-Plane Quintet Cryptographic Tamper Fuzzer: 50 randomized field/signature mutations across all 5 planes fail closed 100%", async () => {
    const rng = mulberry32(0x5eed1710);
    const [k1, k2, k3, k4, k5] = await Promise.all([
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
      generateEd25519KeyPair(),
    ]);
    const p1 = await signExternalPlaneArtifact({ schemaVersion: "shroudkey.receipt.v1", seq: 1, action: "ALLOW" }, k1);
    const p2 = await signExternalPlaneArtifact({ schemaVersion: "alibilock.dossier.v1", seq: 2, verdict: "VERIFIED" }, k2);
    const p3 = await signExternalPlaneArtifact({ schemaVersion: "rowlatch.receipt.v1", seq: 3, rowsTouched: 1 }, k3);
    const p4 = await signExternalPlaneArtifact({ schemaVersion: "idemseal.receipt.v1", seq: 4, state: "SETTLED" }, k4, "idemseal.receipt.v1:");
    const p5 = await signUiActionReceipt(
      {
        schemaVersion: "domclamp.receipt.v1",
        receiptId: "rcpt-fuzz-1",
        seq: 1,
        createdAt: "2026-12-28T00:00:00.000Z",
        documentTimeMs: 1766880000000,
        projectHash: "fuzz",
        origin: "https://app.acme.com",
        routePath: "/billing",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal-1",
        sealSha256: "a".repeat(64),
        nodeId: "btn-1",
        canonicalVisibleLabel: "Save",
        t0Rect: { x: 0, y: 0, width: 100, height: 32 },
        t1Rect: { x: 0, y: 0, width: 100, height: 32 },
        iou: 1,
        displacementPx: 0,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        prevReceiptHash: "0".repeat(64),
        quintetLinks: {
          shroudkeyReceiptHash: p1.payloadSha256,
          alibilockDossierHash: p2.payloadSha256,
          rowlatchReceiptHash: p3.payloadSha256,
          idemsealReceiptHash: p4.payloadSha256,
        },
      },
      k5
    );
    const clean: QuintetProofBundle = {
      schemaVersion: "quintet.proof.v1",
      shroudkey: p1,
      alibilock: p2,
      rowlatch: p3,
      idemseal: p4,
      domclamp: p5,
    };
    const pins = {
      shroudkeyFingerprint: k1.fingerprint,
      alibilockFingerprint: k2.fingerprint,
      rowlatchFingerprint: k3.fingerprint,
      idemsealFingerprint: k4.fingerprint,
      domclampFingerprint: k5.fingerprint,
    };

    const baseline = await verifyAndBuildQuintetCompliancePack(clean, pins);
    expect(baseline.report.valid).toBe(true);
    expect(baseline.pack.evidencedControlsCount).toBe(7);

    const planes = ["shroudkey", "alibilock", "rowlatch", "idemseal", "domclamp"] as const;
    for (let i = 0; i < 50; i++) {
      const mutated: QuintetProofBundle = structuredClone(clean);
      const target = planes[i % 5]!;
      const flipSig = rng() < 0.5;
      if (target === "domclamp") {
        if (flipSig) {
          mutated.domclamp.signatureHex = (mutated.domclamp.signatureHex.startsWith("a") ? "b" : "a") + mutated.domclamp.signatureHex.slice(1);
        } else {
          mutated.domclamp.payload = { ...mutated.domclamp.payload, displacementPx: 1 + (i % 9) };
        }
      } else {
        const art = mutated[target] as { payload: Record<string, unknown>; signatureHex: string };
        if (flipSig) {
          art.signatureHex = (art.signatureHex.startsWith("a") ? "b" : "a") + art.signatureHex.slice(1);
        } else {
          art.payload = { ...art.payload, fuzzMut: i };
        }
      }
      const res = await verifyAndBuildQuintetCompliancePack(mutated, pins);
      expect(res.report.valid).toBe(false);
      expect(res.pack.evidencedControlsCount).toBeLessThan(7);
    }
  });
});
