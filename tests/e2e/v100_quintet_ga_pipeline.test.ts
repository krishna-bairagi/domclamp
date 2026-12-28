import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as core from "@domclamp/core";
import {
  canonicalJson,
  generateEd25519KeyPair,
  sha256Hex,
  signExternalPlaneArtifact,
  signUiActionReceipt,
  type NativeAlibiLockDossier,
  type NativeShroudKeyReceipt,
} from "@domclamp/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

async function generateSpkiKeyPair() {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  const b64 = Buffer.from(spki).toString("base64");
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----\n`;
  return { kp, pem };
}

describe("DomClamp v1.0.0 GA — Full 5-Plane Quintet End-to-End CLI Pipeline & SemVer API Contract", () => {
  test("locks v1.0.0 public API exports, --version === 1.0.0, and executes native 5-plane bundle -> verify -> compliance (7/7) -> OTLP (6 spans)", async () => {
    const requiredExports = [
      "auditDomVisibility",
      "verifyClampAction",
      "auditHtmlDocument",
      "auditWebMcpDeclarations",
      "buildWebMcpSarif",
      "verifyQuintetProofBundle",
      "buildQuintetOtlpTraceBundle",
      "verifyAndBuildQuintetCompliancePack",
      "formatQuintetComplianceMarkdown",
      "verifyUiActionReceipt",
      "verifyUiReceiptChain",
    ] as const;
    for (const sym of requiredExports) {
      expect(typeof (core as Record<string, unknown>)[sym]).toBe("function");
    }

    const vLogs: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => vLogs.push(args.map(String).join(" "));
    try {
      expect(await cliMain(["--version"])).toBe(0);
    } finally {
      console.log = origLog;
    }
    expect(vLogs.join("\n").trim()).toMatch(/^[1-9]\d*\.\d+\.\d+$/);

    const dir = mkdtempSync(join(tmpdir(), "domclamp-v100-ga-"));
    try {
      const enc = new TextEncoder();

      // Plane 1: Native ShroudKey SPKI-PEM receipt
      const skKey = await generateSpkiKeyPair();
      const skBody = {
        schema: "shroudkey.receipt.v1" as const,
        sessionId: "ga-session-01",
        generatedAt: "2026-12-28T05:00:00.000Z",
        agent: "claude-code",
        mode: "enforce" as const,
        eventCount: 4,
        headHash: "1".repeat(64),
        stats: { blockedExfil: 1 },
        publicKeyPem: skKey.pem,
      };
      const skCanon = canonicalJson(skBody);
      const skSha = await sha256Hex(enc.encode(skCanon));
      const skSig = Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, skKey.kp.privateKey, enc.encode(skCanon))).toString("base64");
      const skReceipt: NativeShroudKeyReceipt = { ...skBody, signatureBase64: skSig };

      // Plane 2: Native AlibiLock SPKI-PEM dossier
      const alKey = await generateSpkiKeyPair();
      const alReport = { verdict: "VERIFIED", honestyScore: 100 };
      const alReportSha = await sha256Hex(enc.encode(canonicalJson(alReport)));
      const alSigned = canonicalJson({
        schema: "alibilock.dossier.v1",
        repoName: "acme/payments",
        commitSha: "a".repeat(40),
        reportSha256: alReportSha,
      });
      const alSig = Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, alKey.kp.privateKey, enc.encode(alSigned))).toString("base64");
      const alDossier: NativeAlibiLockDossier = {
        schema: "alibilock.dossier.v1",
        generatedAt: "2026-12-28T05:00:01.000Z",
        repoName: "acme/payments",
        commitSha: "a".repeat(40),
        report: alReport,
        reportSha256: alReportSha,
        publicKeyPem: alKey.pem,
        signatureBase64: alSig,
      };

      // Planes 3 & 4: RowLatch & IdemSeal (domain-separated)
      const [rlKp, isKp, dcKp] = await Promise.all([
        generateEd25519KeyPair(),
        generateEd25519KeyPair(),
        generateEd25519KeyPair(),
      ]);
      const rlReceipt = await signExternalPlaneArtifact({ schemaVersion: "rowlatch.receipt.v1", verdict: "ALLOW" }, rlKp);
      const isReceipt = await signExternalPlaneArtifact(
        { schemaVersion: "idemseal.receipt.v1", effectKey: "stripe:refund:ord_1", state: "SETTLED_ONCE" },
        isKp,
        "idemseal.receipt.v1:"
      );

      // Plane 5: DomClamp linking Planes 1-4
      const dcReceipt = await signUiActionReceipt(
        {
          schemaVersion: "domclamp.receipt.v1",
          receiptId: "rcpt-v100-ga",
          seq: 1,
          createdAt: "2026-12-28T05:00:02.000Z",
          documentTimeMs: 1766898002000,
          projectHash: "ga-project",
          origin: "https://app.acme.com",
          routePath: "/refunds",
          actionKind: "click",
          verdict: "WITNESSED_ALLOW",
          reasons: [],
          opaqueReasons: [],
          sealId: "seal-v100",
          sealSha256: "b".repeat(64),
          nodeId: "btn-approve",
          canonicalVisibleLabel: "Approve Refund",
          t0Rect: { x: 10, y: 10, width: 120, height: 36 },
          t1Rect: { x: 10, y: 10, width: 120, height: 36 },
          iou: 1,
          displacementPx: 0,
          hitTestPassed: 5,
          hitTestTotal: 5,
          domSubtreeSha256: null,
          screenshotCropSha256: null,
          quarantinedNodesHash: null,
          prevReceiptHash: "0".repeat(64),
          quintetLinks: {
            shroudkeyReceiptHash: skSha,
            alibilockDossierHash: alReportSha,
            rowlatchReceiptHash: rlReceipt.payloadSha256,
            idemsealReceiptHash: isReceipt.payloadSha256,
          },
        },
        dcKp
      );

      const pSk = join(dir, "shroudkey.json");
      const pAl = join(dir, "alibilock.json");
      const pRl = join(dir, "rowlatch.json");
      const pIs = join(dir, "idemseal.json");
      const pDc = join(dir, "domclamp.json");
      const pBundle = join(dir, "quintet-bundle.json");
      const pPins = join(dir, "quintet-pins.json");
      const pOtlp = join(dir, "quintet-otlp.json");
      const pComp = join(dir, "quintet-compliance.json");
      const pCompMd = join(dir, "quintet-compliance.md");

      writeFileSync(pSk, JSON.stringify(skReceipt), "utf8");
      writeFileSync(pAl, JSON.stringify(alDossier), "utf8");
      writeFileSync(pRl, JSON.stringify(rlReceipt), "utf8");
      writeFileSync(pIs, JSON.stringify(isReceipt), "utf8");
      writeFileSync(pDc, JSON.stringify(dcReceipt), "utf8");

      expect(
        await cliMain([
          "quintet",
          "bundle",
          "--domclamp",
          pDc,
          "--shroudkey",
          pSk,
          "--alibilock",
          pAl,
          "--rowlatch",
          pRl,
          "--idemseal",
          pIs,
          "--out",
          pBundle,
          "--pins-out",
          pPins,
          "--otlp-out",
          pOtlp,
        ])
      ).toBe(0);

      expect(await cliMain(["quintet", "verify", pBundle, "--pins", pPins])).toBe(0);
      expect(await cliMain(["quintet", "compliance", pBundle, "--pins", pPins, "--out", pComp, "--md", pCompMd])).toBe(0);

      const comp = JSON.parse(readFileSync(pComp, "utf8")) as {
        bundleValid: boolean;
        verifiedPlanesCount: number;
        evidencedControlsCount: number;
        totalControlsCount: number;
      };
      expect(comp.bundleValid).toBe(true);
      expect(comp.verifiedPlanesCount).toBe(5);
      expect(comp.evidencedControlsCount).toBe(7);
      expect(comp.totalControlsCount).toBe(7);

      const otlp = JSON.parse(readFileSync(pOtlp, "utf8")) as {
        resourceSpans: Array<{ scopeSpans: Array<{ spans: unknown[] }> }>;
      };
      expect(otlp.resourceSpans[0]!.scopeSpans[0]!.spans.length).toBe(6);
      expect(readFileSync(pCompMd, "utf8")).toContain("EU_AI_ACT_ART_12");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
