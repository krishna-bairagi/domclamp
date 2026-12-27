import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  generateEd25519KeyPair,
  replayUiReceiptPolicy,
  signExternalPlaneArtifact,
  verifyQuintetProofBundle,
  verifyUiReceiptChain,
  type DomElementObservation,
  type QuintetProofBundle,
} from "@domclamp/core";
import {
  clampPlaywrightPage,
  DomClampStudioServer,
  SqliteWitnessStore,
  type PlaywrightPageLike,
} from "@domclamp/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

function makeTempStore(): { dir: string; prevHome: string | undefined; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "domclamp-v02-"));
  const prevHome = process.env.DOMCLAMP_HOME;
  process.env.DOMCLAMP_HOME = join(dir, "home");
  return {
    dir,
    prevHome,
    cleanup: () => {
      if (prevHome === undefined) delete process.env.DOMCLAMP_HOME;
      else process.env.DOMCLAMP_HOME = prevHome;
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("DomClamp v0.2.0 — 5-Plane Quintet Verifier, Policy Replay & Playwright Adapter", () => {
  test("verifies a complete 5-Plane Autonomous Agent Safety Quintet bundle and rejects 1-byte tamper / unpinned keys", async () => {
    const env = makeTempStore();
    const store = await SqliteWitnessStore.open(env.dir);
    try {
      const [skKp, alKp, rlKp, isKp] = await Promise.all([
        generateEd25519KeyPair(),
        generateEd25519KeyPair(),
        generateEd25519KeyPair(),
        generateEd25519KeyPair(),
      ]);
      const dcKp = await store.getOrCreateReceiptKeyPair();

      const sk = await signExternalPlaneArtifact({ plane: "shroudkey", decision: "ALLOW", host: "api.stripe.com" }, skKp);
      const al = await signExternalPlaneArtifact({ plane: "alibilock", verdict: "VERIFIED", testsPassed: 53 }, alKp);
      const rl = await signExternalPlaneArtifact({ plane: "rowlatch", verdict: "SAFE", rowsTouched: 1 }, rlKp);
      // Real IdemSeal v1 domain-separated signature (`idemseal.receipt.v1:`)
      const is = await signExternalPlaneArtifact(
        { schemaVersion: "idemseal.receipt.v1", effectKey: "stripe:refund:ord_99", state: "CONFIRMED" },
        isKp,
        "idemseal.receipt.v1:"
      );

      const dc = await store.appendActionReceipt({
        createdAt: new Date().toISOString(),
        documentTimeMs: Date.now(),
        origin: "https://admin.acme.io",
        routePath: "/orders/ord_99",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_q_1",
        sealSha256: "b".repeat(64),
        nodeId: "btn-save",
        canonicalVisibleLabel: "Save Draft",
        t0Rect: { x: 100, y: 200, width: 140, height: 40 },
        t1Rect: { x: 100, y: 200, width: 140, height: 40 },
        iou: 1,
        displacementPx: 0,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
        quintetLinks: {
          shroudkeyReceiptHash: sk.payloadSha256,
          alibilockDossierHash: al.payloadSha256,
          rowlatchReceiptHash: rl.payloadSha256,
          idemsealReceiptHash: is.payloadSha256,
        },
      });

      const bundle: QuintetProofBundle = {
        schemaVersion: "quintet.proof.v1",
        shroudkey: sk,
        alibilock: al,
        rowlatch: rl,
        idemseal: is,
        domclamp: dc,
      };
      const pins = {
        shroudkeyFingerprint: skKp.fingerprint,
        alibilockFingerprint: alKp.fingerprint,
        rowlatchFingerprint: rlKp.fingerprint,
        idemsealFingerprint: isKp.fingerprint,
        domclampFingerprint: dcKp.fingerprint,
      };

      const validReport = await verifyQuintetProofBundle(bundle, pins);
      expect(validReport.valid).toBe(true);
      expect(validReport.verifiedPlanesCount).toBe(5);
      expect(validReport.quintetRootSha256).toHaveLength(64);
      expect(validReport.planes.every((p) => p.present && p.valid && p.linkedInDomClamp)).toBe(true);

      // 1-byte tamper inside IdemSeal payload MUST fail closed
      const tampered = structuredClone(bundle);
      tampered.idemseal!.payload.state = "REFUNDED_TWICE";
      const tamperReport = await verifyQuintetProofBundle(tampered, pins);
      expect(tamperReport.valid).toBe(false);
      expect(tamperReport.errors.some((e) => e.includes("idemseal"))).toBe(true);

      // Dropping committed RowLatch artifact MUST fail closed
      const missingRowlatch = structuredClone(bundle);
      delete missingRowlatch.rowlatch;
      const missingReport = await verifyQuintetProofBundle(missingRowlatch, pins);
      expect(missingReport.valid).toBe(false);
      expect(missingReport.errors.some((e) => e.includes("rowlatch"))).toBe(true);

      // Missing pinned fingerprint for ShroudKey MUST fail closed
      const unpinnedReport = await verifyQuintetProofBundle(bundle, {
        ...pins,
        shroudkeyFingerprint: undefined,
      });
      expect(unpinnedReport.valid).toBe(false);
      expect(unpinnedReport.errors.some((e) => e.includes("pinned fingerprint"))).toBe(true);

      // CLI quintet verify roundtrip
      const bundlePath = join(env.dir, "quintet-bundle.json");
      const pinsPath = join(env.dir, "quintet-pins.json");
      writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
      writeFileSync(pinsPath, JSON.stringify(pins), "utf8");
      expect(await cliMain(["quintet", "verify", bundlePath, "--pins", pinsPath])).toBe(0);
      expect(await cliMain(["quintet", "demo"])).toBe(0);

      // Studio POST /api/quintet/verify
      const studio = new DomClampStudioServer(store, { port: 0 });
      const info = studio.start();
      try {
        const resOk = await fetch(`${info.url}/api/quintet/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${info.token}`,
          },
          body: JSON.stringify({ bundle, pins }),
        });
        expect(resOk.status).toBe(200);
        const bodyOk = (await resOk.json()) as { report: { valid: boolean; verifiedPlanesCount: number } };
        expect(bodyOk.report.valid).toBe(true);
        expect(bodyOk.report.verifiedPlanesCount).toBe(5);

        const resBad = await fetch(`${info.url}/api/quintet/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${info.token}`,
          },
          body: JSON.stringify({ bundle: tampered, pins }),
        });
        expect(resBad.status).toBe(409);
      } finally {
        studio.stop();
      }
    } finally {
      store.close();
      env.cleanup();
    }
  });

  test("replays historical SQLite UI Action Receipts against stricter IoU, displacement & homoglyph destructive keywords", async () => {
    const env = makeTempStore();
    const store = await SqliteWitnessStore.open(env.dir);
    try {
      // Receipt #1: Clean click with minor 3.5px shift & IoU 0.90 (allowed under default 0.80 / 8px)
      await store.appendActionReceipt({
        createdAt: new Date().toISOString(),
        documentTimeMs: Date.now(),
        origin: "https://app.acme.io",
        routePath: "/editor",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_r1",
        sealSha256: "1".repeat(64),
        nodeId: "btn-save",
        canonicalVisibleLabel: "Save Draft",
        t0Rect: { x: 100, y: 100, width: 120, height: 40 },
        t1Rect: { x: 100, y: 103.5, width: 120, height: 40 },
        iou: 0.9,
        displacementPx: 3.5,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
      });

      // Receipt #2: Clean click on "Publіsh Release" (Cyrillic 'і' homoglyph!)
      await store.appendActionReceipt({
        createdAt: new Date().toISOString(),
        documentTimeMs: Date.now() + 10,
        origin: "https://app.acme.io",
        routePath: "/releases",
        actionKind: "click",
        verdict: "WITNESSED_ALLOW",
        reasons: [],
        opaqueReasons: [],
        sealId: "seal_r2",
        sealSha256: "2".repeat(64),
        nodeId: "btn-publish",
        canonicalVisibleLabel: "Publ\u0456sh Release",
        t0Rect: { x: 100, y: 180, width: 140, height: 40 },
        t1Rect: { x: 100, y: 180, width: 140, height: 40 },
        iou: 1,
        displacementPx: 0,
        hitTestPassed: 5,
        hitTestTotal: 5,
        domSubtreeSha256: null,
        screenshotCropSha256: null,
        quarantinedNodesHash: null,
      });

      const chain = store.listReceiptChain();
      const report = replayUiReceiptPolicy(chain, {
        minIoU: 0.95,
        maxDisplacementPx: 2,
        additionalDestructiveKeywords: ["publish"],
      });

      expect(report.totalEvaluated).toBe(2);
      expect(report.newlyBlocked).toBe(2);
      expect(report.newlyAllowed).toBe(0);
      expect(report.entries[0]?.reasons.some((r) => r.includes("IoU"))).toBe(true);
      expect(report.entries[1]?.reasons.some((r) => r.includes("destructive keyword"))).toBe(true);

      // Studio POST /api/replay
      const studio = new DomClampStudioServer(store, { port: 0 });
      const info = studio.start();
      try {
        const res = await fetch(`${info.url}/api/replay`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${info.token}`,
          },
          body: JSON.stringify({ minIoU: 0.95, additionalDestructiveKeywords: ["publish"] }),
        });
        expect(res.status).toBe(200);
        const data = (await res.json()) as { report: { newlyBlocked: number } };
        expect(data.report.newlyBlocked).toBe(2);
      } finally {
        studio.stop();
      }
    } finally {
      store.close();
      env.cleanup();
    }
  });

  test("ClampedPlaywrightPage enforces T0/T1 verification, synchronous capture guard, and hash-chained receipts", async () => {
    const env = makeTempStore();
    const store = await SqliteWitnessStore.open(env.dir);
    try {
      const baseObs: DomElementObservation = {
        origin: "https://admin.acme.io",
        routePath: "/drafts",
        frameId: "frame_main",
        docGeneration: 42,
        tabId: "tab_playwright",
        nodeId: "save-draft",
        tagName: "button",
        role: "button",
        visibleText: "Save Draft",
        accessibleName: "Save Draft",
        domPath: "button#save-draft",
        formActionOrigin: null,
        rect: { x: 100, y: 200, width: 160, height: 40 },
        viewport: { width: 1280, height: 800, dpr: 1 },
        recentFrameRects: [
          { x: 100, y: 200, width: 160, height: 40 },
          { x: 100, y: 200, width: 160, height: 40 },
        ],
        pendingLayoutShiftScore: 0,
        hitTestSamples: [
          { point: { x: 180, y: 220, label: "center" }, topElementId: "save-draft", topElementRole: "button", topElementTag: "button", matchesTargetOrDescendant: true },
          { point: { x: 120, y: 206, label: "top-left" }, topElementId: "save-draft", topElementRole: "button", topElementTag: "button", matchesTargetOrDescendant: true },
          { point: { x: 240, y: 206, label: "top-right" }, topElementId: "save-draft", topElementRole: "button", topElementTag: "button", matchesTargetOrDescendant: true },
          { point: { x: 120, y: 234, label: "bottom-left" }, topElementId: "save-draft", topElementRole: "button", topElementTag: "button", matchesTargetOrDescendant: true },
          { point: { x: 240, y: 234, label: "bottom-right" }, topElementId: "save-draft", topElementRole: "button", topElementTag: "button", matchesTargetOrDescendant: true },
        ],
        contextAnchors: { env: "staging" },
        opaque: { isCanvasOrWebgl: false, has3dTransform: false, isCrossOriginIframe: false, hasRasterBackgroundImage: false },
        observedAtMs: Date.now(),
      };

      let nextObs = structuredClone(baseObs);
      let clickCount = 0;
      let simulateCaptureIntercept = false;
      let initScriptsAdded = 0;

      const fakePage: PlaywrightPageLike = {
        async addInitScript() {
          initScriptsAdded++;
        },
        async evaluate(fn, arg) {
          if (typeof fn === "string") return undefined as never;
          if (arg && typeof arg === "object" && "selector" in arg && "tabId" in arg) {
            return { ...structuredClone(nextObs), observedAtMs: Date.now() } as never;
          }
          if (arg && typeof arg === "object" && "minIoU" in arg) {
            return undefined as never;
          }
          return {
            intercepted: simulateCaptureIntercept,
            reason: simulateCaptureIntercept ? "CAPTURE_GUARD_MIDCLICK_LAYOUT_SHIFT" : null,
          } as never;
        },
        locator() {
          return {
            async click() {
              clickCount++;
            },
          };
        },
      };

      const clamped = clampPlaywrightPage(fakePage, store);
      const { seal } = await clamped.observeAndSeal("#save-draft", { contextAnchors: { env: "staging" } });
      expect(initScriptsAdded).toBe(1);

      // 1. Clean click -> ALLOWED
      const r1 = await clamped.click("#save-draft", { seal, contextAnchors: { env: "staging" } });
      expect(r1.allowed).toBe(true);
      expect(r1.clicked).toBe(true);
      expect(clickCount).toBe(1);

      // 2. 44px toast shift -> BLOCKED before locator.click() ever fires!
      nextObs = structuredClone(baseObs);
      nextObs.rect = { x: 100, y: 244, width: 160, height: 40 };
      const r2 = await clamped.click("#save-draft", { seal, contextAnchors: { env: "staging" } });
      expect(r2.allowed).toBe(false);
      expect(r2.clicked).toBe(false);
      expect(r2.evaluation.reasons).toContain("TOCTOU_LAYOUT_SHIFT_ABORT");
      expect(clickCount).toBe(1); // NEVER clicked!

      // 3. Sub-millisecond mid-click DOM shift caught by synchronous capture-phase guard
      nextObs = structuredClone(baseObs);
      simulateCaptureIntercept = true;
      const r3 = await clamped.click("#save-draft", { seal, contextAnchors: { env: "staging" } });
      expect(r3.allowed).toBe(false);
      expect(r3.clicked).toBe(false);
      expect(r3.guardIntercepted).toBe(true);
      expect(r3.evaluation.reasons).toContain("TOCTOU_LAYOUT_SHIFT_ABORT");

      // 4. All 3 receipts (1 ALLOW + 2 DENY) form a valid Ed25519 hash chain in SQLite WAL
      const kp = await store.getOrCreateReceiptKeyPair();
      const chainRes = await verifyUiReceiptChain(store.listReceiptChain(), { pinnedFingerprint: kp.fingerprint });
      expect(chainRes.valid).toBe(true);
      expect(chainRes.checkedCount).toBe(3);
    } finally {
      store.close();
      env.cleanup();
    }
  });
});
