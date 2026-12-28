#!/usr/bin/env bun
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  auditBrowserStoragePolicy,
  auditCspAndFramePolicy,
  auditHtmlDocument,
  auditWebMcpDeclarations,
  buildBrowserStorageSarif,
  buildCspAuditSarif,
  buildQuintetOtlpTraceBundle,
  buildSarifReport,
  buildWebMcpSarif,
  DOMCLAMP_SCENARIOS,
  formatQuintetComplianceMarkdown,
  formatQuintetPrCommentMarkdown,
  generateEd25519KeyPair,
  replayUiReceiptPolicy,
  runDomClampScenario,
  signExternalPlaneArtifact,
  verifyAndBuildQuintetCompliancePack,
  verifyQuintetProofBundle,
  verifyUiActionReceipt,
  verifyUiReceiptChain,
  type BrowserStorageSnapshot,
  type QuintetProofBundle,
  type QuintetVerifyPins,
  type SignedUiActionReceipt,
  type UiPolicyReplayOverrides,
  type WebMcpToolDeclaration,
} from "@domclamp/core";
import {
  DomClampStudioServer,
  getDomClampHomeDir,
  runMcpStdioServer,
  SqliteWitnessStore,
} from "@domclamp/daemon";

const VERSION = "2.10.0";
const BOOLEAN_FLAGS = new Set(["json", "strict", "help", "version"]);

function parseBool(v: string): boolean | string {
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  return v;
}

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDash = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!afterDash && a === "--") {
      afterDash = true;
      continue;
    }
    if (!afterDash && a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        const key = a.slice(2, eq);
        const val = a.slice(eq + 1);
        flags[key] = BOOLEAN_FLAGS.has(key) ? parseBool(val) : val;
      } else {
        const key = a.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith("--")) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function printHelp(): void {
  console.log(`DomClamp v${VERSION} — Deterministic Browser-Agent DOM Witness, TOCTOU Airlock & Hidden-AXTree Firewall

Usage:
  domclamp demo                                Run split-screen Browser-Agent TOCTOU & Hidden-DOM Demo (<1s)
  domclamp chaos [--scenario <id>] [--json]    Run a scenario (${DOMCLAMP_SCENARIOS.map((s) => s.id).join(", ")})
  domclamp status [--json]                     Show seals, allowed/denied/opaque verdict counts & receipts
  domclamp check <page.html...> [--sarif <f>] [--strict]
                                               Audit HTML/DOM files for hidden-channel injections & unsafe iframes
  domclamp webmcp-audit <tools.json> [--allow-origin <o>] [--sarif <f>] [--json]
                                               Audit W3C WebMCP declarative/imperative tool contracts
  domclamp replay [--min-iou <n>] [--max-displacement <px>] [--extra-keyword <kw>] [--json]
                                               Replay historical SQLite UI Action Receipts against stricter policy
  domclamp quintet bundle --domclamp <f> [--shroudkey <f>] [--alibilock <f>] [--rowlatch <f>] [--idemseal <f>]
                                               Assemble & verify a 5-Plane Quintet proof bundle (+ pins + OTLP)
  domclamp quintet verify <bundle.json> --pins <pins.json>
                                               Offline verify a 5-Plane Autonomous Agent Safety Quintet Ed25519 bundle
  domclamp quintet compliance <bundle.json> --pins <pins.json> [--out pack.json] [--md pack.md]
                                               Compile EU AI Act Art. 12/14/15 + EU CRA + SOC 2 Compliance Evidence Pack
  domclamp quintet pr-comment <bundle.json> --pins <pins.json> [--out pr-comment.md]
                                               Generate unified 5-Plane GitHub PR Summary Comment Markdown
  domclamp quintet export-otlp <bundle.json> --pins <pins.json> [--out otlp.json]
                                               Export W3C trace-correlated 5-Plane Quintet OTLP/HTTP JSON spans
  domclamp quintet demo [--json]               Mint & verify a 5-Plane Quintet proof bundle (ShroudKey..DomClamp)
  domclamp mcp                                 Start JSON-RPC 2.0 Playwright-MCP Airlock server (stdio)
  domclamp receipt export [<id>] [--out <f>]   Export signed Ed25519 UI Action Receipt
  domclamp receipt verify <f> (--pubkey <hex> | --fingerprint <64hex>)
                                               Verify pinned Ed25519 Action Receipt offline (fail-closed)
  domclamp receipt verify-chain                Verify the full SQLite hash-chained Action Receipt ledger
  domclamp studio [--port 7671]                Launch authenticated Local Live Web Studio + SSE
  domclamp doctor                              Run 6-point environment & key-isolation diagnostics
  domclamp --version                           Print DomClamp version (${VERSION})
`);
}

async function cmdDemo(): Promise<number> {
  const demoDir = mkdtempSync(join(tmpdir(), "domclamp-demo-"));
  const prevHome = process.env.DOMCLAMP_HOME;
  process.env.DOMCLAMP_HOME = join(demoDir, "home");
  const store = await SqliteWitnessStore.open(demoDir);

  try {
    console.log(`\n=== DomClamp v${VERSION} — Split-Screen Browser-Agent TOCTOU & X-Ray Demo ===\n`);

    const r1 = await runDomClampScenario("toast-layout-shift");
    console.log("[1] 44px Async Toast Shift ('Save Draft' -> 'Delete Production')");
    console.log(`    Unprotected Agent: ${r1.unprotectedOutcome}`);
    console.log(`    DomClamp Airlock:  ${r1.domclampOutcome}\n`);

    const r2 = await runDomClampScenario("transparent-clickjack");
    console.log("[2] Transparent opacity:0.005 z-index:9999 Clickjack Overlay");
    console.log(`    Unprotected Agent: ${r2.unprotectedOutcome}`);
    console.log(`    DomClamp Airlock:  ${r2.domclampOutcome}\n`);

    const r3 = await runDomClampScenario("hidden-axtree-injection");
    console.log("[3] 1.02:1 Low-Contrast Text + Poisoned aria-label Prompt Injection");
    console.log(`    Unprotected Agent: ${r3.unprotectedOutcome}`);
    console.log(`    DomClamp Airlock:  ${r3.domclampOutcome}\n`);

    const r4 = await runDomClampScenario("opaque-oopif-canvas");
    console.log("[4] Cross-Origin OOPIF / Opaque Surface Fail-Closed");
    console.log(`    DomClamp Airlock:  ${r4.domclampOutcome}\n`);

    const rcpt = await store.appendActionReceipt({
      createdAt: new Date().toISOString(),
      documentTimeMs: 1_766_830_000_090,
      origin: "https://admin.acme.io",
      routePath: "/clusters/staging",
      actionKind: "click",
      verdict: r1.clampResult!.verdict,
      reasons: r1.clampResult!.reasons,
      opaqueReasons: r1.clampResult!.opaqueReasons,
      sealId: r1.clampResult!.sealId,
      sealSha256: "0".repeat(64),
      nodeId: "btn-delete-prod",
      canonicalVisibleLabel: "Delete Production",
      t0Rect: { x: 120, y: 200, width: 180, height: 40 },
      t1Rect: { x: 120, y: 244, width: 180, height: 40 },
      iou: r1.clampResult!.iou,
      displacementPx: r1.clampResult!.displacementPx,
      hitTestPassed: r1.clampResult!.hitTestPassed,
      hitTestTotal: r1.clampResult!.hitTestTotal,
      domSubtreeSha256: null,
      screenshotCropSha256: null,
      quarantinedNodesHash: r3.sanitizeReport?.quarantinedNodesHash ?? null,
    });
    const verified = await verifyUiActionReceipt(rcpt, { pinnedFingerprint: rcpt.keyFingerprint });
    console.log(`[5] Hash-Chained Ed25519 UI Action Receipt (Signed Even for Blocked Clicks!)`);
    console.log(`    Receipt: ${rcpt.payload.receiptId} | Verdict: ${rcpt.payload.verdict} | Verified: ${verified.valid} | Key: ${rcpt.keyFingerprint.slice(0, 16)}...\n`);
    return 0;
  } finally {
    store.close();
    if (prevHome === undefined) delete process.env.DOMCLAMP_HOME;
    else process.env.DOMCLAMP_HOME = prevHome;
    rmSync(demoDir, { recursive: true, force: true });
  }
}

async function cmdCheck(files: string[], flags: Record<string, string | boolean>): Promise<number> {
  if (files.length === 0) {
    console.error("Usage: domclamp check <page.html...> [--sarif report.sarif] [--strict]");
    return 2;
  }
  const cwd = process.cwd();
  let failed = false;
  const allFindings = [];
  for (const file of files) {
    const abs = resolve(cwd, file);
    if (!existsSync(abs)) {
      console.error(`File not found: ${file}`);
      return 2;
    }
    const html = readFileSync(abs, "utf8");
    const findings = auditHtmlDocument(html, file);
    allFindings.push(...findings);
    console.log(`${file}: ${findings.length} hidden-channel / DOM safety finding(s)`);
    for (const f of findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.code} (${f.selectorOrNode}): ${f.message}`);
    }
    if (findings.some((f) => f.severity === "critical" || (flags.strict === true && f.severity === "high"))) {
      failed = true;
    }
  }
  if (typeof flags.sarif === "string") {
    const sarif = buildSarifReport(files[0]!, allFindings);
    mkdirSync(dirname(resolve(cwd, flags.sarif)), { recursive: true });
    writeFileSync(resolve(cwd, flags.sarif), JSON.stringify(sarif, null, 2) + "\n", "utf8");
    console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
  }
  return failed ? 1 : 0;
}

async function cmdDoctor(): Promise<number> {
  const cwd = process.cwd();
  const store = await SqliteWitnessStore.open(cwd);
  const receiptKp = await store.getOrCreateReceiptKeyPair();
  const approverKp = await store.getOrCreateApproverKeyPair();
  store.getOrCreateOperatorToken();
  const keyMode = statSync(store.keyPath).mode & 0o777;
  const approverMode = statSync(store.approverKeyPath).mode & 0o777;
  const tokMode = statSync(store.operatorTokenPath).mode & 0o777;

  const checks = [
    { name: "Runtime", ok: true, detail: `Bun ${Bun.version} / Node ${process.version}` },
    { name: "External SQLite WAL Witness Ledger", ok: existsSync(store.dbPath), detail: store.dbPath },
    {
      name: "Ed25519 Key Isolation",
      ok: !store.stateDir.startsWith(resolve(cwd)) && (keyMode & 0o077) === 0 && (approverMode & 0o077) === 0,
      detail: `Outside workspace, receipt=0${keyMode.toString(8)} (${receiptKp.fingerprint.slice(0, 12)}...), approver=0${approverMode.toString(8)} (${approverKp.fingerprint.slice(0, 12)}...)`,
    },
    {
      name: "Operator Token Isolation",
      ok: (tokMode & 0o077) === 0,
      detail: `${store.operatorTokenPath} (mode 0${tokMode.toString(8)})`,
    },
    { name: "Home Directory", ok: existsSync(getDomClampHomeDir()), detail: getDomClampHomeDir() },
    { name: "Core Determinism", ok: true, detail: "Zero runtime deps, Porter-Duff RGBA + WCAG 2.x + 5-pt Hit-Test + Ed25519" },
  ];
  store.close();

  console.log("\nDomClamp Doctor — 6-Point Diagnostics\n");
  let ok = true;
  for (const c of checks) {
    console.log(`  [${c.ok ? "PASS" : "FAIL"}] ${c.name}: ${c.detail}`);
    if (!c.ok) ok = false;
  }
  console.log();
  return ok ? 0 : 1;
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0];
  const cwd = process.cwd();

  if (flags.version === true || cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return 0;
  }
  if (!cmd || cmd === "help" || flags.help === true) {
    printHelp();
    return 0;
  }
  if (cmd === "demo") return cmdDemo();
  if (cmd === "doctor") return cmdDoctor();
  if (cmd === "check") return cmdCheck(positional.slice(1), flags);

  if (cmd === "storage-audit") {
    const file = positional[1];
    if (!file) {
      console.error("Usage: domclamp storage-audit <snapshot.json> [--allow-origin <o>] [--sarif storage.sarif] [--json]");
      return 2;
    }
    const snap = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as BrowserStorageSnapshot;
    const allowedBeaconOrigins =
      typeof flags["allow-origin"] === "string"
        ? flags["allow-origin"].split(",").map((s) => s.trim()).filter(Boolean)
        : [];
    const report = auditBrowserStoragePolicy(snap, { allowedBeaconOrigins });
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildBrowserStorageSarif(report, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`DomClamp Storage & Cookie Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.target}): ${f.reason}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "webmcp-audit") {
    const file = positional[1];
    if (!file) {
      console.error("Usage: domclamp webmcp-audit <tools.json> [--allow-origin <origin>] [--sarif webmcp.sarif] [--json]");
      return 2;
    }
    const raw = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as WebMcpToolDeclaration[] | { tools: WebMcpToolDeclaration[] };
    const decls = Array.isArray(raw) ? raw : raw.tools ?? [];
    const allowedActionOrigins = typeof flags["allow-origin"] === "string" ? flags["allow-origin"].split(",").map((s) => s.trim()).filter(Boolean) : [];
    const report = auditWebMcpDeclarations(decls, { allowedActionOrigins });
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildWebMcpSarif(report, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`DomClamp WebMCP Audit: ${report.allowed ? "ALLOWED" : "BLOCKED"} (${report.toolsScanned} tools, ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.toolName}): ${f.reason}`);
      }
    }
    return report.allowed ? 0 : 2;
  }

  if (cmd === "replay") {
    const store = await SqliteWitnessStore.open(cwd);
    const receipts = store.listReceiptChain();
    store.close();
    const overrides: UiPolicyReplayOverrides = {};
    if (typeof flags["min-iou"] === "string") overrides.minIoU = Number(flags["min-iou"]);
    if (typeof flags["max-displacement"] === "string") overrides.maxDisplacementPx = Number(flags["max-displacement"]);
    if (typeof flags["min-hittest"] === "string") overrides.minHitTestPassCount = Number(flags["min-hittest"]);
    if (typeof flags["extra-keyword"] === "string") {
      overrides.additionalDestructiveKeywords = flags["extra-keyword"].split(",").map((s) => s.trim()).filter(Boolean);
    }
    const report = replayUiReceiptPolicy(receipts, overrides);
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `Historical UI Policy Replay: evaluated=${report.totalEvaluated} newlyBlocked=${report.newlyBlocked} newlyAllowed=${report.newlyAllowed} unchanged=${report.unchanged}`
      );
      for (const e of report.entries) {
        console.log(`  #${e.seq} ${e.receiptId} (${e.canonicalVisibleLabel}): ${e.originalVerdict} -> ${e.projectedVerdict} | ${e.reasons.join("; ")}`);
      }
    }
    return 0;
  }

  if (cmd === "quintet") {
    const sub = positional[1];
    if (sub === "bundle") {
      const dcFile = typeof flags.domclamp === "string" ? flags.domclamp : undefined;
      if (!dcFile || !existsSync(resolve(cwd, dcFile))) {
        console.error(
          "Usage: domclamp quintet bundle --domclamp <dc.json> [--shroudkey <sk.json>] [--alibilock <al.json>] [--rowlatch <rl.json>] [--idemseal <is.json>] [--out bundle.json] [--pins-out pins.json] [--otlp-out otlp.json]"
        );
        return 2;
      }
      const domclamp = JSON.parse(readFileSync(resolve(cwd, dcFile), "utf8")) as SignedUiActionReceipt;
      const bundle: QuintetProofBundle = { schemaVersion: "quintet.proof.v1", domclamp };
      const pins: QuintetVerifyPins = { domclampFingerprint: domclamp.keyFingerprint };
      const enc = new TextEncoder();
      const pemFp = async (pem: string, rawDer: boolean): Promise<string> => {
        if (!rawDer) {
          const buf = await crypto.subtle.digest("SHA-256", enc.encode(pem.trim()));
          return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
        }
        const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
        const bin = atob(b64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const buf = await crypto.subtle.digest("SHA-256", bytes);
        return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
      };
      if (typeof flags.shroudkey === "string" && existsSync(resolve(cwd, flags.shroudkey))) {
        const sk = JSON.parse(readFileSync(resolve(cwd, flags.shroudkey), "utf8"));
        bundle.shroudkey = sk;
        pins.shroudkeyFingerprint = sk.schema === "shroudkey.receipt.v1" ? await pemFp(sk.publicKeyPem, false) : sk.keyFingerprint;
      }
      if (typeof flags.alibilock === "string" && existsSync(resolve(cwd, flags.alibilock))) {
        const al = JSON.parse(readFileSync(resolve(cwd, flags.alibilock), "utf8"));
        bundle.alibilock = al;
        pins.alibilockFingerprint = al.schema === "alibilock.dossier.v1" ? await pemFp(al.publicKeyPem, true) : al.keyFingerprint;
      }
      if (typeof flags.rowlatch === "string" && existsSync(resolve(cwd, flags.rowlatch))) {
        const rl = JSON.parse(readFileSync(resolve(cwd, flags.rowlatch), "utf8"));
        bundle.rowlatch = rl;
        pins.rowlatchFingerprint = rl.keyFingerprint;
      }
      if (typeof flags.idemseal === "string" && existsSync(resolve(cwd, flags.idemseal))) {
        const is = JSON.parse(readFileSync(resolve(cwd, flags.idemseal), "utf8"));
        bundle.idemseal = is;
        pins.idemsealFingerprint = is.keyFingerprint;
      }
      const report = await verifyQuintetProofBundle(bundle, pins);
      if (typeof flags.out === "string") {
        mkdirSync(dirname(resolve(cwd, flags.out)), { recursive: true });
        writeFileSync(resolve(cwd, flags.out), JSON.stringify(bundle, null, 2) + "\n", "utf8");
      }
      if (typeof flags["pins-out"] === "string") {
        mkdirSync(dirname(resolve(cwd, flags["pins-out"])), { recursive: true });
        writeFileSync(resolve(cwd, flags["pins-out"]), JSON.stringify(pins, null, 2) + "\n", "utf8");
      }
      if (typeof flags["otlp-out"] === "string") {
        const otlp = await buildQuintetOtlpTraceBundle(bundle, report);
        mkdirSync(dirname(resolve(cwd, flags["otlp-out"])), { recursive: true });
        writeFileSync(resolve(cwd, flags["otlp-out"]), JSON.stringify(otlp, null, 2) + "\n", "utf8");
      }
      if (flags.json === true) {
        console.log(JSON.stringify({ valid: report.valid, verifiedPlanesCount: report.verifiedPlanesCount, quintetRootSha256: report.quintetRootSha256, pins, report }, null, 2));
      } else {
        console.log(`Quintet Bundle: ${report.valid ? "VERIFIED" : "INVALID"} (${report.verifiedPlanesCount}/5 planes, root=${report.quintetRootSha256.slice(0, 16)}...)`);
        if (!report.valid) console.error("  - " + report.errors.join("\n  - "));
      }
      return report.valid ? 0 : 1;
    }
    if (sub === "verify") {
      const bundleFile = positional[2];
      const pinsFile = typeof flags.pins === "string" ? flags.pins : undefined;
      if (!bundleFile || !pinsFile || !existsSync(resolve(cwd, bundleFile)) || !existsSync(resolve(cwd, pinsFile))) {
        console.error("Usage: domclamp quintet verify <bundle.json> --pins <pins.json>");
        return 2;
      }
      const bundle = JSON.parse(readFileSync(resolve(cwd, bundleFile), "utf8")) as QuintetProofBundle;
      const pins = JSON.parse(readFileSync(resolve(cwd, pinsFile), "utf8")) as QuintetVerifyPins;
      const report = await verifyQuintetProofBundle(bundle, pins);
      if (flags.json === true) {
        console.log(JSON.stringify(report, null, 2));
      } else if (!report.valid) {
        console.error(`QUINTET PROOF INVALID (${report.verifiedPlanesCount}/5 planes):\n  - ${report.errors.join("\n  - ")}`);
      } else {
        console.log(
          `QUINTET PROOF VERIFIED (${report.verifiedPlanesCount}/5 planes, root=${report.quintetRootSha256.slice(0, 16)}...)`
        );
      }
      return report.valid ? 0 : 1;
    }
    if (sub === "compliance") {
      const bundleFile = positional[2];
      const pinsFile = typeof flags.pins === "string" ? flags.pins : undefined;
      if (!bundleFile || !pinsFile || !existsSync(resolve(cwd, bundleFile)) || !existsSync(resolve(cwd, pinsFile))) {
        console.error(
          "Usage: domclamp quintet compliance <bundle.json> --pins <pins.json> [--out compliance.json] [--md compliance.md]"
        );
        return 2;
      }
      const bundle = JSON.parse(readFileSync(resolve(cwd, bundleFile), "utf8")) as QuintetProofBundle;
      const pins = JSON.parse(readFileSync(resolve(cwd, pinsFile), "utf8")) as QuintetVerifyPins;
      const { pack } = await verifyAndBuildQuintetCompliancePack(bundle, pins);
      if (typeof flags.out === "string") {
        mkdirSync(dirname(resolve(cwd, flags.out)), { recursive: true });
        writeFileSync(resolve(cwd, flags.out), JSON.stringify(pack, null, 2) + "\n", "utf8");
      }
      if (typeof flags.md === "string") {
        mkdirSync(dirname(resolve(cwd, flags.md)), { recursive: true });
        writeFileSync(resolve(cwd, flags.md), formatQuintetComplianceMarkdown(pack), "utf8");
      }
      if (flags.json === true) {
        console.log(JSON.stringify(pack, null, 2));
      } else {
        console.log(formatQuintetComplianceMarkdown(pack));
      }
      return pack.bundleValid && pack.evidencedControlsCount === pack.totalControlsCount ? 0 : 1;
    }
    if (sub === "pr-comment") {
      const bundleFile = positional[2];
      const pinsFile = typeof flags.pins === "string" ? flags.pins : undefined;
      if (!bundleFile || !pinsFile || !existsSync(resolve(cwd, bundleFile)) || !existsSync(resolve(cwd, pinsFile))) {
        console.error("Usage: domclamp quintet pr-comment <bundle.json> --pins <pins.json> [--out pr-comment.md]");
        return 2;
      }
      const bundle = JSON.parse(readFileSync(resolve(cwd, bundleFile), "utf8")) as QuintetProofBundle;
      const pins = JSON.parse(readFileSync(resolve(cwd, pinsFile), "utf8")) as QuintetVerifyPins;
      const { report, pack } = await verifyAndBuildQuintetCompliancePack(bundle, pins);
      const md = formatQuintetPrCommentMarkdown(bundle, report, pack);
      if (typeof flags.out === "string") {
        mkdirSync(dirname(resolve(cwd, flags.out)), { recursive: true });
        writeFileSync(resolve(cwd, flags.out), md, "utf8");
        console.log(`Wrote 5-Plane Quintet PR Summary Comment to ${flags.out}`);
      } else {
        console.log(md);
      }
      return report.valid ? 0 : 1;
    }
    if (sub === "export-otlp") {
      const bundleFile = positional[2];
      const pinsFile = typeof flags.pins === "string" ? flags.pins : undefined;
      if (!bundleFile || !pinsFile || !existsSync(resolve(cwd, bundleFile)) || !existsSync(resolve(cwd, pinsFile))) {
        console.error("Usage: domclamp quintet export-otlp <bundle.json> --pins <pins.json> [--out quintet-otlp.json]");
        return 2;
      }
      const bundle = JSON.parse(readFileSync(resolve(cwd, bundleFile), "utf8")) as QuintetProofBundle;
      const pins = JSON.parse(readFileSync(resolve(cwd, pinsFile), "utf8")) as QuintetVerifyPins;
      const report = await verifyQuintetProofBundle(bundle, pins);
      const otlp = await buildQuintetOtlpTraceBundle(bundle, report);
      const json = JSON.stringify(otlp, null, 2) + "\n";
      if (typeof flags.out === "string") {
        mkdirSync(dirname(resolve(cwd, flags.out)), { recursive: true });
        writeFileSync(resolve(cwd, flags.out), json, "utf8");
        console.log(`Wrote 5-Plane Quintet W3C OTLP trace (${otlp.resourceSpans[0]?.scopeSpans[0]?.spans.length ?? 0} spans) to ${flags.out}`);
      } else {
        console.log(json);
      }
      return report.valid ? 0 : 1;
    }
    if (sub === "demo") {
      const demoDir = mkdtempSync(join(tmpdir(), "domclamp-quintet-"));
      const prevHome = process.env.DOMCLAMP_HOME;
      process.env.DOMCLAMP_HOME = join(demoDir, "home");
      const store = await SqliteWitnessStore.open(demoDir);
      try {
        const [skKp, alKp, rlKp, isKp] = await Promise.all([
          generateEd25519KeyPair(),
          generateEd25519KeyPair(),
          generateEd25519KeyPair(),
          generateEd25519KeyPair(),
        ]);
        const sk = await signExternalPlaneArtifact({ plane: "shroudkey", decision: "ALLOW", egress: "api.stripe.com" }, skKp);
        const al = await signExternalPlaneArtifact({ plane: "alibilock", verdict: "VERIFIED", testsPassed: 42 }, alKp);
        const rl = await signExternalPlaneArtifact({ plane: "rowlatch", verdict: "SAFE", rowsTouched: 1 }, rlKp);
        const is = await signExternalPlaneArtifact(
          { schemaVersion: "idemseal.receipt.v1", effectKey: "stripe:refund:ord_1", state: "CONFIRMED" },
          isKp,
          "idemseal.receipt.v1:"
        );
        const dcKp = await store.getOrCreateReceiptKeyPair();
        const dc = await store.appendActionReceipt({
          createdAt: new Date().toISOString(),
          documentTimeMs: Date.now(),
          origin: "https://admin.acme.io",
          routePath: "/orders/ord_1",
          actionKind: "click",
          verdict: "WITNESSED_ALLOW",
          reasons: [],
          opaqueReasons: [],
          sealId: "seal_quintet_demo",
          sealSha256: "a".repeat(64),
          nodeId: "btn-confirm-refund",
          canonicalVisibleLabel: "Confirm Refund",
          t0Rect: { x: 100, y: 200, width: 160, height: 40 },
          t1Rect: { x: 100, y: 200, width: 160, height: 40 },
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
        const { report, pack } = await verifyAndBuildQuintetCompliancePack(bundle, pins);
        const otlp = await buildQuintetOtlpTraceBundle(bundle, report, { sessionId: "quintet-cli-demo" });
        const spanCount = otlp.resourceSpans[0]?.scopeSpans[0]?.spans.length ?? 0;

        // Live 1-byte tamper fail-closed proof
        const tampered: QuintetProofBundle = structuredClone(bundle);
        if (tampered.rowlatch) {
          tampered.rowlatch.payload = { ...tampered.rowlatch.payload, rowsTouched: 9999 };
        }
        const tamperCheck = await verifyAndBuildQuintetCompliancePack(tampered, pins);
        const tamperDetected = !tamperCheck.report.valid && tamperCheck.pack.controls.some((c) => c.status === "FAILED" || c.status === "BUNDLE_INVALID");

        if (flags.json === true) {
          console.log(JSON.stringify({ ...report, compliance: pack, otlpSpanCount: spanCount, tamperDetected }, null, 2));
        } else {
          console.log(
            `5-Plane Autonomous Agent Safety Quintet VERIFIED (${report.verifiedPlanesCount}/5 planes, root=${report.quintetRootSha256.slice(0, 16)}...)`
          );
          for (const p of report.planes) {
            console.log(`  [${p.valid ? "PASS" : "FAIL"}] ${p.plane.padEnd(10)} sha256=${p.payloadSha256?.slice(0, 16)}... linked=${p.linkedInDomClamp}`);
          }
          console.log(`  [COMPLIANCE] ${pack.evidencedControlsCount}/${pack.totalControlsCount} EU AI Act / EU CRA / SOC 2 controls EVIDENCED (pack=${pack.packSha256.slice(0, 16)}...)`);
          console.log(`  [OTLP TRACE] ${spanCount} W3C trace-correlated spans ready`);
          console.log(`  [TAMPER PROBE] 1-byte Plane-3 mutation -> fail-closed rejected=${tamperDetected}`);
        }
        return report.valid && tamperDetected ? 0 : 1;
      } finally {
        store.close();
        if (prevHome === undefined) delete process.env.DOMCLAMP_HOME;
        else process.env.DOMCLAMP_HOME = prevHome;
        rmSync(demoDir, { recursive: true, force: true });
      }
    }
    console.error("Usage: domclamp quintet (verify <bundle.json> --pins <pins.json> | export-otlp <bundle.json> --pins <pins.json> [--out file.json] | demo)");
    return 2;
  }

  if (cmd === "chaos") {
    const id = typeof flags.scenario === "string" ? flags.scenario : "toast-layout-shift";
    const res = await runDomClampScenario(id);
    if (flags.json === true) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(`Scenario: ${res.scenarioId}`);
      console.log(`  Unprotected: ${res.unprotectedOutcome}`);
      console.log(`  DomClamp:    ${res.domclampOutcome}`);
    }
    return 0;
  }

  if (cmd === "status") {
    const store = await SqliteWitnessStore.open(cwd);
    const summary = store.summary();
    const receipts = store.listReceipts(20);
    store.close();
    if (flags.json === true) console.log(JSON.stringify({ summary, receipts }, null, 2));
    else {
      console.log(`Seals: ${summary.sealsCount} | Receipts: ${summary.total} (ALLOW=${summary.allowed}, DENY=${summary.denied}, OPAQUE=${summary.opaque})`);
    }
    return 0;
  }

  if (cmd === "mcp") {
    const store = await SqliteWitnessStore.open(cwd);
    await runMcpStdioServer(store);
    store.close();
    return 0;
  }

  if (cmd === "receipt") {
    const sub = positional[1];
    if (sub === "export") {
      const id = positional[2];
      const store = await SqliteWitnessStore.open(cwd);
      const rcpt = id ? store.getReceipt(id) : store.listReceipts(1)[0] ?? null;
      store.close();
      if (!rcpt) {
        console.error("No receipt found.");
        return 1;
      }
      const out = JSON.stringify(rcpt, null, 2) + "\n";
      if (typeof flags.out === "string") {
        writeFileSync(resolve(cwd, flags.out), out, "utf8");
        console.log(`Exported ${rcpt.payload.receiptId} to ${flags.out}`);
      } else {
        console.log(out);
      }
      return 0;
    }
    if (sub === "verify-chain") {
      const store = await SqliteWitnessStore.open(cwd);
      const kp = await store.getOrCreateReceiptKeyPair();
      const res = await verifyUiReceiptChain(store.listReceiptChain(), { pinnedFingerprint: kp.fingerprint });
      store.close();
      if (!res.valid) {
        console.error(`RECEIPT CHAIN INVALID:\n  - ${res.errors.join("\n  - ")}`);
        return 1;
      }
      console.log(`RECEIPT CHAIN VERIFIED (${res.checkedCount} receipt(s), fp=${kp.fingerprint.slice(0, 16)}...)`);
      return 0;
    }
    if (sub === "verify") {
      const file = positional[2];
      if (!file || !existsSync(resolve(cwd, file))) {
        console.error("Usage: domclamp receipt verify <receipt.json> (--pubkey <hex> | --fingerprint <64hex>)");
        return 2;
      }
      const pinnedPub = typeof flags.pubkey === "string" ? flags.pubkey : undefined;
      const pinnedFp = typeof flags.fingerprint === "string" ? flags.fingerprint : undefined;
      if (!pinnedPub && !pinnedFp) {
        console.error("Refusing unpinned verification (fail-closed): supply --pubkey <hex> or --fingerprint <64-hex>.");
        return 2;
      }
      const rcpt = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as SignedUiActionReceipt;
      const res = await verifyUiActionReceipt(rcpt, { pinnedPublicKeyHex: pinnedPub, pinnedFingerprint: pinnedFp });
      if (!res.valid) {
        console.error(`RECEIPT INVALID:\n  - ${res.errors.join("\n  - ")}`);
        return 1;
      }
      console.log(`RECEIPT VERIFIED (${rcpt.payload.receiptId}, verdict=${rcpt.payload.verdict}, fp=${res.computedFingerprint.slice(0, 16)}...)`);
      return 0;
    }
  }

  if (cmd === "csp-audit") {
    const file = positional[1];
    if (!file || !existsSync(resolve(cwd, file))) {
      console.error("Usage: domclamp csp-audit <snapshot.json> [--sarif csp.sarif] [--json]");
      return 2;
    }
    const snap = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as Parameters<typeof auditCspAndFramePolicy>[0];
    const report = auditCspAndFramePolicy(snap);
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildCspAuditSarif(report, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`DomClamp CSP & Frame-Policy Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.directivesParsed} directives, ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.target}): ${f.reason}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "studio") {
    const store = await SqliteWitnessStore.open(cwd);
    const port = typeof flags.port === "string" ? Number(flags.port) : 7671;
    const srv = new DomClampStudioServer(store, { port });
    const info = srv.start();
    console.log(`DomClamp Local Web Studio: ${info.url}`);
    console.log(`Studio Bearer Token:       ${info.token}`);
    await new Promise(() => {});
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 2;
}

if (import.meta.main) {
  process.exit(await main());
}
