# Changelog

All notable changes to **DomClamp** are documented in this file.

## [2.1.0] - 2026-12-28

### Added — 6-Layer Autonomous Agent Safety Stack (Native Plane 6 `PlanLatch` Interop)
- **Native Plane 6 (`planlatch.receipt.v1`) Cross-Plane Verification (`quintet.ts` + `types.ts`):** Extended `QuintetLinks` with optional `planlatchReceiptHash`, `QuintetProofBundle` with optional `planlatch`, and `verifyQuintetProofBundle()` / `buildQuintetOtlpTraceBundle()` to verify native `planlatch.receipt.v1:<payloadSha256>` Ed25519 receipts, emit a 7-span W3C OTLP trace (`quintet.plane.planlatch`), and fail closed on 1-byte Plane 6 tampering or unpinned keys — while maintaining 100% bit-exact backwards compatibility for 5-plane bundles.
- **Unified 6-Plane GitHub Actions Workflow (`examples/sextet-security-gate.yml`):** Ready-to-drop workflow enforcing all 6 verification planes (`ShroudKey`, `AlibiLock`, `RowLatch`, `IdemSeal`, `DomClamp`, `PlanLatch`) with OASIS SARIF 2.1.0 Code Scanning uploads.

## [2.0.0] - 2026-12-28

### Added — Enterprise Agent-Safety Platform Milestone
- **GitHub Action CSP3 & Iframe-Sandbox Gate (`action.yml`) + Unified `@v2.0.0` 5-Plane Workflow (`examples/quintet-security-gate.yml`):** Added `csp-snapshot` and `csp-sarif` inputs wiring `domclamp csp-audit --sarif` and upgraded the copy-pasteable 5-Plane GitHub Actions workflow to cover all 10 hardened SARIF 2.1.0 auditors across all 5 planes.
- **Interactive CSP3 & Iframe-Sandbox Hardening Auditor in Live Playground:** Runs real red-team-hardened `auditCspAndFramePolicy()` directly in the browser comparing `script-src-elem 'unsafe-inline'` + `https:` wildcards + entity-encoded `<iframe sandbox="&#97;llow-scripts allow-same-origin">` against strict CSP3 nonce + `'strict-dynamic'` policies.

## [1.9.0] - 2026-12-28

### Security Hardening (4th Independent Red-Team Audit — 4/4 P0s + P1 Closed)
- **CSP3 & Iframe-Sandbox Hardening (`csp-audit.ts`, `P0-DC-1..4`, `P1-DC-1`):** Added CSP3 `script-src-elem`/`script-src-attr`/`worker-src`/`object-src` hierarchy checks, full wildcard-scheme (`https:`, `blob:`, `data:`, `http://`) source classifier, multi-value `string[]` + comma-separated multi-policy CSP3 §3.1 intersection & `<meta>` parsing, linear quote-aware HTML5 tokenizer (defeating decoy attributes, `>` inside quotes, >2048B padding, and HTML entity encoding `&#97;`), plus 0% FPR on strong `'nonce-...'` + `'strict-dynamic'`, empty `frame-ancestors;`, and HTML comments/`<code>`.

## [1.8.0] - 2026-12-28

### Added
- **CSP & Iframe-Sandbox Hardening Auditor (`auditCspAndFramePolicy` + `buildCspAuditSarif` + `domclamp csp-audit --sarif`):** Audits HTTP `Content-Security-Policy` / `X-Frame-Options` headers and `<iframe sandbox>` HTML — catching `'unsafe-inline'`/`'unsafe-eval'`/`*`, missing `frame-ancestors`/XFO clickjack protection, missing `base-uri`/`form-action`, and `allow-scripts allow-same-origin` sandbox escapes at 0% FPR.

## [1.7.0] - 2026-12-28

### Added
- **Deterministic Property-Based Adversarial & 5-Plane Tamper Fuzz Suite (`tests/fuzz/v170_property_fuzz.test.ts` — 7,603 assertions):** Fuzzes 1,500 SSRF/storage/URL-beacon/WebMCP inputs plus 50 randomized field & signature mutations across all 5 Quintet planes proving 100% fail-closed tamper rejection.

## [1.6.0] - 2026-12-28

### Added
- **Reproducible Empirical Latency & Throughput Benchmark Suite (`benchmarks/bench.ts` + `bun run bench`):** Measures p50/p95/p99 and ops/s across 500-node `auditDomVisibility` (2,676 batches/s ≈ 1.34M nodes/s), `auditWebMcpDeclarations` (368k ops/s), 180KB anti-ReDoS `auditBrowserStoragePolicy` (6,079 ops/s, p50 0.11 ms), and full 5-plane Ed25519 `verifyAndBuildQuintetCompliancePack` (2,150 proofs/s, p50 0.42 ms), with `--json` output and results documented in `README.md`.
- **Upgraded Zero-Config 5-Plane Orchestrator (`domclamp quintet demo`):** Now proves all 5 Ed25519 planes, 7/7 EU AI Act / EU CRA / SOC 2 compliance controls, 6-span W3C OTLP trace readiness, AND a live 1-byte Plane-3 tamper fail-closed rejection probe in a single offline command.

## [1.5.0] - 2026-12-28

### Added
- **Unified 5-Plane GitHub Actions Security Gate (`examples/quintet-security-gate.yml`):** Copy-pasteable workflow combining all 5 `@v1.5.0` Quintet GitHub Actions + OASIS SARIF 2.1.0 upload to GitHub Code Scanning.
- **GitHub Action Browser Storage & Beacon Gate (`action.yml`):** Added `storage-snapshot` and `storage-sarif` inputs wiring `domclamp storage-audit --sarif` into hardened `--no-env-file` CI runs.
- **Interactive Storage/Cookie/Beacon Auditor & GitHub PR Comment Preview in Live Playground:** Added live `auditBrowserStoragePolicy()` card to Navigation & File Guard tab and `formatQuintetPrCommentMarkdown()` preview to the 5-Plane Quintet tab.
- **URL-Query Beacon Exfil Hardening (`storage-audit.ts`):** Extended `auditBrowserStoragePolicy()` to inspect BOTH outbound beacon URLs (query/path/fragment, raw + URL-decoded + Base64-decoded) and request bodies so bodyless GET/pixel beacons exfiltrating cookies are caught deterministically.

## [1.4.0] — 2026-12-28

### Red-Team Hardening of Storage/Cookie/Beacon Auditor & Runnable Quickstart (Claude Opus Audit — P0-DC-A..B, P1s)
- **Framework Session Cookies & Snapshot-Value Beacon Matching (`P0-DC-A`, `P0-DC-B`):** Detects `sessionid`, `PHPSESSID`, `JSESSIONID`, `connect.sid`, `ASP.NET_SessionId`, `accessToken` + sensitive storage keys, and matches cross-origin beacon payloads (raw, URL-decoded, Base64-decoded) against every cookie & storage value in the snapshot.
- **Zero ReDoS & Expanded Coverage (`P1-DC1..4`):** Bounded 64KB scanning + linear JWT matching (<10ms on 180KB `"eyJ".repeat(60000)`), `alg:none` JWT + Slack/Google/GitHub/AWS STS secrets, cleartext remote `http://` auth-cookie blocking, and null-cookie crash safety.
- **Runnable SDK Quickstart:** Added `examples/quickstart.ts` + `tests/e2e/v140_storage_audit.test.ts` (`60/60` tests passing).

## [1.3.0] — 2026-12-28

### Deterministic Browser Storage, Cookie-Flag & Beacon-Exfil Auditor
- **Storage & Cookie Auditor (`storage-audit.ts`):** Added `auditBrowserStoragePolicy()` + `buildBrowserStorageSarif()` + `domclamp storage-audit <snapshot.json> --sarif <out>` catching raw secrets/JWTs in `localStorage`/`sessionStorage`, non-`HttpOnly` or insecure `SameSite=None` auth cookies, and cross-origin `sendBeacon` secret exfiltration at 100% recall / 0% FPR.
- **Tests:** Added `tests/e2e/v130_storage_audit.test.ts` (`59/59` tests passing).

## [1.2.0] — 2026-12-28

### Red-Team Hardening of WebMCP Proxy & PR Summary Formatter (Claude Opus Audit — P0-DC1..DC3, P1-DC4..DC5)
- **Immutable Snapshot & Full Schema Audit (`P0-DC1`, `P0-DC2`):** Materializes an allowlist-only, deeply frozen immutable copy of every registered tool (defeating getter traps & post-registration mutation) and recursively audits every string leaf in `inputSchema`, `outputSchema`, and `title`.
- **Shadowing & Proxy Fidelity (`P0-DC3`, `P1-DC5`):** Enforces `replaceExisting=false` in `provideContext` fallback when the target cannot replace tools, and uses a real ES `Proxy` preserving `clearContext`, `unregisterTool`, and native methods.
- **HTML/Link/@mention Neutralization (`P1-DC4`):** Escapes `& < > " ' [ ] ( ) ! @ | \`` in `formatQuintetPrCommentMarkdown` to prevent GitHub PR display spoofing, tracking pixels, and team mention pings.
- **Regression Suite:** Added `tests/e2e/v120_middleware_audit.test.ts` (`58/58` tests passing).

## [1.1.0] — 2026-12-28

### W3C WebMCP Runtime Proxy & Unified 5-Plane Quintet PR Summary CLI
- **WebMCP `navigator.modelContext` Proxy (`createWebMcpModelContextProxy`):** Drop-in runtime proxy intercepting `registerTool()` and `provideContext()` to block spoofed `readOnlyHint: true` destructive tools, stealth Unicode (`\p{Cf}`), and duplicate shadowing before browser agents see them.
- **Unified 5-Plane PR Comment CLI (`domclamp quintet pr-comment`):** Generates an injection-safe GitHub PR Summary Comment table covering all 5 planes, Merkle root, and 7 EU AI Act / EU CRA / SOC 2 compliance controls (`formatQuintetPrCommentMarkdown`).
- **Tests:** Added `tests/e2e/v110_webmcp_pr_comment.test.ts` (`55/55` tests passing).

## [1.0.0] — 2026-12-28

### General Availability (`v1.0.0` GA — 5-Plane Autonomous Agent Safety Quintet)
- **Stable SemVer v1.0.0 Public API & Full 5-Plane GA E2E:** Locked `@domclamp/core` public API contract and native 5-plane end-to-end CLI pipeline (`tests/e2e/v100_quintet_ga_pipeline.test.ts`, `54/54` tests passing — bundle -> verify -> 7/7 compliance pack -> 6-span W3C OTLP) and added `domclamp --version` (`1.0.0`).
- **Complete Feature Set:** Two-phase T0/T1 DOM Witness & 5-point compositor hit-test TOCTOU airlock, real Chromium `ClampedPlaywrightPage` adapter, Porter-Duff RGBA & WCAG 2.x hidden-DOM firewall, Navigation SSRF/Download/Upload & Multi-Tab airlocks, hardened W3C WebMCP auditor with OASIS SARIF 2.1.0, native SPKI-PEM 5-Plane Quintet verifier + EU AI Act/CRA/SOC 2 Compliance Evidence Pack, SLSA Build Provenance releases, and live Vercel playground.

## [0.9.0] — 2026-12-28

### Unified OASIS SARIF 2.1.0 & GitHub PR Code Scanning
- **WebMCP SARIF 2.1.0 (`buildWebMcpSarif`):** Emits OASIS SARIF 2.1.0 (`DOMCLAMP.WEBMCP_*`) via `domclamp webmcp-audit <tools.json> --sarif <out>` for native GitHub PR Code Scanning annotations.
- **GitHub Action (`action.yml`):** Added `webmcp-sarif` input running isolated via `--no-env-file`.
- **Tests:** Added `tests/e2e/v090_sarif_audit.test.ts` (`53/53` tests passing).

## [0.8.0] — 2026-12-28

### Security Hardening (Claude Opus Red-Team Audit — P0-16, P0-20, Bonus P0 & P1s)
- **W3C WebMCP Airlock (`webmcp-guard.ts`):** Split camelCase/snake_case/kebab-case identifiers before matching expanded destructive verbs; prevented page-declared `readOnlyHint: true` from exempting destructive tools; rejected opaque `"null"` origins (`file://`, `data:`); expanded stealth Unicode detection (`\p{Cf}`) & multiline injection matching (`[\s\S]{0,200}`); normalized NFKC+stealth-stripped duplicate detection; failed closed on declarative forms without `visible: true` and finite `effectiveOpacity >= 0.1`.
- **5-Plane Quintet Verifier (`quintet.ts`):** Eliminated attacker-controlled `domainPrefix` downgrade by deriving domain separation strictly from `(plane, schemaVersion)`; added case-insensitive fingerprint comparison and clamped pre-1970 `createdAt` timestamps to `>= 0` ns for OTLP spans.
- **Compliance Pack Compiler (`quintet-compliance.ts`):** Added fail-closed `verifyAndBuildQuintetCompliancePack()` (wired into CLI & Playground), added explicit `BUNDLE_INVALID` control status distinct from `PARTIAL`, and sanitized Markdown injection (`|`, `\r`, `\n`) in formatted reports.
- **Regression Suite:** Added `tests/e2e/v080_audit_hardening.test.ts` (`52/52` tests passing).

## [0.7.0] - 2026-12-28

### Added
- **EU AI Act Art. 12/14/15, EU CRA Annex I & SOC 2 CC6.1/CC7.2/CC8.1 Compliance Evidence Pack (`buildQuintetCompliancePack` + `domclamp quintet compliance`)**: maps verified 5-plane Ed25519 Quintet receipts into auditor-ready JSON/Markdown evidence packs — live in the Vercel Playground.
- **Native 5-Plane Cross-Flagship SPKI-PEM Interop + `domclamp quintet bundle` & `domclamp quintet export-otlp` CLI**: verifies real exported `ShroudKey` & `AlibiLock` SPKI-PEM receipts alongside `RowLatch`, `IdemSeal`, and `DomClamp` with zero manual key conversion.
- **Interactive W3C WebMCP Airlock Playground**, `domclamp webmcp-audit` CLI, SLSA Build Provenance (`release.yml`), and hardened `--no-env-file` Composite Action (`action.yml`).

## [0.6.0] — 2026-12-28

### Added
- **W3C WebMCP (`navigator.modelContext` / Declarative `<form toolname>`) Tool-Contract & Shadow-Form Airlock (`packages/core/src/webmcp-guard.ts`):** Deterministically blocks hidden/zero-opacity declarative WebMCP forms, cross-origin form action hijacks, unconfirmed destructive tools, prompt-injection/stealth Unicode `tooldescription` payloads, and duplicate toolname shadowing (100% recall / 0% FPR corpus gate).

## [0.5.0] — 2026-12-28

### Added
- **Unified 5-Plane Quintet OTLP Trace Exporter (`buildQuintetOtlpTraceBundle`):** Correlates ShroudKey, AlibiLock, RowLatch, IdemSeal, and DomClamp Ed25519 receipts under one W3C `traceId` `ExportTraceServiceRequest`, flipping compromised planes to OTel `ERROR` status.
- **Interactive `Quintet Proof (v0.5)` Browser Playground Tab:** Signs all 5 planes live via Web Crypto Ed25519, runs offline `verifyQuintetProofBundle()`, supports per-plane 1-byte tamper pinpointing, and renders the merged 5-plane OTLP JSON bundle.
- **SHA-256 Verified 1-Command Installer (`install.sh`) & Standalone Release Assets.**

## [0.4.0] — 2026-12-27

### Added
- **Multi-Tab, Popup, Reverse Tab-Nabbing & Cross-Origin OOPIF Guard (`packages/core/src/otlp-multitab.ts`):** Blocks unauthorized popups, `window.opener` reverse tab-nabbing, tab-quota exhaustion, cross-origin OOPIF escapes, and private/IMDS SSRF.
- **Unified OpenTelemetry OTLP/HTTP JSON Trace Exporter (`buildDomClampOtlpTracePayload`):** Emits deterministic OTLP spans for DOM WitnessSeals, hidden-DOM quarantines, and multi-tab policy blocks.
- **Playground Nav & Upload (v0.3) Real Chrome CI Coverage:** Verifies `SSRF_PRIVATE_HOST_BLOCKED`, `DOWNLOAD_DOUBLE_EXTENSION_BLOCKED`, and zero HTTP `4xx/5xx` in real Headless Chromium CI.

## [0.3.0] — 2026-12-27

### Added
- **Navigation SSRF/Punycode/Scheme Airlock, Drive-By Download Guard & Sensitive File-Upload Containment (`safeGoto`, `checkDownload`, `safeSetInputFiles`).**
- **Interactive Nav & Upload (v0.3) Browser Playground Tab.**

## [0.2.0] — 2026-12-27

### Added
- **Real Chromium `ClampedPlaywrightPage` Adapter (`clampPlaywrightPage`), 5-Plane Quintet Ed25519 Proof Verifier (`ShroudKey` + `AlibiLock` + `RowLatch` + `IdemSeal` + `DomClamp`), and Historical Policy Replay.**

## [0.1.0] — 2026-12-27

### Added
- Initial release: T0/T1 DOM WitnessSeal, 5-point compositor hit-testing, Porter-Duff RGBA / WCAG 2.x hidden-DOM & Unicode Tag smuggling firewall, WYSIWYS Ed25519 approvals, MCP airlock, Local Studio, and Vercel Browser Playground.
