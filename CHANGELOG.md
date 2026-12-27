# Changelog

All notable changes to **DomClamp** are documented in this file.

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
