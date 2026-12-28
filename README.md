# DomClamp — Deterministic Browser-Agent DOM Witness, TOCTOU Airlock & Hidden-AXTree Firewall

[![CI](https://github.com/krishna-bairagi/domclamp/actions/workflows/ci.yml/badge.svg)](https://github.com/krishna-bairagi/domclamp/actions/workflows/ci.yml)
[![Release & SLSA](https://github.com/krishna-bairagi/domclamp/actions/workflows/release.yml/badge.svg)](https://github.com/krishna-bairagi/domclamp/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-emerald.svg)](LICENSE)

> **Let your AI agent drive a real browser. Never let a 44px async layout shift, transparent `z-index:9999` clickjack overlay, or `1.02:1`-contrast hidden DOM prompt injection hijack the click.**

**Live Zero-Mock Browser Playground (`v0.7.0` — Live DOM Witness + 5-Plane Quintet Ed25519 Proof Studio):**
[https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app)

### 3-Second SHA-256 Verified Install (`v0.7.0`)

```bash
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/domclamp/main/install.sh | sh
domclamp demo
```

### New in `v0.7.0`: W3C WebMCP Shadow-Form & Tool-Contract Airlock

Deterministically audits browser-exposed WebMCP declarative `<form toolname>` and imperative `navigator.modelContext` registrations (`auditWebMcpDeclarations`) — blocking hidden forms, cross-origin form actions, unconfirmed destructive tools, prompt-injection/stealth Unicode descriptions, and duplicate toolname shadowing at 0% FPR.

```bash
domclamp webmcp-audit page-tools.json --json
```


---

## Part of the 6-Layer Autonomous Agent Safety Stack (`v2.1.0`)

| Layer | Flagship | Live Browser Playground | Exact Non-Overlapping Responsibility |
| :--- | :--- | :--- | :--- |
| **1. Secrets & Egress** | **[ShroudKey](https://github.com/krishna-bairagi/shroudkey)** | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | Secrets, network egress, AWS SigV4, Tier-2 TLS, MCP rug-pull & Dual-Lattice. |
| **2. Code Causality** | **[AlibiLock](https://github.com/krishna-bairagi/alibilock)** | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | Coding-agent transcript causality, anti-test-gaming & PR dossiers. |
| **3. Internal SQL** | **[RowLatch](https://github.com/krishna-bairagi/rowlatch)** | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Postgres/MySQL/SQLite FK cascades, DDL locks, SQL grain & CAS UNDO. |
| **4. External APIs** | **[IdemSeal](https://github.com/krishna-bairagi/idemseal)** | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | External API idempotency, 504 read-back, webhooks, Deferred Escrow & LIFO sagas. |
| **5. Browser / UI** | **`DomClamp`** | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | **Browser-agent DOM witness, two-phase TOCTOU airlock, hidden-AXTree WCAG firewall & Cross-Plane 6-Layer Proof Verifier.** |
| **6. IaC / Terraform** | **[PlanLatch](https://github.com/krishna-bairagi/planlatch)** | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Terraform & OpenTofu state-lineage, backup-independence blast-radius & Ed25519 apply airlock. |
| **7. Release / Artifacts** | **[RefLatch](https://github.com/krishna-bairagi/reflatch)** | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | npm / PyPI / Git outbound release & artifact airlock (`.tgz`/`.whl`/`.tar.gz` + `git-receive-pack`). |

> Track all 7 Flagships, live playgrounds & CI status on the **[AI Lab Radar Dashboard](https://ai-lab-radar-krishna-bairagis-projects-3d510404.vercel.app)**. See [`examples/septet-security-gate.yml`](examples/septet-security-gate.yml) for the unified 7-Plane GitHub Actions SARIF gate.

---

## Honest Engineering Scope (Zero Magic Promises)

- **Browser/CDP-Backed Agents Only:** DomClamp protects browser-backed agents (`Playwright MCP`, `Browser-Use`, `Stagehand`, `Puppeteer`, Chrome CDP). Native OS desktop windows without a DOM (Citrix/macOS/Windows) are explicitly out of scope.
- **Hidden-Channel Reduction (Not Visible-Text Magic):** The deterministic visibility firewall reduces *hidden-channel* indirect prompt injection (collapsed ancestor opacity, zero-area `clip-path`, off-viewport, micro-font, Porter-Duff WCAG contrast collapse, `aria-label` divergence, zero-width BiDi stealth). Plainly visible human-readable prompt injection is out of scope.
- **Strict Tri-State Fail-Closed Verdicts (`WITNESSED_ALLOW` | `WITNESSED_DENY` | `OPAQUE_SURFACE_BLOCKED`):** Cross-origin out-of-process iframes (OOPIFs), closed Shadow DOM, `<canvas>`/WebGL surfaces, 3D transforms, and raster `background-image` backdrops NEVER silently pass as `WITNESSED_ALLOW`.

---

## Quick Start

```bash
git clone https://github.com/krishna-bairagi/domclamp.git
cd domclamp
bun install

# 1. Build both browser apps and preview the playground on 127.0.0.1:4173
bun run build:ui
bun run preview:playground

# 2. Run unit, dual-precision corpus (10 traps + 8 controls, 0% FPR) & daemon/MCP/Studio E2E tests
bun test

# 3. Audit HTML/DOM fixtures for concealed prompt injections & unsandboxed iframes (SARIF 2.1.0)
bun run packages/cli/src/index.ts check ./page.html --strict --sarif domclamp.sarif

# 4. Launch the authenticated Local Live Web Studio (127.0.0.1:7671)
bun run packages/cli/src/index.ts studio

# 5. Start the JSON-RPC 2.0 Playwright-MCP Airlock server (stdio)
bun run packages/cli/src/index.ts mcp

# 6. Verify a 5-Plane Autonomous Agent Safety Quintet Ed25519 Proof Bundle (ShroudKey + AlibiLock + RowLatch + IdemSeal + DomClamp)
bun run packages/cli/src/index.ts quintet demo
bun run packages/cli/src/index.ts quintet verify ./bundle.json --pins ./pins.json

# 7. Replay historical SQLite UI Action Receipts against stricter IoU, displacement, or destructive-keyword policies
bun run packages/cli/src/index.ts replay --min-iou 0.95 --max-displacement 2 --extra-keyword publish
```

---

## Real Playwright Page Adapter (`v0.2.0`)

Wrap any live Playwright `Page` with `clampPlaywrightPage(page, store)` from `@domclamp/daemon` (zero runtime dependency on `playwright-core`) to inject the synchronous capture-phase event delivery lock via `page.addInitScript()`, run live 5-point `elementsFromPoint()` compositor hit-testing & Porter-Duff WCAG visibility audits inside Chromium, block TOCTOU layout shifts before clicks land, and persist hash-chained Ed25519 UI Action Receipts in SQLite WAL:

```ts
import { clampPlaywrightPage, SqliteWitnessStore } from "@domclamp/daemon";

const store = await SqliteWitnessStore.open(process.cwd());
const clamped = clampPlaywrightPage(page, store);
const { seal } = await clamped.observeAndSeal("#save-draft", { contextAnchors: { env: "staging" } });
const outcome = await clamped.click("#save-draft", { seal, contextAnchors: { env: "staging" } });
// outcome.allowed === false on 44px toast shift or transparent clickjack overlay — with signed Ed25519 receipt!
```

---

## Browser apps

In the playground, seal **Save Draft**, enable **Async toast shift**, then fire the agent click. The unprotected side reports the first element at the sealed coordinates. The protected side samples two animation frames and dispatches a guarded JavaScript click inside the local panel. No production operations or payments run. Arena seals last two minutes and wire approvals last five. Keys and receipts are scoped to the page.

DOM X-Ray shows a projection of ticket text and ARIA names. It expands hidden Unicode and measures the original styles before highlighting. The approval lab changes a form’s target and destination for the cross-origin test without navigating away. The static auditor keeps source inert and exports SARIF 2.1.0.

In Studio, paste the bearer token printed by the CLI. A launcher can also put it in the URL fragment (`#token=…`). A legacy query token reaches the server on the initial navigation, so prefer the fragment. Studio clears either token from the URL and authenticates API requests and the event stream with a Bearer header. Reloading requires a new connection.

Use **Seal target**, **Sign approval**, then **Verify action** to append a signed receipt. Repeating verification demonstrates nonce replay protection. Studio persists seals and receipts in the local project database. Approval downloads authorize a single action and should be kept private.

The Vercel project `domclamp-playground` can build from the repo root using `vercel.json`. Only `apps/playground/public` is published. The local preview uses the same response headers.

Run the browser suite with Google Chrome installed. Set `CHROME_BIN` to use another Chromium executable.

```bash
bun add --no-save playwright-core@1.55.0
bun run test:ui
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

## 5-Plane Autonomous Agent Safety Quintet (`v1.0.0` GA)

All five planes interoperate natively via pinned Ed25519 cryptographic receipts, unified W3C OpenTelemetry OTLP traces, OASIS SARIF 2.1.0 GitHub Code Scanning, SLSA Build Provenance releases, and an offline EU AI Act Art. 12/14/15 + EU CRA + SOC 2 Compliance Evidence Pack:

| Plane | Repository | Runtime Boundary Protected | Live Browser Playground | One-Line Install (`v1.0.0` SLSA) |
| :--- | :--- | :--- | :--- | :--- |
| **1 · Egress & Secrets** | [**ShroudKey**](https://github.com/krishna-bairagi/shroudkey) | Ghost-token secret broker, 3-tier egress proxy, AWS SigV4, MCP rug-pull & config airlock | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/shroudkey/main/install.sh \| sh` |
| **2 · Code & CI Truth** | [**AlibiLock**](https://github.com/krishna-bairagi/alibilock) | Coding-agent claim causality, anti-test-gaming, postcondition & CI sabotage verifier | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/alibilock/main/install.sh \| sh` |
| **3 · SQL & Migrations** | [**RowLatch**](https://github.com/krishna-bairagi/rowlatch) | Snapshot FK-cascade blast-radius prover, PG 15-18 DDL locks, Expand-Contract, RLS & CAS UNDO | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/rowlatch/main/install.sh \| sh` |
| **4 · External APIs & Spend** | [**IdemSeal**](https://github.com/krishna-bairagi/idemseal) | RFC 8785 idempotency, 504 webhook reconciliation, Escrow Outbox, DLQ & financial velocity breaker | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/idemseal/main/install.sh \| sh` |
| **5 · Browser & WebMCP** | [**DomClamp**](https://github.com/krishna-bairagi/domclamp) | Two-phase T0/T1 DOM Witness, clickjack/WCAG/WebMCP firewall & 5-Plane Quintet Compliance Pack | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/domclamp/main/install.sh \| sh` |

## Empirical Performance (`bun run bench`)

Measured locally on **Bun 1.5.0 (`darwin/arm64`)** — reproduce anytime with `bun run bench` or `bun run bench -- --json`:

| Hot-Path Operation | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `auditDomVisibility` (500-node Porter-Duff + WCAG batch) | 0.27 ms | 0.73 ms | 4.02 ms | **2,676 batches/s (~1.34M nodes/s)** |
| `auditWebMcpDeclarations` (shadow-form + tool audit) | 2.00 µs | 3.50 µs | 7.83 µs | **368,015 ops/s** |
| `auditBrowserStoragePolicy` (180KB anti-ReDoS + URL beacon) | 0.11 ms | 0.29 ms | 2.50 ms | **6,079 ops/s** |
| `verifyAndBuildQuintetCompliancePack` (5× Ed25519 + 7 controls) | 0.42 ms | 0.59 ms | 2.32 ms | **2,150 proofs/s** |
