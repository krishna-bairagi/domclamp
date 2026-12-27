# Contributing to DomClamp

Thank you for contributing to **DomClamp** — the live browser-agent DOM WitnessSeal, clickjacking/TOCTOU airlock, hidden-DOM firewall, navigation/multi-tab guard, and 5-Plane Quintet Ed25519 verifier.

## Development Setup

```bash
bun install
bun run typecheck
bun test
bun run test:ui   # Real Headless Chrome Playground, Studio & ClampedPlaywrightPage E2E
```

## Non-Negotiable Engineering Invariants

1. **Zero Unsafe DOM Sinks:** `apps/playground` and `apps/studio` must contain zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, or inline event handlers.
2. **Real Browser E2E Verification:** Every UI or Playwright adapter change must pass `bun run test:ui` in real Chromium with zero console errors, zero CSP violations, and zero HTTP `4xx/5xx`.
3. **Fail-Closed Crypto & Opaque Surfaces:** Never weaken pinned 64-hex Ed25519 fingerprint checks or allow opaque surfaces (`canvas`, cross-origin OOPIFs) without explicit opt-in policy.
