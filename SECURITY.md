# Security Policy — DomClamp

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.4.x` | Yes |
| `< 0.4.0` | Upgrade to `0.4.x` |

## Threat Model & Security Boundaries

DomClamp enforces deterministic two-phase browser DOM action witnessing, Porter-Duff RGBA / WCAG 2.x hidden-DOM injection quarantining, navigation SSRF/download/upload airlocks, multi-tab/popup/OOPIF containment, and Ed25519 UI Action Receipts:

1. **Honest Tri-State Visual Guarantees:** Explicitly returns `OPAQUE_SURFACE_BLOCKED` for cross-origin OOPIF iframes, `<canvas>`/WebGL, 3D transforms, and raster background images rather than faking visual verification.
2. **Synchronous Capture-Phase TOCTOU Lock:** `ClampedPlaywrightPage` seals T0 geometry, checks 2-frame stability + 5/5 `elementsFromPoint()` compositor hit-testing, and aborts on 44px async layout shifts or transparent overlays.
3. **Navigation, Download & Upload Containment:** Blocks `javascript:`/`file:`/`data:` schemes, private/IMDS/octal/hex/IPv6 SSRF, Punycode homographs, double-extension spoofed downloads (`invoice.pdf.exe`), and sensitive credential uploads (`.env`, `.ssh`, `.aws`, `/etc/`).
4. **Isolated Keys & Fork-Free Ledger:** Receipt and approver Ed25519 keys (`0600`) and SQLite WAL state live outside the workspace (`~/.domclamp/projects/<hash>`).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `krishna-bairagi/domclamp`.
