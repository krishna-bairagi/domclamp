import { canonicalJson, sha256Hex } from "./canonical.ts";
import type { QuintetPlaneName, QuintetProofBundle, QuintetVerificationReport } from "./quintet.ts";

/**
 * DomClamp v0.7.0 — Deterministic 5-Plane Quintet Compliance Evidence Pack Compiler
 * (EU AI Act Art. 12 / 14 / 15 + EU CRA + SOC 2 CC6.1 / CC7.2 / CC8.1).
 *
 * Maps offline-verified Ed25519 receipts across ShroudKey, AlibiLock, RowLatch,
 * IdemSeal, and DomClamp into auditor-inspectable technical control evidence with
 * ZERO LLM generation and explicit honest scope boundaries (never claims legal sign-off).
 */

export type ComplianceFrameworkId =
  | "EU_AI_ACT_ART_12"
  | "EU_AI_ACT_ART_14"
  | "EU_AI_ACT_ART_15"
  | "EU_CRA_ANNEX_I"
  | "SOC2_CC6_1"
  | "SOC2_CC7_2"
  | "SOC2_CC8_1";

export type ControlEvidenceStatus = "EVIDENCED" | "PARTIAL" | "FAILED";

export interface ComplianceControlAssessment {
  controlId: ComplianceFrameworkId;
  framework: string;
  title: string;
  requiredPlanes: QuintetPlaneName[];
  evidencedPlanes: QuintetPlaneName[];
  missingOrInvalidPlanes: QuintetPlaneName[];
  status: ControlEvidenceStatus;
  cryptographicDigests: Record<string, string>;
  rationale: string;
}

export interface QuintetComplianceEvidencePack {
  schemaVersion: "quintet.compliance_pack.v1";
  generatedAt: string;
  bundleValid: boolean;
  quintetRootSha256: string;
  verifiedPlanesCount: number;
  evidencedControlsCount: number;
  totalControlsCount: number;
  packSha256: string;
  controls: ComplianceControlAssessment[];
  scopeDisclaimer: string;
}

interface ControlRule {
  controlId: ComplianceFrameworkId;
  framework: string;
  title: string;
  requiredPlanes: QuintetPlaneName[];
  rationaleWhenEvidenced: string;
}

const CONTROL_RULES: ReadonlyArray<ControlRule> = [
  {
    controlId: "EU_AI_ACT_ART_12",
    framework: "EU AI Act (2024/1689)",
    title: "Article 12 — Automatic Tamper-Evident Record-Keeping & Traceability",
    requiredPlanes: ["shroudkey", "alibilock", "rowlatch", "idemseal", "domclamp"],
    rationaleWhenEvidenced:
      "All 5 runtime planes produced pinned Ed25519 hash-chained cryptographic receipts linked under a single immutable Quintet Merkle root.",
  },
  {
    controlId: "EU_AI_ACT_ART_14",
    framework: "EU AI Act (2024/1689)",
    title: "Article 14 — Human Oversight & Irreversible Action Intervention Gates",
    requiredPlanes: ["rowlatch", "idemseal", "domclamp"],
    rationaleWhenEvidenced:
      "Destructive DB mutations (RowLatch), external financial/comms side effects (IdemSeal), and destructive UI clicks (DomClamp) are cryptographically bound to WYSIWYS approvals & fail-closed gates.",
  },
  {
    controlId: "EU_AI_ACT_ART_15",
    framework: "EU AI Act (2024/1689)",
    title: "Article 15 — Accuracy, Robustness & Cybersecurity Against Prompt Injection",
    requiredPlanes: ["shroudkey", "alibilock", "domclamp"],
    rationaleWhenEvidenced:
      "Verified egress secret containment & MCP rug-pull pinning (ShroudKey), deterministic postcondition & test-causality verification (AlibiLock), and hidden-DOM/WebMCP injection quarantine (DomClamp).",
  },
  {
    controlId: "EU_CRA_ANNEX_I",
    framework: "EU Cyber Resilience Act",
    title: "Annex I — Security-by-Default Execution Boundaries & Least-Privilege Egress",
    requiredPlanes: ["shroudkey", "domclamp"],
    rationaleWhenEvidenced:
      "Zero-credential ghost-token mediation + Dual-Lattice egress containment (ShroudKey) combined with browser SSRF/download/upload/WebMCP airlocks (DomClamp).",
  },
  {
    controlId: "SOC2_CC6_1",
    framework: "AICPA SOC 2 Trust Services Criteria",
    title: "CC6.1 — Logical Access Security & Cryptographic Credential Isolation",
    requiredPlanes: ["shroudkey", "rowlatch"],
    rationaleWhenEvidenced:
      "Pinned Ed25519 receipts prove agent processes operated without raw production secrets (ShroudKey) and inside fail-closed SQL blast-radius guardrails (RowLatch).",
  },
  {
    controlId: "SOC2_CC7_2",
    framework: "AICPA SOC 2 Trust Services Criteria",
    title: "CC7.2 — System Operations Anomaly Detection & Runaway-Retry Containment",
    requiredPlanes: ["shroudkey", "idemseal", "domclamp"],
    rationaleWhenEvidenced:
      "Verified telemetry & receipts cover network exfil/rug-pulls (ShroudKey), poison-pill DLQ & duplicate-charge prevention (IdemSeal), and TOCTOU clickjack/layout-shift aborts (DomClamp).",
  },
  {
    controlId: "SOC2_CC8_1",
    framework: "AICPA SOC 2 Trust Services Criteria",
    title: "CC8.1 — Authorized Change Management & Verifiable Test/Migration Evidence",
    requiredPlanes: ["alibilock", "rowlatch"],
    rationaleWhenEvidenced:
      "Signed AlibiLock dossiers prove coding-agent test/postcondition claims match real workspace diffs, paired with RowLatch Expand-Contract & CAS-UNDO database receipts.",
  },
];

const SCOPE_DISCLAIMER =
  "Technical cryptographic evidence only: verifies Ed25519 signatures, hash links, and deterministic runtime guardrail receipts across present Quintet planes. Does not constitute legal certification or replace organizational governance audits.";

/**
 * Deterministically compiles a verified 5-Plane Quintet Verification Report into
 * an auditor-ready EU AI Act / EU CRA / SOC 2 Technical Evidence Pack.
 */
export async function buildQuintetCompliancePack(
  bundle: QuintetProofBundle,
  report: QuintetVerificationReport,
  opts: { generatedAt?: string } = {}
): Promise<QuintetComplianceEvidencePack> {
  const byPlane = new Map(report.planes.map((p) => [p.plane, p]));
  const controls: ComplianceControlAssessment[] = [];

  for (const rule of CONTROL_RULES) {
    const evidencedPlanes: QuintetPlaneName[] = [];
    const missingOrInvalidPlanes: QuintetPlaneName[] = [];
    const cryptographicDigests: Record<string, string> = {};

    for (const plane of rule.requiredPlanes) {
      const res = byPlane.get(plane);
      if (res && res.present && res.valid && res.linkedInDomClamp && res.payloadSha256) {
        evidencedPlanes.push(plane);
        cryptographicDigests[plane] = res.payloadSha256;
      } else {
        missingOrInvalidPlanes.push(plane);
      }
    }

    let status: ControlEvidenceStatus;
    if (!report.valid) {
      status = missingOrInvalidPlanes.length === 0 ? "PARTIAL" : "FAILED";
    } else if (missingOrInvalidPlanes.length === 0) {
      status = "EVIDENCED";
    } else if (evidencedPlanes.length > 0) {
      status = "PARTIAL";
    } else {
      status = "FAILED";
    }

    const rationale =
      status === "EVIDENCED"
        ? rule.rationaleWhenEvidenced
        : `Missing or failed cryptographic verification on plane(s): ${missingOrInvalidPlanes.join(", ") || "bundle integrity check"}.`;

    controls.push({
      controlId: rule.controlId,
      framework: rule.framework,
      title: rule.title,
      requiredPlanes: [...rule.requiredPlanes],
      evidencedPlanes,
      missingOrInvalidPlanes,
      status,
      cryptographicDigests,
      rationale,
    });
  }

  const generatedAt = opts.generatedAt ?? bundle.domclamp.payload.createdAt ?? new Date().toISOString();
  const evidencedControlsCount = controls.filter((c) => c.status === "EVIDENCED").length;

  const unsignedBody = {
    schemaVersion: "quintet.compliance_pack.v1" as const,
    generatedAt,
    bundleValid: report.valid,
    quintetRootSha256: report.quintetRootSha256,
    verifiedPlanesCount: report.verifiedPlanesCount,
    evidencedControlsCount,
    totalControlsCount: controls.length,
    controls,
    scopeDisclaimer: SCOPE_DISCLAIMER,
  };
  const packSha256 = await sha256Hex(new TextEncoder().encode(canonicalJson(unsignedBody)));

  return {
    ...unsignedBody,
    packSha256,
  };
}

/** Formats a Quintet Compliance Evidence Pack into clean, auditor-readable Markdown. */
export function formatQuintetComplianceMarkdown(pack: QuintetComplianceEvidencePack): string {
  const lines: string[] = [
    "# 5-Plane Autonomous Agent Safety Quintet — Compliance Evidence Pack",
    "",
    `- **Bundle Integrity:** ${pack.bundleValid ? "VERIFIED" : "FAILED (TAMPER OR MISSING PIN)"}`,
    `- **Verified Planes:** ${pack.verifiedPlanesCount}/5`,
    `- **Controls Evidenced:** ${pack.evidencedControlsCount}/${pack.totalControlsCount}`,
    `- **Quintet Merkle Root:** \`${pack.quintetRootSha256}\``,
    `- **Evidence Pack SHA-256:** \`${pack.packSha256}\``,
    `- **Generated At:** ${pack.generatedAt}`,
    "",
    "| Control | Framework | Status | Evidenced Planes | Missing / Failed |",
    "| :--- | :--- | :--- | :--- | :--- |",
  ];
  for (const c of pack.controls) {
    lines.push(
      `| \`${c.controlId}\` | ${c.framework} | **${c.status}** | ${c.evidencedPlanes.join(", ") || "—"} | ${c.missingOrInvalidPlanes.join(", ") || "—"} |`
    );
  }
  lines.push("", `> **Scope Note:** ${pack.scopeDisclaimer}`, "");
  return lines.join("\n");
}
