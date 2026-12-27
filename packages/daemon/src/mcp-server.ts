import {
  auditDomVisibility,
  sealDomWitness,
  verifyClampAction,
  verifyUiReceiptChain,
  type ActionKind,
  type ClipboardProvenance,
  type DomElementObservation,
  type DomTextNodeSnapshot,
  type SignedWysiwysUiApproval,
} from "@domclamp/core";
import type { SqliteWitnessStore } from "./store.ts";

export interface McpRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const MAX_LINE_BYTES = 4 * 1024 * 1024;
const VALID_ACTIONS = new Set<ActionKind>(["click", "submit", "type", "paste", "navigate", "upload"]);

const TOOLS = [
  {
    name: "dom_seal_witness",
    description:
      "Mint a deterministic RFC 8785 WitnessSeal binding the observed browser DOM target (origin, frameId, docGeneration, nodeId, label, rect, contextAnchors) at T0 before action dispatch.",
    inputSchema: {
      type: "object",
      properties: { observation: { type: "object" }, seal_ttl_ms: { type: "number" } },
      required: ["observation"],
      additionalProperties: false,
    },
  },
  {
    name: "dom_verify_action",
    description:
      "Verify T1 live DOM observation against a T0 WitnessSeal (IoU kinematics, 2-frame stability, 5-point elementsFromPoint hit-test, opaque fail-closed, origin/clipboard fence, WYSIWYS approval) and append a signed Ed25519 Action Receipt.",
    inputSchema: {
      type: "object",
      properties: {
        seal_id: { type: "string" },
        action_kind: { type: "string" },
        live_observation: { type: "object" },
        clipboard: { type: "object" },
        approval_token: { type: "object" },
        form_payload_sha256: { type: "string" },
      },
      required: ["seal_id", "action_kind", "live_observation"],
      additionalProperties: false,
    },
  },
  {
    name: "dom_sanitize_snapshot",
    description:
      "Run DomClamp's Porter-Duff WCAG 2.x Visibility & AXTree Divergence Firewall over DOM text nodes, quarantining hidden-channel prompt injections before passing page text to an agent.",
    inputSchema: {
      type: "object",
      properties: { nodes: { type: "array" } },
      required: ["nodes"],
      additionalProperties: false,
    },
  },
  {
    name: "dom_ledger_status",
    description: "Inspect witness seals, allowed/denied/opaque verdict totals, and recent hash-chained Ed25519 Action Receipts.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "dom_verify_receipt_chain",
    description: "Verify the entire SQLite WAL Ed25519 Action Receipt hash chain offline against the pinned receipt key.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

function nonEmptyStr(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

/** Production JSON-RPC 2.0 Playwright-MCP / Browser-Agent Airlock Server (fail-closed, rejects batches & id-less writes). */
export class DomClampMcpHandler {
  constructor(private readonly store: SqliteWitnessStore) {}

  async handleRawJson(line: string): Promise<McpResponse | null> {
    if (line.length > MAX_LINE_BYTES) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "JSON-RPC line exceeds 4 MiB limit." } };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON-RPC payload (fail-closed)." } };
    }
    if (Array.isArray(parsed)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC batch requests are rejected by DomClamp MCP airlock." },
      };
    }
    if (!isPlainObject(parsed)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request object." } };
    }
    const req = parsed as unknown as McpRequest;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return { jsonrpc: "2.0", id: req.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 envelope." } };
    }
    if (req.id === undefined && req.method.startsWith("notifications/")) {
      return null;
    }
    if (req.id === undefined) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: `Method '${req.method}' requires a JSON-RPC id.` } };
    }

    const id = req.id;
    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "domclamp-mcp-airlock", version: "0.1.0" },
        },
      };
    }
    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    }
    if (req.method === "tools/call") {
      if (!isPlainObject(req.params) || !nonEmptyStr(req.params.name)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call requires non-empty 'name'." } };
      }
      const args = req.params.arguments === undefined ? {} : req.params.arguments;
      if (!isPlainObject(args)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "'arguments' must be an object." } };
      }
      return this.callTool(id, req.params.name, args);
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
  }

  private async callTool(id: string | number | null, name: string, args: Record<string, unknown>): Promise<McpResponse> {
    const invalid = (msg: string): McpResponse => ({ jsonrpc: "2.0", id, error: { code: -32602, message: msg } });
    const reply = (payload: unknown, isError = false): McpResponse => ({
      jsonrpc: "2.0",
      id,
      result: { isError, content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] },
    });

    try {
      if (name === "dom_seal_witness") {
        if (!isPlainObject(args.observation)) return invalid("dom_seal_witness requires object 'observation'.");
        const seal = await sealDomWitness(args.observation as unknown as DomElementObservation, {
          sealTtlMs: args.seal_ttl_ms !== undefined ? (args.seal_ttl_ms as number) : undefined,
          sealedAtMs: Date.now(),
        });
        this.store.saveSeal(seal);
        return reply({ seal });
      }

      if (name === "dom_verify_action") {
        if (!nonEmptyStr(args.seal_id) || !nonEmptyStr(args.action_kind) || !isPlainObject(args.live_observation)) {
          return invalid("dom_verify_action requires 'seal_id', 'action_kind', and 'live_observation'.");
        }
        if (!VALID_ACTIONS.has(args.action_kind as ActionKind)) {
          return invalid(`Unsupported action_kind '${args.action_kind}'.`);
        }
        const seal = this.store.getSeal(args.seal_id);
        if (!seal) return reply({ error: `WitnessSeal '${args.seal_id}' not found.` }, true);

        const approverKp = await this.store.getOrCreateApproverKeyPair();
        const approvalToken = isPlainObject(args.approval_token)
          ? (args.approval_token as unknown as SignedWysiwysUiApproval)
          : undefined;
        const live = args.live_observation as unknown as DomElementObservation;

        const nowMs = Date.now();
        const evaluation = await verifyClampAction(seal, live, {
          actionKind: args.action_kind as ActionKind,
          clipboard: isPlainObject(args.clipboard) ? (args.clipboard as unknown as ClipboardProvenance) : null,
          approvalToken,
          formPayloadSha256: nonEmptyStr(args.form_payload_sha256) ? args.form_payload_sha256 : null,
          pinnedApproverFingerprint: approverKp.fingerprint,
          isNonceUsed: (n) => this.store.hasUsedApprovalNonce(n),
          nowMs,
          maxClockSkewMs: 10_000,
        });

        // Atomically consume single-use approval nonce on allowed action
        if (evaluation.allowed && approvalToken) {
          if (!this.store.consumeApprovalNonce(approvalToken.payload.nonce)) {
            evaluation.allowed = false;
            evaluation.verdict = "WITNESSED_DENY";
            evaluation.reasons.push("APPROVAL_REPLAY_BLOCKED");
            evaluation.message = "APPROVAL_REPLAY_BLOCKED: Concurrent approval nonce reuse.";
          }
        }

        // Invariant #5: Sign & persist receipt for BOTH allowed AND blocked actions!
        const receipt = await this.store.appendActionReceipt({
          createdAt: new Date().toISOString(),
          documentTimeMs: live.observedAtMs,
          origin: live.origin,
          routePath: live.routePath,
          actionKind: args.action_kind as ActionKind,
          verdict: evaluation.verdict,
          reasons: evaluation.reasons,
          opaqueReasons: evaluation.opaqueReasons,
          sealId: seal.sealId,
          sealSha256: seal.sealSha256,
          nodeId: live.nodeId,
          canonicalVisibleLabel: live.visibleText,
          t0Rect: seal.rect,
          t1Rect: live.rect,
          iou: evaluation.iou,
          displacementPx: evaluation.displacementPx,
          hitTestPassed: evaluation.hitTestPassed,
          hitTestTotal: evaluation.hitTestTotal,
          domSubtreeSha256: live.domSubtreeSha256 ?? null,
          screenshotCropSha256: live.screenshotCropSha256 ?? null,
          quarantinedNodesHash: null,
        });

        return reply({ evaluation, receipt }, !evaluation.allowed);
      }

      if (name === "dom_sanitize_snapshot") {
        if (!Array.isArray(args.nodes)) return invalid("dom_sanitize_snapshot requires array 'nodes'.");
        const report = await auditDomVisibility(args.nodes as DomTextNodeSnapshot[]);
        return reply({ report });
      }

      if (name === "dom_ledger_status") {
        return reply({
          summary: this.store.summary(),
          recentSeals: this.store.listSeals(20),
          recentReceipts: this.store.listReceipts(20),
        });
      }

      if (name === "dom_verify_receipt_chain") {
        const kp = await this.store.getOrCreateReceiptKeyPair();
        const result = await verifyUiReceiptChain(this.store.listReceiptChain(), { pinnedFingerprint: kp.fingerprint });
        return reply({ result }, !result.valid);
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    } catch (err) {
      return reply({ error: (err as Error).message }, true);
    }
  }
}

export async function runMcpStdioServer(store: SqliteWitnessStore): Promise<void> {
  const handler = new DomClampMcpHandler(store);
  const decoder = new TextDecoder();
  let buffer = "";
  const reader = Bun.stdin.stream().getReader();

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    buffer += decoder.decode(value, { stream: true });
    if (buffer.length > MAX_LINE_BYTES) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "MCP input line exceeded 4 MiB." } }) + "\n"
      );
      buffer = "";
      continue;
    }
    let nl: number;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      const resp = await handler.handleRawJson(line);
      if (resp) process.stdout.write(JSON.stringify(resp) + "\n");
    }
  }
  const tail = buffer.trim();
  if (tail) {
    const resp = await handler.handleRawJson(tail);
    if (resp) process.stdout.write(JSON.stringify(resp) + "\n");
  }
}
