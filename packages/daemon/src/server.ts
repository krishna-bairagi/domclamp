import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, extname, resolve, sep } from "node:path";
import {
  auditDomVisibility,
  auditHtmlDocument,
  replayUiReceiptPolicy,
  runDomClampScenario,
  sealDomWitness,
  signWysiwysUiApproval,
  verifyClampAction,
  verifyQuintetProofBundle,
  verifyUiActionReceipt,
  verifyUiReceiptChain,
  type ActionKind,
  type ClipboardProvenance,
  type DomElementObservation,
  type DomTextNodeSnapshot,
  type QuintetProofBundle,
  type QuintetVerifyPins,
  type SignedUiActionReceipt,
  type SignedWysiwysUiApproval,
  type UiPolicyReplayOverrides,
} from "@domclamp/core";
import type { SqliteWitnessStore } from "./store.ts";

export interface StudioServerOptions {
  port?: number;
  host?: string;
  token?: string;
  staticDir?: string;
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

const VALID_ACTIONS = new Set<ActionKind>(["click", "submit", "type", "paste", "navigate", "upload"]);

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

function safeTokenEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

function isAllowedHost(hostHeader: string | null, expectedPort: number): boolean {
  if (!hostHeader) return false;
  const h = hostHeader.trim().toLowerCase();
  return (
    h === `127.0.0.1:${expectedPort}` ||
    h === `localhost:${expectedPort}` ||
    h === `[::1]:${expectedPort}` ||
    h === "127.0.0.1" ||
    h === "localhost"
  );
}

export class DomClampStudioServer {
  readonly token: string;
  private readonly staticDir: string | null;
  private server: ReturnType<typeof Bun.serve> | null = null;
  private sseClients = new Set<ReadableStreamDefaultController<Uint8Array>>();
  private boundPort = 0;

  constructor(
    private readonly store: SqliteWitnessStore,
    private readonly opts: StudioServerOptions = {}
  ) {
    this.token = opts.token ?? randomBytes(24).toString("hex");
    const root = basename(import.meta.dir) === "dist" ? ".." : "../../..";
    const ui = resolve(import.meta.dir, root, "apps/studio/public");
    const chosen = opts.staticDir ? resolve(opts.staticDir) : existsSync(resolve(ui, "main.js")) ? ui : null;
    this.staticDir = chosen && existsSync(chosen) ? realpathSync(chosen) : null;
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  broadcast(event: string, payload: unknown): void {
    const chunk = new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.enqueue(chunk);
      } catch {
        this.sseClients.delete(ctrl);
      }
    }
  }

  start(): { url: string; port: number; token: string } {
    const requestedPort = this.opts.port ?? 7671;
    const host = this.opts.host ?? "127.0.0.1";
    this.server = Bun.serve({
      hostname: host,
      port: requestedPort,
      fetch: async (req, server) => {
        const res = await this.fetch(req);
        if (res.headers.get("Content-Type") === "text/event-stream") server.timeout(req, 0);
        return res;
      },
    });
    this.boundPort = this.server.port ?? requestedPort;
    return { url: this.url, port: this.boundPort, token: this.token };
  }

  stop(): void {
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.close();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
    this.server?.stop(true);
    this.server = null;
  }

  private json(data: unknown, status = 200): Response {
    return new Response(JSON.stringify(data, null, 2), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...SECURITY_HEADERS },
    });
  }

  private isAuthorized(req: Request): boolean {
    const auth = req.headers.get("authorization");
    if (auth?.startsWith("Bearer ")) {
      return safeTokenEqual(auth.slice(7).trim(), this.token);
    }
    return false;
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);

    if (!isAllowedHost(req.headers.get("host"), this.boundPort || (this.opts.port ?? 7671))) {
      return this.json({ error: "Forbidden host header (DNS-rebinding protection)." }, 403);
    }

    if (!url.pathname.startsWith("/api/")) {
      const staticDir = this.staticDir;
      if (!staticDir) {
        return new Response("DomClamp Studio API running.", { status: 200, headers: SECURITY_HEADERS });
      }
      const reqPath = url.pathname === "/" ? "/index.html" : url.pathname;
      const candidate = resolve(staticDir, "." + reqPath);
      if (!candidate.startsWith(staticDir + sep) || !MIME[extname(candidate)] || !existsSync(candidate)) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      const realTarget = realpathSync(candidate);
      if (!realTarget.startsWith(staticDir + sep) || !statSync(realTarget).isFile()) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      return new Response(readFileSync(realTarget), {
        status: 200,
        headers: { "Content-Type": MIME[extname(realTarget)]!, "Cache-Control": "no-store", ...SECURITY_HEADERS },
      });
    }

    if (url.pathname === "/api/health" && req.method === "GET") {
      return this.json({ ok: true, service: "domclamp-studio", version: "0.2.0" });
    }

    if (!this.isAuthorized(req)) {
      return this.json({ error: "Unauthorized: valid Bearer token required." }, 401);
    }

    if (url.pathname === "/api/events" && req.method === "GET") {
      const clients = this.sseClients;
      let client: ReadableStreamDefaultController<Uint8Array>;
      const stream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          client = ctrl;
          clients.add(ctrl);
          ctrl.enqueue(new TextEncoder().encode(`event: connected\ndata: {"ok":true}\n\n`));
        },
        cancel() {
          clients.delete(client);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-store",
          Connection: "keep-alive",
          ...SECURITY_HEADERS,
        },
      });
    }

    try {
      if (url.pathname === "/api/ledger" && req.method === "GET") {
        const receiptKp = await this.store.getOrCreateReceiptKeyPair();
        const approverKp = await this.store.getOrCreateApproverKeyPair();
        return this.json({
          summary: this.store.summary(),
          seals: this.store.listSeals(50),
          receipts: this.store.listReceipts(100),
          receiptKeyFingerprint: receiptKp.fingerprint,
          approverKeyFingerprint: approverKp.fingerprint,
        });
      }

      if (url.pathname === "/api/seals" && req.method === "POST") {
        const body = (await req.json()) as { observation?: DomElementObservation; sealTtlMs?: number };
        if (!body.observation || typeof body.observation !== "object") {
          return this.json({ error: "Missing required 'observation' object." }, 400);
        }
        const seal = await sealDomWitness(body.observation, { sealTtlMs: body.sealTtlMs, sealedAtMs: Date.now() });
        this.store.saveSeal(seal);
        this.broadcast("seal_created", seal);
        return this.json({ seal }, 201);
      }

      const approveMatch = /^\/api\/seals\/([^/]+)\/approve$/.exec(url.pathname);
      if (approveMatch && req.method === "POST") {
        const sealId = decodeURIComponent(approveMatch[1]!);
        const seal = this.store.getSeal(sealId);
        if (!seal) return this.json({ error: "WitnessSeal not found." }, 404);
        const now = Date.now();
        if (now > seal.expiresAtMs) {
          return this.json({ error: "Cannot approve expired WitnessSeal." }, 409);
        }
        const body = (await req.json().catch(() => ({}))) as {
          actionKind?: ActionKind;
          formPayloadSha256?: string | null;
          sealSha256?: string;
        };
        if (body.sealSha256 && body.sealSha256 !== seal.sealSha256) {
          return this.json({ error: "WYSIWYS sealSha256 mismatch — seal changed since review." }, 409);
        }
        const actionKind: ActionKind = body.actionKind ?? "click";
        if (!VALID_ACTIONS.has(actionKind)) {
          return this.json({ error: `Invalid actionKind '${String(actionKind)}'.` }, 400);
        }
        const approverKp = await this.store.getOrCreateApproverKeyPair();
        const approval = await signWysiwysUiApproval(
          {
            schemaVersion: "domclamp.approval.v1",
            approvalId: `dcappr_${randomUUID().slice(0, 12)}`,
            sealId: seal.sealId,
            sealSha256: seal.sealSha256,
            origin: seal.origin,
            actionKind,
            canonicalVisibleLabel: seal.canonicalVisibleLabel,
            domPath: seal.domPath,
            formPayloadSha256: body.formPayloadSha256 ?? null,
            approver: "studio-operator",
            nonce: randomUUID(),
            maxUses: 1,
            issuedAt: new Date(now).toISOString(),
            expiresAt: new Date(now + 10 * 60_000).toISOString(),
            humanSummary: `Approve ${actionKind} on '${seal.canonicalVisibleLabel}' (${seal.origin}${seal.routePath}, rect=${seal.rect.x},${seal.rect.y},${seal.rect.width}x${seal.rect.height}, payload=${body.formPayloadSha256 ?? "none"})`,
          },
          approverKp
        );
        this.broadcast("approval_signed", { sealId });
        return this.json({ approval });
      }

      if (url.pathname === "/api/actions/verify" && req.method === "POST") {
        const body = (await req.json()) as {
          sealId?: string;
          actionKind?: ActionKind;
          liveObservation?: DomElementObservation;
          clipboard?: ClipboardProvenance | null;
          approvalToken?: SignedWysiwysUiApproval;
          formPayloadSha256?: string | null;
        };
        if (!body.sealId || !body.actionKind || !VALID_ACTIONS.has(body.actionKind) || !body.liveObservation || typeof body.liveObservation !== "object") {
          return this.json({ error: "Invalid request: valid sealId, actionKind, and liveObservation required." }, 400);
        }
        const seal = this.store.getSeal(body.sealId);
        if (!seal) return this.json({ error: "WitnessSeal not found." }, 404);
        const approverKp = await this.store.getOrCreateApproverKeyPair();
        const nowMs = Date.now();
        const evaluation = await verifyClampAction(seal, body.liveObservation, {
          actionKind: body.actionKind,
          clipboard: body.clipboard ?? null,
          approvalToken: body.approvalToken,
          formPayloadSha256: body.formPayloadSha256 ?? null,
          pinnedApproverFingerprint: approverKp.fingerprint,
          isNonceUsed: (n) => this.store.hasUsedApprovalNonce(n),
          nowMs,
          maxClockSkewMs: 10_000,
        });
        if (evaluation.allowed && body.approvalToken?.payload?.nonce) {
          if (!this.store.consumeApprovalNonce(body.approvalToken.payload.nonce)) {
            evaluation.allowed = false;
            evaluation.verdict = "WITNESSED_DENY";
            evaluation.reasons.push("APPROVAL_REPLAY_BLOCKED");
          }
        }
        const receipt = await this.store.appendActionReceipt({
          createdAt: new Date().toISOString(),
          documentTimeMs: body.liveObservation.observedAtMs,
          origin: body.liveObservation.origin,
          routePath: body.liveObservation.routePath,
          actionKind: body.actionKind,
          verdict: evaluation.verdict,
          reasons: evaluation.reasons,
          opaqueReasons: evaluation.opaqueReasons,
          sealId: seal.sealId,
          sealSha256: seal.sealSha256,
          nodeId: body.liveObservation.nodeId,
          canonicalVisibleLabel: body.liveObservation.visibleText,
          t0Rect: seal.rect,
          t1Rect: body.liveObservation.rect,
          iou: evaluation.iou,
          displacementPx: evaluation.displacementPx,
          hitTestPassed: evaluation.hitTestPassed,
          hitTestTotal: evaluation.hitTestTotal,
          domSubtreeSha256: body.liveObservation.domSubtreeSha256 ?? null,
          screenshotCropSha256: body.liveObservation.screenshotCropSha256 ?? null,
          quarantinedNodesHash: null,
        });
        this.broadcast("action_evaluated", { evaluation, receipt });
        return this.json({ evaluation, receipt }, evaluation.allowed ? 200 : 409);
      }

      if (url.pathname === "/api/sanitize" && req.method === "POST") {
        const body = (await req.json()) as { nodes?: DomTextNodeSnapshot[] };
        const report = await auditDomVisibility(body.nodes ?? []);
        return this.json({ report });
      }

      if (url.pathname === "/api/audit-html" && req.method === "POST") {
        const body = (await req.json()) as { html?: string };
        const findings = auditHtmlDocument(body.html ?? "");
        return this.json({ findings });
      }

      if (url.pathname === "/api/chaos/run" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { scenarioId?: string };
        const result = await runDomClampScenario(body.scenarioId ?? "toast-layout-shift");
        return this.json({ result });
      }

      if (url.pathname === "/api/receipts/verify" && req.method === "POST") {
        const body = (await req.json()) as { receipt: SignedUiActionReceipt };
        // Always pin to this Studio store's receipt key fingerprint (P2: prevents self-signed receipt forgery!)
        const kp = await this.store.getOrCreateReceiptKeyPair();
        const result = await verifyUiActionReceipt(body.receipt, {
          pinnedFingerprint: kp.fingerprint,
        });
        return this.json({ result });
      }

      if (url.pathname === "/api/receipts/chain/verify" && req.method === "POST") {
        const kp = await this.store.getOrCreateReceiptKeyPair();
        const result = await verifyUiReceiptChain(this.store.listReceiptChain(), { pinnedFingerprint: kp.fingerprint });
        return this.json({ result });
      }

      if (url.pathname === "/api/replay" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as UiPolicyReplayOverrides;
        const receipts = this.store.listReceiptChain();
        const report = replayUiReceiptPolicy(receipts, body);
        return this.json({ report });
      }

      if (url.pathname === "/api/quintet/verify" && req.method === "POST") {
        const body = (await req.json()) as { bundle?: QuintetProofBundle; pins?: QuintetVerifyPins };
        if (!body.bundle || !body.pins || !body.pins.domclampFingerprint) {
          return this.json({ error: "Missing required 'bundle' and pinned 'pins.domclampFingerprint' (fail-closed)." }, 400);
        }
        const report = await verifyQuintetProofBundle(body.bundle, body.pins);
        return this.json({ report }, report.valid ? 200 : 409);
      }

      return this.json({ error: "Not Found" }, 404);
    } catch (err) {
      return this.json({ error: (err as Error).message }, 500);
    }
  }
}
