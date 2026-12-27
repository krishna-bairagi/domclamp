import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DomClampStudioServer, SqliteWitnessStore } from "@domclamp/daemon";
import { computeInsetFivePoints, type SignedUiActionReceipt, type SignedWysiwysUiApproval, type WitnessSeal } from "@domclamp/core";
import { StudioClient, takeToken, type Snapshot } from "../../apps/studio/src/client";

test("Studio consumes both token locations once, preserving unrelated URL state", () => {
  for (const [suffix, expected] of [
    ["?token=abc&mode=local#seals", "/?mode=local#seals"],
    ["?mode=local#token=abc&tab=seals", "/?mode=local#tab=seals"],
    ["?token=old#token=abc", "/"],
  ]) {
    const url = new URL("http://127.0.0.1:7671/" + suffix);
    const history = {
      state: { id: 123 },
      replaceState(state: unknown, _title: string, next?: string | URL | null) {
        expect(state).toEqual({ id: 123 });
        expect(next).toBe(expected);
      },
    };
    expect(takeToken(url, history)).toBe("abc");
    expect(takeToken(url, history)).toBe("");
  }
});

test("Studio client sends Bearer headers including on SSE, signs, handles 409s and checks the ledger", async () => {
  const dir = mkdtempSync(join(tmpdir(), "domclamp-ui-"));
  const old = process.env.DOMCLAMP_HOME;
  process.env.DOMCLAMP_HOME = dir;
  const store = await SqliteWitnessStore.open(dir);
  if (old === undefined) delete process.env.DOMCLAMP_HOME;
  else process.env.DOMCLAMP_HOME = old;
  const server = new DomClampStudioServer(store);
  const host = "127.0.0.1:7671";
  const paths = new Set<string>();
  // Route the client's actual requests through the daemon without opening a port.
  const client = new StudioClient(server.token, () => { throw new Error("Unauthorized"); }, (path, init) => {
    const headers = new Headers(init.headers);
    headers.set("Host", host);
    expect(path).not.toContain("?");
    expect(path).not.toContain(server.token);
    expect(headers.get("Authorization")).toBe("Bearer " + server.token);
    expect(init.redirect).toBe("error");
    paths.add(path);
    return server.fetch(new Request("http://" + host + path, { ...init, headers }));
  });
  try {
    let updates = 0;
    const online = Promise.withResolvers<void>();
    const stream = client.events(() => updates++, ok => { if (ok) online.resolve(); });
    await online.promise;
    const rect = { x: 10, y: 20, width: 140, height: 36 };
    const observation = {
      origin: "http://" + host, routePath: "/", frameId: "main", docGeneration: 1, nodeId: "wire",
      tagName: "button", role: "button", visibleText: "Approve wire", accessibleName: "Approve wire",
      domPath: "button#wire", rect, viewport: { width: 800, height: 600 }, recentFrameRects: [rect, rect],
      hitTestSamples: computeInsetFivePoints(rect).map(point => ({
        point, topElementId: "wire", matchesTargetOrDescendant: true,
      })),
      observedAtMs: Date.now(),
    };
    const { seal } = await client.json<{seal: WitnessSeal}>("/api/seals", { observation });
    const { approval } = await client.json<{approval: SignedWysiwysUiApproval}>("/api/seals/" + seal.sealId + "/approve", {actionKind: "click"});
    const verifyAction = () => client.json<{receipt: SignedUiActionReceipt}>("/api/actions/verify", {
      sealId: seal.sealId, actionKind: "click", approvalToken: approval,
      liveObservation: { ...observation, observedAtMs: Date.now() },
    });
    expect((await verifyAction()).receipt.payload.verdict).toBe("WITNESSED_ALLOW");
    const { receipt } = await verifyAction();
    expect(receipt.payload.reasons).toContain("APPROVAL_REPLAY_BLOCKED");
    const snapshot = await client.json<Snapshot>("/api/ledger");
    expect(snapshot.summary).toEqual({ sealsCount: 1, total: 2, allowed: 1, denied: 1, opaque: 0 });
    expect(snapshot.receipts[0].payloadSha256).toBe(receipt.payloadSha256);
    type Check = { result: { valid: boolean } };
    expect((await client.json<Check>("/api/receipts/verify", { receipt })).result.valid).toBe(true);
    expect((await client.json<Check>("/api/receipts/chain/verify", {})).result.valid).toBe(true);
    const scenario = await client.json<{result: {scenarioId: string}}>("/api/chaos/run", {scenarioId: "transparent-clickjack"});
    expect(scenario.result.scenarioId).toBe("transparent-clickjack");
    const { findings } = await client.json<{findings: unknown[]}>("/api/audit-html", {html: '<p style="opacity:0">hidden text</p>'});
    expect(findings).toHaveLength(1);
    expect(paths.size).toBe(9);
    expect(updates).toBeGreaterThan(1);
    client.close();
    server.stop();
    await stream;
  } finally {
    client.close();
    server.stop();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
