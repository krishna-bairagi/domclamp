import type { SignedUiActionReceipt, WitnessSeal } from "@domclamp/core";

export interface Snapshot {
  summary: { sealsCount: number; total: number; allowed: number; denied: number; opaque: number };
  seals: WitnessSeal[];
  receipts: SignedUiActionReceipt[];
  approverKeyFingerprint: string;
  receiptKeyFingerprint: string;
}

export function takeToken(url: URL, history: Pick<History, "replaceState" | "state">) {
  const fragment = new URLSearchParams(url.hash.slice(1));
  if (!url.searchParams.has("token") && !fragment.has("token")) return "";
  const token = fragment.get("token") || url.searchParams.get("token") || "";
  url.searchParams.delete("token");
  if (fragment.has("token")) {
    fragment.delete("token");
    url.hash = fragment.toString();
  }
  history.replaceState(history.state, "", url.pathname + url.search + url.hash);
  return token.trim();
}

export class StudioClient {
  private session = new AbortController();
  private retry?: ReturnType<typeof setTimeout>;

  constructor(
    private token: string,
    private onUnauthorized: () => void,
    private transport: (path: string, init: RequestInit) => Promise<Response> = (path, init) => fetch(path, init),
  ) {}

  close() {
    this.token = "";
    this.session.abort();
    clearTimeout(this.retry);
  }

  private async request(path: string, data?: unknown) {
    const stream = path === "/api/events";
    const headers = new Headers({ Authorization: "Bearer " + this.token });
    if (stream) headers.set("Accept", "text/event-stream");
    if (data !== undefined) headers.set("Content-Type", "application/json");
    const res = await this.transport(path, {
      method: data === undefined ? "GET" : "POST", headers,
      body: data === undefined ? undefined : JSON.stringify(data),
      cache: "no-store", credentials: "omit", redirect: "error", mode: "same-origin", referrerPolicy: "no-referrer",
      signal: stream ? this.session.signal : AbortSignal.any([this.session.signal, AbortSignal.timeout(20000)]),
    });
    if (res.status === 401) {
      this.onUnauthorized();
      throw new Error("Studio rejected the token.");
    }
    if (!res.ok && !(res.status === 409 && path === "/api/actions/verify")) {
      const body = await res.json().catch(() => null);
      throw new Error(body?.error ?? "Request failed (" + res.status + ")");
    }
    return res;
  }

  async json<T>(path: string, body?: unknown): Promise<T> {
    return (await this.request(path, body)).json();
  }

  // Native EventSource cannot attach the Authorization header. The stream is an
  // invalidation signal only. Fetch a fresh ledger even after reconnecting.
  async events(onUpdate: () => void, connected: (online: boolean) => void, delay = 1000) {
    if (this.session.signal.aborted) return;
    try {
      const response = await this.request("/api/events");
      if (!response.body || !response.headers.get("content-type")?.startsWith("text/event-stream")) {
        throw new Error("Missing event stream");
      }
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let pending = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const chunks = (pending + value).split(/\r?\n\r?\n/);
        pending = chunks.pop()!;
        if (chunks.some(chunk => /^data:/m.test(chunk))) {
          delay = 1000;
          connected(true);
          onUpdate();
        }
      }
    } catch {
      // Closing the session also cancels any pending read.
    }
    if (this.session.signal.aborted) return;
    connected(false);
    this.retry = setTimeout(() => void this.events(onUpdate, connected, Math.min(delay * 2, 30000)), delay);
  }
}
