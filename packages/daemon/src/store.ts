import { Database } from "bun:sqlite";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  generateEd25519KeyPair,
  sha256Hex,
  signUiActionReceipt,
  type Ed25519KeyPairHex,
  type SignedUiActionReceipt,
  type UiActionReceiptPayload,
  type WitnessSeal,
} from "@domclamp/core";

export function getDomClampHomeDir(): string {
  return process.env.DOMCLAMP_HOME ? resolve(process.env.DOMCLAMP_HOME) : join(homedir(), ".domclamp");
}

export async function getProjectStateDir(projectDir: string): Promise<{ stateDir: string; projectHash: string }> {
  const resolved = resolve(projectDir);
  const canonical = existsSync(resolved) ? realpathSync(resolved) : resolved;
  const fullHash = await sha256Hex(canonical);
  const projectHash = fullHash.slice(0, 16);
  const stateDir = join(getDomClampHomeDir(), "projects", projectHash);
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(stateDir, 0o700);
  } catch {
    // ignore
  }
  return { stateDir, projectHash };
}

/**
 * Isolated External SQLite WAL Witness & Action Receipt Ledger (`~/.domclamp/projects/<hash>/state.db`).
 * Enforces cross-process busy retry, fork-free UNIQUE(prev_receipt_hash) monotonic receipt chaining,
 * atomic single-use WYSIWYS approval nonces, and separate 0600 receipt + approver Ed25519 keys!
 */
export class SqliteWitnessStore {
  readonly db: Database;
  readonly stateDir: string;
  readonly projectHash: string;
  readonly dbPath: string;
  readonly keyPath: string;
  readonly approverKeyPath: string;
  readonly operatorTokenPath: string;

  private constructor(stateDir: string, projectHash: string) {
    this.stateDir = stateDir;
    this.projectHash = projectHash;
    this.dbPath = join(stateDir, "state.db");
    this.keyPath = join(stateDir, "ed25519.key.json");
    this.approverKeyPath = join(stateDir, "approver.key.json");
    this.operatorTokenPath = join(stateDir, "operator.token");
    this.db = new Database(this.dbPath, { create: true });
    try {
      chmodSync(this.dbPath, 0o600);
    } catch {
      // ignore
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.execWithBusyRetry(() => {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA synchronous = FULL;");
      this.initSchema();
    });
  }

  static async open(projectDir: string): Promise<SqliteWitnessStore> {
    const { stateDir, projectHash } = await getProjectStateDir(projectDir);
    return new SqliteWitnessStore(stateDir, projectHash);
  }

  private execWithBusyRetry(fn: () => void, maxAttempts = 12): void {
    for (let i = 0; i < maxAttempts; i++) {
      try {
        fn();
        return;
      } catch (err) {
        const msg = String((err as Error).message ?? "");
        const code = (err as { code?: string }).code ?? "";
        if ((code === "SQLITE_BUSY" || msg.includes("database is locked")) && i + 1 < maxAttempts) {
          Bun.sleepSync(15 + i * 10);
          continue;
        }
        throw err;
      }
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS seals (
        seal_id TEXT PRIMARY KEY,
        origin TEXT NOT NULL,
        node_id TEXT NOT NULL,
        sealed_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        seal_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS used_approval_nonces (
        nonce TEXT PRIMARY KEY,
        used_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS receipts (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        receipt_id TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        verdict TEXT NOT NULL,
        origin TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        prev_receipt_hash TEXT NOT NULL UNIQUE,
        receipt_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_seals_time ON seals(sealed_at_ms DESC);
      CREATE INDEX IF NOT EXISTS idx_receipts_verdict ON receipts(verdict);
    `);
  }

  /** Insert-only WitnessSeal persistence (P0-3: prevents silent seal overwrite race!). */
  saveSeal(seal: WitnessSeal): void {
    const res = this.db
      .prepare(
        `INSERT INTO seals (seal_id, origin, node_id, sealed_at_ms, expires_at_ms, seal_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(seal_id) DO NOTHING`
      )
      .run(seal.sealId, seal.origin, seal.nodeId, seal.sealedAtMs, seal.expiresAtMs, JSON.stringify(seal));
    if (res.changes !== 1) {
      throw new Error(`SEAL_IMMUTABLE_CONFLICT: Seal '${seal.sealId}' already exists and cannot be overwritten.`);
    }
  }

  getSeal(sealId: string): WitnessSeal | null {
    const row = this.db.query("SELECT seal_json FROM seals WHERE seal_id = ?").get(sealId) as { seal_json: string } | null;
    return row ? (JSON.parse(row.seal_json) as WitnessSeal) : null;
  }

  listSeals(limit = 100): WitnessSeal[] {
    const rows = this.db
      .query("SELECT seal_json FROM seals ORDER BY sealed_at_ms DESC LIMIT ?")
      .all(limit) as Array<{ seal_json: string }>;
    return rows.map((r) => JSON.parse(r.seal_json) as WitnessSeal);
  }

  hasUsedApprovalNonce(nonce: string): boolean {
    return this.db.query("SELECT nonce FROM used_approval_nonces WHERE nonce = ?").get(nonce) !== null;
  }

  consumeApprovalNonce(nonce: string): boolean {
    const res = this.db
      .prepare("INSERT INTO used_approval_nonces (nonce, used_at) VALUES (?, ?) ON CONFLICT(nonce) DO NOTHING")
      .run(nonce, new Date().toISOString());
    return res.changes === 1;
  }

  private async getOrCreateKeyFile(filePath: string): Promise<Ed25519KeyPairHex> {
    if (existsSync(filePath)) {
      const mode = statSync(filePath).mode & 0o777;
      if ((mode & 0o077) !== 0) {
        throw new Error(`KEY_PERMISSION_UNSAFE: Key file ${filePath} has mode 0${mode.toString(8)} (must be 0600).`);
      }
      const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Ed25519KeyPairHex;
      if (!parsed.publicKeyHex || !parsed.privateKeyPkcs8Hex || !parsed.fingerprint) {
        throw new Error(`KEY_FILE_CORRUPT: Invalid keypair in ${filePath}.`);
      }
      // Verify stored fingerprint matches publicKeyHex (P1-13!)
      const pubBytes = Buffer.from(parsed.publicKeyHex, "hex");
      const computedFp = await sha256Hex(pubBytes);
      if (computedFp !== parsed.fingerprint) {
        throw new Error(`KEY_FINGERPRINT_TAMPERED: Stored fingerprint in ${filePath} does not match public key.`);
      }
      return parsed;
    }
    const kp = await generateEd25519KeyPair();
    try {
      writeFileSync(filePath, JSON.stringify(kp, null, 2), { mode: 0o600, flag: "wx" });
      chmodSync(filePath, 0o600);
      return kp;
    } catch {
      return JSON.parse(readFileSync(filePath, "utf8")) as Ed25519KeyPairHex;
    }
  }

  async getOrCreateReceiptKeyPair(): Promise<Ed25519KeyPairHex> {
    return this.getOrCreateKeyFile(this.keyPath);
  }

  async getOrCreateApproverKeyPair(): Promise<Ed25519KeyPairHex> {
    return this.getOrCreateKeyFile(this.approverKeyPath);
  }

  getOrCreateOperatorToken(): string {
    if (existsSync(this.operatorTokenPath)) {
      const existing = readFileSync(this.operatorTokenPath, "utf8").trim();
      if (existing.length >= 32) return existing;
    }
    const tok = randomBytes(24).toString("hex");
    try {
      writeFileSync(this.operatorTokenPath, tok + "\n", { mode: 0o600, flag: "wx" });
      chmodSync(this.operatorTokenPath, 0o600);
      return tok;
    } catch {
      return readFileSync(this.operatorTokenPath, "utf8").trim();
    }
  }

  verifyOperatorToken(candidate: string | undefined): boolean {
    if (!candidate) return false;
    const expected = this.getOrCreateOperatorToken();
    const a = Buffer.from(candidate.trim());
    const b = Buffer.from(expected);
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  private getChainHead(): { seq: number; hash: string } {
    const row = this.db
      .query("SELECT seq, payload_sha256 FROM receipts ORDER BY seq DESC LIMIT 1")
      .get() as { seq: number; payload_sha256: string } | null;
    return row ? { seq: row.seq, hash: row.payload_sha256 } : { seq: 0, hash: "GENESIS" };
  }

  /** Appends a fork-free hash-chained Ed25519 Action Receipt (signed for BOTH allowed & blocked actions!). */
  async appendActionReceipt(
    partial: Omit<UiActionReceiptPayload, "schemaVersion" | "receiptId" | "seq" | "projectHash" | "prevReceiptHash"> & {
      receiptId?: string;
    }
  ): Promise<SignedUiActionReceipt> {
    const kp = await this.getOrCreateReceiptKeyPair();
    const receiptId = partial.receiptId ?? `dcrcpt_${randomUUID().slice(0, 12)}`;

    for (let attempt = 0; attempt < 16; attempt++) {
      const head = this.getChainHead();
      const nextSeq = head.seq + 1;
      const payload: UiActionReceiptPayload = {
        ...partial,
        schemaVersion: "domclamp.receipt.v1",
        receiptId,
        seq: nextSeq,
        projectHash: this.projectHash,
        prevReceiptHash: head.hash,
      };
      const signed = await signUiActionReceipt(payload, kp);

      try {
        this.db.exec("BEGIN IMMEDIATE;");
        const liveHead = this.getChainHead();
        if (liveHead.hash !== head.hash || liveHead.seq !== head.seq) {
          this.db.exec("ROLLBACK;");
          continue;
        }
        this.db
          .prepare(
            `INSERT INTO receipts (seq, receipt_id, created_at, verdict, origin, payload_sha256, prev_receipt_hash, receipt_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            nextSeq,
            signed.payload.receiptId,
            signed.payload.createdAt,
            signed.payload.verdict,
            signed.payload.origin,
            signed.payloadSha256,
            signed.payload.prevReceiptHash,
            JSON.stringify(signed)
          );
        this.db.exec("COMMIT;");
        return signed;
      } catch (err) {
        if (this.db.inTransaction) this.db.exec("ROLLBACK;");
        if (String((err as Error).message).includes("UNIQUE")) continue;
        throw err;
      }
    }
    throw new Error("RECEIPT_CHAIN_CONTENTION: Failed to append receipt without forking.");
  }

  listReceipts(limit = 100): SignedUiActionReceipt[] {
    const rows = this.db
      .query("SELECT receipt_json FROM receipts ORDER BY seq DESC LIMIT ?")
      .all(limit) as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedUiActionReceipt);
  }

  listReceiptChain(): SignedUiActionReceipt[] {
    const rows = this.db
      .query("SELECT receipt_json FROM receipts ORDER BY seq ASC")
      .all() as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedUiActionReceipt);
  }

  getReceipt(receiptId: string): SignedUiActionReceipt | null {
    const row = this.db
      .query("SELECT receipt_json FROM receipts WHERE receipt_id = ?")
      .get(receiptId) as { receipt_json: string } | null;
    return row ? (JSON.parse(row.receipt_json) as SignedUiActionReceipt) : null;
  }

  summary() {
    const counts = this.db
      .query(
        `SELECT COUNT(*) AS total,
                COUNT(*) FILTER (WHERE verdict = 'WITNESSED_ALLOW') AS allowed,
                COUNT(*) FILTER (WHERE verdict = 'WITNESSED_DENY') AS denied,
                COUNT(*) FILTER (WHERE verdict = 'OPAQUE_SURFACE_BLOCKED') AS opaque
         FROM receipts`
      )
      .get() as { total: number; allowed: number; denied: number; opaque: number };
    const sealsCount = (this.db.query("SELECT COUNT(*) AS n FROM seals").get() as { n: number }).n;
    return { ...counts, sealsCount };
  }

  close(): void {
    this.db.close();
  }
}
