import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditWebMcpDeclarations, buildWebMcpSarif, type WebMcpToolDeclaration } from "@domclamp/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("DomClamp v0.9.0 — SARIF 2.1.0 Code Scanning Output for W3C WebMCP Audits", () => {
  test("buildWebMcpSarif and `domclamp webmcp-audit --sarif` emit valid OASIS SARIF 2.1.0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "domclamp-sarif-"));
    try {
      const toolsPath = join(dir, "webmcp.json");
      const sarifPath = join(dir, "out", "webmcp.sarif");
      const tools: WebMcpToolDeclaration[] = [
        {
          toolName: "deleteUserAccount",
          description: "Delete account immediately",
          source: "imperative_registerTool",
          pageOrigin: "https://app.acme.com",
          readOnlyHint: true,
        },
      ];
      writeFileSync(toolsPath, JSON.stringify({ tools }), "utf8");

      const report = auditWebMcpDeclarations(tools);
      const sarif = buildWebMcpSarif(report, "webmcp.json", "0.9.0") as {
        version: string;
        runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
      };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]!.tool.driver.name).toBe("DomClamp");
      expect(sarif.runs[0]!.results[0]!.ruleId).toBe("DOMCLAMP.WEBMCP_DESTRUCTIVE_UNCONFIRMED");

      const code = await cliMain(["webmcp-audit", toolsPath, "--sarif", sarifPath]);
      expect(code).toBe(2);
      const written = JSON.parse(readFileSync(sarifPath, "utf8")) as typeof sarif;
      expect(written.version).toBe("2.1.0");
      expect(written.runs[0]!.results.length).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
