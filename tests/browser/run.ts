import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { DomClampStudioServer, SqliteWitnessStore } from "@domclamp/daemon";
import { previewPlayground } from "../../scripts/preview-playground";

const home = mkdtempSync(join(tmpdir(), "domclamp-browser-"));
process.env.DOMCLAMP_HOME = home;
const store = await SqliteWitnessStore.open(home);
const studio = new DomClampStudioServer(store, { port: 0 });
let playground: ReturnType<typeof previewPlayground> | undefined;
try {
  playground = previewPlayground(0);
  const { url, token } = studio.start();
  const suite = Bun.spawn(["node", join(import.meta.dir, "smoke.mjs")], {
    env: { ...process.env, PLAYGROUND: playground.url.href, STUDIO: url, TEST_TOKEN: token },
    stdout: "inherit", stderr: "inherit",
  });
  const smokeCode = await suite.exited;
  if (smokeCode !== 0) {
    process.exitCode = smokeCode;
  } else {
    const adapter = Bun.spawn(["bun", "run", join(import.meta.dir, "adapter_e2e.ts")], {
      env: process.env,
      stdout: "inherit", stderr: "inherit",
    });
    process.exitCode = await adapter.exited;
  }
} finally {
  studio.stop();
  playground?.stop(true);
  store.close();
  rmSync(home, { recursive: true, force: true });
}
