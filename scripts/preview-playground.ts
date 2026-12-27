import config from "../vercel.json";

export function previewPlayground(port = 4173) {
  const headers = Object.fromEntries(config.headers[0].headers.map(({ key, value }) => [key, value]));
  const files = new Set(["/index.html", "/main.js", "/main.css", "/styles.css", "/mark.svg"]);
  return Bun.serve({
    hostname: "127.0.0.1", port,
    fetch(req) {
      const { pathname } = new URL(req.url);
      const path = pathname === "/" ? "/index.html" : pathname;
      if (!files.has(path)) return new Response("Not found", { status: 404, headers });
      return new Response(Bun.file(import.meta.dir + "/../apps/playground/public" + path), { headers });
    },
  });
}

if (import.meta.main) console.log("Playground at " + previewPlayground().url);
