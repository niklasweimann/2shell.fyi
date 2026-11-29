import { mkdtempSync, readFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSite, ROOT } from "../src/build/build.ts";
import type { AssetFetcher } from "../src/worker/handler.ts";

export const FIXTURES = join(ROOT, "test/fixtures/data");

/** Builds the fictional fixtures into a temp dir. */
export function buildFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "2shell-test-"));
  const outDir = join(dir, "dist");
  const result = buildSite({ dataDir: FIXTURES, outDir, routesFile: join(dir, "routes.json") });
  return { ...result, outDir };
}

/**
 * Mimics the Workers asset binding with html_handling "none": exact file match only,
 * no rewrites or redirects, 404 otherwise. ETag-based 304 is supported.
 */
export function fileAssets(outDir: string): AssetFetcher & { requested: string[] } {
  const requested: string[] = [];
  return {
    requested,
    async fetch(req: Request) {
      const path = decodeURIComponent(new URL(req.url).pathname);
      requested.push(path);
      const file = join(outDir, path);
      if (!file.startsWith(outDir) || !existsSync(file) || !statSync(file).isFile() || path.endsWith("/_headers")) {
        return new Response("not found", { status: 404 });
      }
      const body = readFileSync(file);
      const etag = `"${body.length}"`;
      if (req.headers.get("If-None-Match") === etag) return new Response(null, { status: 304, headers: { ETag: etag } });
      const type = path.endsWith(".html") ? "text/html; charset=utf-8" : "application/octet-stream";
      return new Response(req.method === "HEAD" ? null : body, { headers: { "Content-Type": type, ETag: etag } });
    },
  };
}
