import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadDataset, nameSlug, vulnNames } from "../lib/load.ts";
import type { RouteTable } from "../worker/router.ts";
import { apexUrl, hostUrl, renderApexIndex, renderNotFound, renderSoftwareIndex, renderVulnDetail, type SiteContext } from "./templates.ts";
import { SITE } from "../../site.config.ts";
import { renderSkill } from "./skill.ts";
import { renderApexSitemap, renderHostSitemap, renderRobots } from "./sitemap.ts";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");

/** Workers Free plan: 20,000 asset files per version, 25 MiB per file. */
export const MAX_ASSET_FILES = 20_000;
export const MAX_ASSET_BYTES = 25 * 1024 * 1024;

export interface BuildOptions {
  dataDir: string;
  outDir: string;
  /** Where the route table for the worker is written. */
  routesFile: string;
  site?: Pick<SiteContext, "baseDomain" | "name" | "tagline" | "repoUrl" | "imprintUrl" | "privacyUrl">;
  /** Local preview: serve on http://localhost:<port> and http://<slug>.localhost:<port>. */
  dev?: { port: string };
}

export interface BuildResult {
  routes: RouteTable;
  files: number;
}

function write(path: string, content: string | Buffer) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
    d.isDirectory() ? walk(join(dir, d.name)) : [join(dir, d.name)],
  );
}

export function buildSite(opts: BuildOptions): BuildResult {
  const data = loadDataset(opts.dataDir);
  const base = opts.site ?? SITE;
  const site = opts.dev ? { ...base, baseDomain: "localhost" } : base;

  rmSync(opts.outDir, { recursive: true, force: true });
  mkdirSync(opts.outDir, { recursive: true });

  // Shared assets. The stylesheet is fingerprinted so it can be cached forever.
  const css = readFileSync(join(ROOT, "assets/style.css"));
  const cssName = `style.${createHash("sha256").update(css).digest("hex").slice(0, 12)}.css`;
  write(join(opts.outDir, "assets", cssName), css);
  const js = readFileSync(join(ROOT, "assets/copy.js"));
  const jsName = `copy.${createHash("sha256").update(js).digest("hex").slice(0, 12)}.js`;
  write(join(opts.outDir, "assets", jsName), js);
  for (const f of ["favicon.svg", "favicon.ico", "favicon-48.png"]) write(join(opts.outDir, "assets", f), readFileSync(join(ROOT, "assets", f)));
  // _headers only applies to responses served without the worker (here: /assets/*).
  write(
    join(opts.outDir, "_headers"),
    `/assets/*\n  X-Content-Type-Options: nosniff\n  Strict-Transport-Security: max-age=31536000; includeSubDomains\n  Cross-Origin-Resource-Policy: same-site\n` +
      // The local preview rebuilds while the server runs: never let the browser cache a half-written asset.
      (opts.dev
        ? `  Cache-Control: no-store\n`
        : `\n/assets/style.*\n  Cache-Control: public, max-age=31536000, immutable\n\n/assets/copy.*\n  Cache-Control: public, max-age=31536000, immutable\n`),
  );

  const ctx: SiteContext = {
    ...site,
    scheme: opts.dev ? "http" : "https",
    port: opts.dev?.port,
    cssPath: `/assets/${cssName}`,
    jsPath: `/assets/${jsName}`,
    software: data.software,
  };

  write(join(opts.outDir, "_apex/index.html"), renderApexIndex(ctx, data.vulns));
  write(join(opts.outDir, "_apex/404.html"), renderNotFound(ctx));
  write(join(opts.outDir, "_apex/skill.md"), renderSkill(ctx, [...data.software.values()], data.vulns));
  write(join(opts.outDir, "_apex/sitemap.xml"), renderApexSitemap(ctx, [...data.software.values()], data.vulns));
  write(join(opts.outDir, "_apex/robots.txt"), renderRobots(apexUrl(ctx, "/sitemap.xml")));

  for (const sw of data.software.values()) {
    const vs = data.vulns.filter((v) => v.software.includes(sw.slug));
    const dir = join(opts.outDir, "_hosts", sw.slug);
    write(join(dir, "index.html"), renderSoftwareIndex(ctx, sw, vs));
    write(join(dir, "sitemap.xml"), renderHostSitemap(ctx, sw, data.vulns));
    write(join(dir, "robots.txt"), renderRobots(hostUrl(ctx, sw.slug, "/sitemap.xml")));
    for (const v of vs) write(join(dir, `${v.id}.html`), renderVulnDetail(ctx, v, sw.slug));
  }

  const routes: RouteTable = {
    baseDomain: site.baseDomain,
    hosts: [...data.software.keys()].sort(),
    aliases: Object.fromEntries(
      [...data.software.values()].flatMap((s) => s.aliases.map((a) => [a, s.slug] as const)).sort(),
    ),
    names: Object.fromEntries(
      data.vulns
        .flatMap((v) =>
          vulnNames(v)
            .map(nameSlug)
            .map((n) => [n, { id: v.id, hosts: v.software }] as const),
        )
        .sort((a, b) => a[0].localeCompare(b[0])),
    ),
  };
  write(opts.routesFile, JSON.stringify(routes, null, 2) + "\n");

  // Free-plan limits (the _headers file is not uploaded as an asset).
  const files = walk(opts.outDir).filter((f) => !f.endsWith("_headers"));
  if (files.length > MAX_ASSET_FILES) {
    throw new Error(`Build produced ${files.length} files, above the Workers limit of ${MAX_ASSET_FILES}`);
  }
  for (const f of files) {
    if (statSync(f).size > MAX_ASSET_BYTES) throw new Error(`${f} exceeds the 25 MiB asset size limit`);
  }

  return { routes, files: files.length };
}
