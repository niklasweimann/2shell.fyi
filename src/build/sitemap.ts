import type { Software, Vuln } from "../lib/schema.ts";
import { apexUrl, hostUrl, type SiteContext } from "./templates.ts";

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

interface UrlEntry {
  loc: string;
  lastmod: string;
}

const urlset = (urls: UrlEntry[]) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
  urls.map((u) => `  <url><loc>${esc(u.loc)}</loc><lastmod>${u.lastmod}</lastmod></url>\n`).join("") +
  `</urlset>\n`;

const latest = (vs: Vuln[], fallback: string) => vs.map((v) => v.updated).sort().at(-1) ?? fallback;

/** All URLs of one software host (its overview and every advisory). */
function hostUrls(ctx: SiteContext, sw: Software, vulns: Vuln[], fallback: string): UrlEntry[] {
  const vs = vulns.filter((v) => v.software.includes(sw.slug));
  return [
    { loc: hostUrl(ctx, sw.slug), lastmod: latest(vs, fallback) },
    ...vs.map((v) => ({ loc: hostUrl(ctx, sw.slug, `/${v.id}`), lastmod: v.updated })),
  ];
}

/** Sitemap of one software host. A sitemap may only list URLs on its own host. */
export function renderHostSitemap(ctx: SiteContext, sw: Software, vulns: Vuln[]): string {
  const fallback = latest(vulns, "2026-01-01");
  return urlset(hostUrls(ctx, sw, vulns, fallback));
}

/** Sitemap of the apex: the overview plus, for discovery, every software host and advisory. */
export function renderApexSitemap(ctx: SiteContext, software: Software[], vulns: Vuln[]): string {
  const fallback = latest(vulns, "2026-01-01");
  return urlset([
    { loc: apexUrl(ctx), lastmod: fallback },
    ...software.flatMap((sw) => hostUrls(ctx, sw, vulns, fallback)),
  ]);
}

/** robots.txt: crawling is allowed; it only points to the sitemap of that host. */
export const renderRobots = (sitemapUrl: string) => `User-agent: *\nAllow: /\n\nSitemap: ${sitemapUrl}\n`;
