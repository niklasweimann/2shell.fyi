import { describe, expect, it, beforeAll } from "vitest";
import { resolveRequest, type RouteTable } from "../src/worker/router.ts";
import { handle, SECURITY_HEADERS } from "../src/worker/handler.ts";
import { buildFixtures, fileAssets } from "./helpers.ts";

const table: RouteTable = {
  baseDomain: "2shell.fyi",
  hosts: ["examplehttpd", "democms"],
  aliases: { exhttpd: "examplehttpd", "example-httpd": "examplehttpd" },
  names: {
    fixture2shell: { id: "CVE-0000-00001", hosts: ["examplehttpd", "democms"] },
    example2shell: { id: "CVE-0000-00001", hosts: ["examplehttpd", "democms"] },
    "fixture-older": { id: "fixture-older", hosts: ["democms"] },
  },
};
const r = (u: string) => resolveRequest(new URL(u), table);

describe("resolveRequest (host routing)", () => {
  it("maps the apex to /_apex", () => {
    expect(r("https://2shell.fyi/")).toEqual({ kind: "asset", path: "/_apex/index.html" });
    expect(r("https://2SHELL.fyi./")).toEqual({ kind: "asset", path: "/_apex/index.html" });
  });

  it("maps software hosts to /_hosts/<slug>", () => {
    expect(r("https://examplehttpd.2shell.fyi/")).toEqual({ kind: "asset", path: "/_hosts/examplehttpd/index.html" });
    expect(r("https://democms.2shell.fyi/CVE-0000-00001")).toEqual({
      kind: "asset",
      path: "/_hosts/democms/CVE-0000-00001.html",
    });
    expect(r("https://democms.2shell.fyi/fixture-older")).toEqual({
      kind: "asset",
      path: "/_hosts/democms/fixture-older.html",
    });
  });

  it("serves the agent skill on the apex only", () => {
    expect(r("https://2shell.fyi/skill")).toEqual({ kind: "asset", path: "/_apex/skill.md" });
    expect(r("https://2shell.fyi/skill/")).toEqual({ kind: "redirect", location: "https://2shell.fyi/skill" });
    expect(r("https://2shell.fyi/SKILL.md")).toEqual({ kind: "redirect", location: "https://2shell.fyi/skill" });
    expect(r("https://democms.2shell.fyi/skill")).toEqual({ kind: "asset", path: "/_hosts/democms/skill.html" });
  });

  it("serves /favicon.ico on every host", () => {
    for (const u of ["https://2shell.fyi/favicon.ico", "https://democms.2shell.fyi/favicon.ico"]) {
      expect(r(u)).toEqual({ kind: "asset", path: "/assets/favicon.ico" });
    }
  });

  it("serves sitemap.xml and robots.txt per host", () => {
    expect(r("https://2shell.fyi/sitemap.xml")).toEqual({ kind: "asset", path: "/_apex/sitemap.xml" });
    expect(r("https://2shell.fyi/robots.txt")).toEqual({ kind: "asset", path: "/_apex/robots.txt" });
    expect(r("https://democms.2shell.fyi/sitemap.xml")).toEqual({ kind: "asset", path: "/_hosts/democms/sitemap.xml" });
    expect(r("https://democms.2shell.fyi/robots.txt")).toEqual({ kind: "asset", path: "/_hosts/democms/robots.txt" });
  });

  it("redirects vulnerability names to the detail page", () => {
    // on a host the entry belongs to: stay on that host
    expect(r("https://democms.2shell.fyi/Example2Shell")).toEqual({
      kind: "redirect",
      location: "https://democms.2shell.fyi/CVE-0000-00001",
    });
    // on the apex or another host: go to the entry's first host
    expect(r("https://2shell.fyi/fixture2shell/?x=1")).toEqual({
      kind: "redirect",
      location: "https://examplehttpd.2shell.fyi/CVE-0000-00001?x=1",
    });
    expect(r("https://2shell.fyi/unknown2shell")).toEqual({ kind: "notfound" });
    // a name equal to the id: the page itself on its host, a redirect elsewhere
    expect(r("https://democms.2shell.fyi/fixture-older")).toEqual({ kind: "asset", path: "/_hosts/democms/fixture-older.html" });
    expect(r("https://2shell.fyi/fixture-older")).toEqual({ kind: "redirect", location: "https://democms.2shell.fyi/fixture-older" });
    expect(r("https://democms.2shell.fyi/Fixture-Older")).toEqual({
      kind: "redirect",
      location: "https://democms.2shell.fyi/fixture-older",
    });
    expect(r("https://examplehttpd.2shell.fyi/Fixture-Older")).toEqual({
      kind: "redirect",
      location: "https://democms.2shell.fyi/fixture-older",
    });
  });

  it("redirects www to the apex, keeping the path", () => {
    expect(r("https://www.2shell.fyi/a/b?x=1")).toEqual({ kind: "redirect", location: "https://2shell.fyi/a/b?x=1" });
  });

  it("redirects aliases to the canonical slug, keeping path and query", () => {
    expect(r("https://exhttpd.2shell.fyi/")).toEqual({ kind: "redirect", location: "https://examplehttpd.2shell.fyi/" });
    expect(r("https://example-httpd.2shell.fyi/CVE-0000-00001?q=1")).toEqual({
      kind: "redirect",
      location: "https://examplehttpd.2shell.fyi/CVE-0000-00001?q=1",
    });
    // also for paths that will 404 on the target
    expect(r("https://exhttpd.2shell.fyi/does/not/exist")).toEqual({
      kind: "redirect",
      location: "https://examplehttpd.2shell.fyi/does/not/exist",
    });
  });

  it("keeps scheme and port in redirects for local testing", () => {
    expect(r("http://exhttpd.2shell.fyi:8787/x")).toEqual({
      kind: "redirect",
      location: "http://examplehttpd.2shell.fyi:8787/x",
    });
  });

  it("normalises CVE case and trailing slashes with a redirect", () => {
    expect(r("https://democms.2shell.fyi/cve-0000-00001")).toEqual({
      kind: "redirect",
      location: "https://democms.2shell.fyi/CVE-0000-00001",
    });
    expect(r("https://democms.2shell.fyi/fixture-older/")).toEqual({
      kind: "redirect",
      location: "https://democms.2shell.fyi/fixture-older",
    });
  });

  it.each([
    "https://unknown.2shell.fyi/",
    "https://a.b.2shell.fyi/",
    "https://www.examplehttpd.2shell.fyi/",
    "https://example.com/",
    "https://2shell.fyi.evil.com/",
    "https://xn--2shell.fyi/",
    "https://2shell.fyi/CVE-0000-00001",
    "https://2shell.fyi/index.html",
    "https://2shell.fyi/_apex/index.html",
    "https://democms.2shell.fyi/_hosts/democms/index.html",
    "https://democms.2shell.fyi/index.html",
    "https://democms.2shell.fyi/CVE-0000-00001.html",
    "https://democms.2shell.fyi/a/b",
    "https://democms.2shell.fyi/..%2f_apex",
  ])("returns notfound for %s", (u) => {
    expect(r(u)).toEqual({ kind: "notfound" });
  });

  it("never puts internal prefixes into redirect locations", () => {
    for (const u of [
      "https://www.2shell.fyi/",
      "https://exhttpd.2shell.fyi/",
      "https://democms.2shell.fyi/cve-0000-00001/",
      "https://democms.2shell.fyi/fixture-older/",
    ]) {
      const res = r(u);
      expect(res.kind).toBe("redirect");
      if (res.kind === "redirect") expect(res.location).not.toMatch(/_apex|_hosts/);
    }
  });
});

describe("handle (worker against the built fixtures)", () => {
  let assets: ReturnType<typeof fileAssets>;
  let routes: RouteTable;

  beforeAll(() => {
    const built = buildFixtures();
    routes = built.routes;
    assets = fileAssets(built.outDir);
  });

  const get = (u: string, init?: RequestInit) => handle(new Request(u, init), assets, routes);

  it("serves the apex overview with security headers", async () => {
    const res = await get("https://2shell.fyi/");
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("Latest vulnerabilities");
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) expect(res.headers.get(k)).toBe(v);
    expect(res.headers.get("Strict-Transport-Security")).toContain("includeSubDomains");
    expect(res.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });

  it("serves a software page and a detail page", async () => {
    const sw = await get("https://examplehttpd.2shell.fyi/");
    expect(sw.status).toBe(200);
    expect(await sw.text()).toContain("ExampleHTTPd (fictional)");

    const detail = await get("https://democms.2shell.fyi/CVE-0000-00001");
    expect(detail.status).toBe(200);
    expect(await detail.text()).toContain("Fixture2Shell");
  });

  it("returns 301 for aliases and www without touching assets", async () => {
    const before = assets.requested.length;
    const res = await get("https://exhttpd.2shell.fyi/CVE-0000-00001");
    expect(res.status).toBe(301);
    expect(res.headers.get("Location")).toBe("https://examplehttpd.2shell.fyi/CVE-0000-00001");
    const www = await get("https://www.2shell.fyi/foo");
    expect(www.status).toBe(301);
    expect(www.headers.get("Location")).toBe("https://2shell.fyi/foo");
    expect(assets.requested.length).toBe(before);
  });

  it.each([
    "https://unknown.2shell.fyi/",
    "https://examplehttpd.2shell.fyi/fixture-older", // exists, but not for this software
    "https://democms.2shell.fyi/does-not-exist",
    "https://2shell.fyi/nope",
    "https://2shell.fyi/_apex/index.html",
  ])("serves the 404 page for %s", async (u) => {
    const res = await get(u);
    expect(res.status).toBe(404);
    const body = await res.text();
    expect(body).toContain("Not found");
    expect(body).toContain('href="https://2shell.fyi/"');
    expect(body).toMatch(/Contribute an entry/);
    expect(res.headers.get("Content-Security-Policy")).toBe(SECURITY_HEADERS["Content-Security-Policy"]);
  });

  it("serves the skill as Markdown", async () => {
    const res = await get("https://2shell.fyi/skill");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/markdown; charset=utf-8");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await res.text()).toContain("name: 2shell-fyi");
    const html = await get("https://2shell.fyi/");
    expect(html.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect((await get("https://democms.2shell.fyi/skill")).status).toBe(404);
  });

  it("routes *.localhost for the local preview and never caches there", async () => {
    const local = { ...routes, baseDomain: "localhost" };
    const res = await handle(new Request("http://examplehttpd.localhost:8787/"), assets, local);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const alias = await handle(new Request("http://exhttpd.localhost:8787/x"), assets, local);
    expect(alias.headers.get("Location")).toBe("http://examplehttpd.localhost:8787/x");
    expect((await get("https://2shell.fyi/")).headers.get("Cache-Control")).toBe("public, max-age=300");
  });

  it("serves sitemaps and robots.txt that only list their own host", async () => {
    const sm = await get("https://democms.2shell.fyi/sitemap.xml");
    expect(sm.status).toBe(200);
    expect(sm.headers.get("Content-Type")).toBe("application/xml; charset=utf-8");
    const xml = await sm.text();
    expect(xml).toContain("<loc>https://democms.2shell.fyi/</loc>");
    expect(xml).toContain("<loc>https://democms.2shell.fyi/CVE-0000-00001</loc>");
    expect(xml).not.toContain("examplehttpd.2shell.fyi");
    const apex = await (await get("https://2shell.fyi/sitemap.xml")).text();
    expect(apex).toContain("<loc>https://2shell.fyi/</loc>");
    expect(apex).toContain("<loc>https://examplehttpd.2shell.fyi/CVE-0000-00001</loc>");
    expect(apex).not.toMatch(/_apex|_hosts/);
    const robots = await get("https://democms.2shell.fyi/robots.txt");
    expect(robots.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(await robots.text()).toContain("Sitemap: https://democms.2shell.fyi/sitemap.xml");
  });

  it("embeds structured data that cannot break out of its script element", async () => {
    const ld = (body: string) => {
      const m = /<script type="application\/ld\+json">(.*?)<\/script>/s.exec(body);
      expect(m).not.toBeNull();
      return JSON.parse(m![1]!) as { "@type": string; [k: string]: unknown }[];
    };
    const detail = ld(await (await get("https://democms.2shell.fyi/CVE-0000-00001")).text());
    expect(detail.map((d) => d["@type"])).toEqual(["BreadcrumbList", "TechArticle"]);
    const article = detail[1]!;
    expect(article.datePublished).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(article.url).toBe("https://examplehttpd.2shell.fyi/CVE-0000-00001");
    const crumbs = (detail[0]!.itemListElement as { position: number; item: string }[]).map((c) => c.item);
    expect(crumbs[0]).toBe("https://2shell.fyi/");
    expect(crumbs[1]).toBe("https://democms.2shell.fyi/");

    expect(ld(await (await get("https://2shell.fyi/")).text()).map((d) => d["@type"])).toEqual(["WebSite"]);
    expect(ld(await (await get("https://democms.2shell.fyi/")).text()).map((d) => d["@type"])).toEqual(["WebSite", "BreadcrumbList"]);
    const notFound = await (await get("https://2shell.fyi/nope")).text();
    expect(notFound).not.toContain("ld+json");
  });

  it("invites contributions on the main page and on every advisory", async () => {
    const apex = await (await get("https://2shell.fyi/")).text();
    expect(apex).toContain("Help keep it complete");
    expect(apex).toMatch(/issues\/new\?template=suggest-vulnerability\.yml/);
    const detail = await (await get("https://democms.2shell.fyi/CVE-0000-00001")).text();
    expect(detail).toContain("Something missing or outdated?");
    expect(detail).toContain("template=correction.yml&amp;page=https%3A%2F%2Fdemocms.2shell.fyi%2FCVE-0000-00001");
    expect(detail).toMatch(/\/edit\/main\/data\/vulns\/CVE-0000-00001\.md/);
    expect((await (await get("https://nope.2shell.fyi/")).text()).includes("Something missing")).toBe(false);
  });

  it("serves the favicon files on every host", async () => {
    for (const u of ["https://democms.2shell.fyi/favicon.ico", "https://2shell.fyi/favicon.ico"]) {
      const res = await get(u);
      expect(res.status).toBe(200);
      expect((await res.arrayBuffer()).byteLength).toBeGreaterThan(100);
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }
  });

  it("rejects non-GET methods", async () => {
    const res = await get("https://2shell.fyi/", { method: "POST" });
    expect(res.status).toBe(405);
  });

  it("supports HEAD and conditional requests", async () => {
    const head = await get("https://democms.2shell.fyi/", { method: "HEAD" });
    expect(head.status).toBe(200);
    const etag = head.headers.get("ETag")!;
    const cond = await get("https://democms.2shell.fyi/", { headers: { "If-None-Match": etag } });
    expect(cond.status).toBe(304);
    const head404 = await get("https://nope.2shell.fyi/", { method: "HEAD" });
    expect(head404.status).toBe(404);
    expect(await head404.text()).toBe("");
  });

  it("does not forward redirects from the asset layer", async () => {
    const redirecting = {
      async fetch(req: Request) {
        const p = new URL(req.url).pathname;
        if (p === "/_apex/404.html") return new Response("<h1>Not found</h1>", { status: 200 });
        return new Response(null, { status: 307, headers: { Location: "/_hosts/democms/" } });
      },
    };
    const res = await handle(new Request("https://democms.2shell.fyi/"), redirecting, routes);
    expect(res.status).toBe(404);
    expect(res.headers.get("Location")).toBeNull();
  });
});
