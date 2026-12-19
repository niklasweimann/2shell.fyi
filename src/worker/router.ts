/**
 * Host + path routing, kept free of Workers APIs so it is easy to test.
 * Maps a public URL to an internal asset path under /_apex or /_hosts/<slug>,
 * a redirect, or "not found". Internal prefixes never appear in redirects.
 */

import { VULN_ID_RE } from "../lib/patterns.ts";

export interface RouteTable {
  baseDomain: string;
  /** Canonical software slugs (one subdomain each). */
  hosts: string[];
  /** alias -> canonical slug */
  aliases: Record<string, string>;
  /** vulnerability name in lowercase (e.g. node2shell) -> entry id and the hosts it appears on */
  names: Record<string, { id: string; hosts: string[] }>;
}

export type Resolution =
  | { kind: "asset"; path: string }
  | { kind: "redirect"; location: string }
  | { kind: "notfound" };

const CVE_ANY_CASE_RE = /^cve-\d{4}-\d{4,}$/i;

type Site = { kind: "apex" } | { kind: "host"; slug: string };

function originFor(url: URL, hostname: string): string {
  return `${url.protocol}//${hostname}${url.port ? `:${url.port}` : ""}`;
}

export function resolveRequest(url: URL, table: RouteTable): Resolution {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  const base = table.baseDomain;
  const rest = url.pathname + url.search;

  let site: Site;
  if (hostname === base) {
    site = { kind: "apex" };
  } else if (hostname.endsWith(`.${base}`)) {
    const label = hostname.slice(0, -(base.length + 1));
    if (label.includes(".")) return { kind: "notfound" }; // only one subdomain level
    if (label === "www") return { kind: "redirect", location: originFor(url, base) + rest };
    if (table.hosts.includes(label)) {
      site = { kind: "host", slug: label };
    } else if (Object.hasOwn(table.aliases, label)) {
      return { kind: "redirect", location: originFor(url, `${table.aliases[label]}.${base}`) + rest };
    } else {
      return { kind: "notfound" };
    }
  } else {
    return { kind: "notfound" };
  }

  // Browsers and crawlers ask for /favicon.ico on every host.
  if (url.pathname === "/favicon.ico") return { kind: "asset", path: "/assets/favicon.ico" };

  const prefix = site.kind === "apex" ? "/_apex" : `/_hosts/${site.slug}`;
  const path = url.pathname;
  if (path === "/") return { kind: "asset", path: `${prefix}/index.html` };
  if (path === "/sitemap.xml" || path === "/robots.txt") return { kind: "asset", path: `${prefix}${path}` };
  // Short URLs by vulnerability name: /node2shell -> the entry's detail page.
  const nameMatch = /^\/([^/]+)\/?$/.exec(path);
  const named = nameMatch && Object.hasOwn(table.names, nameMatch[1]!.toLowerCase()) ? table.names[nameMatch[1]!.toLowerCase()] : undefined;
  // The name can equal the id (e.g. /php2shell): on its own host that is the page itself.
  const isOwnPage = named && site.kind === "host" && named.hosts.includes(site.slug) && named.id === nameMatch![1] && !path.endsWith("/");
  if (named && !isOwnPage) {
    const host = site.kind === "host" && named.hosts.includes(site.slug) ? site.slug : named.hosts[0]!;
    return { kind: "redirect", location: `${originFor(url, `${host}.${base}`)}/${named.id}${url.search}` };
  }

  if (site.kind === "apex") {
    if (path === "/skill") return { kind: "asset", path: "/_apex/skill.md" };
    if (path === "/skill/" || path === "/skill.md" || path === "/SKILL.md") {
      return { kind: "redirect", location: `${originFor(url, hostname)}/skill` };
    }
    return { kind: "notfound" };
  }

  // "/<id>" or "/<id>/" on a software host
  const m = /^\/([^/]+)(\/?)$/.exec(path);
  if (!m) return { kind: "notfound" };
  const [, seg, slash] = m as unknown as [string, string, string];

  let id = seg;
  if (CVE_ANY_CASE_RE.test(id)) id = id.toUpperCase();
  if (!VULN_ID_RE.test(id)) return { kind: "notfound" };
  if (id !== seg || slash) return { kind: "redirect", location: `${originFor(url, hostname)}/${id}${url.search}` };

  return { kind: "asset", path: `${prefix}/${id}.html` };
}
