import { html, raw, type SafeHtml } from "./html.ts";
import { renderMarkdown } from "../lib/markdown.ts";
import type { Software, Vuln } from "../lib/schema.ts";
import { agentPrompt, SKILL_PATH } from "./skill.ts";

export interface SiteContext {
  baseDomain: string;
  name: string;
  tagline: string;
  repoUrl: string;
  /** Impressum on the operator's personal site; linked from every page footer. */
  imprintUrl: string;
  /** Privacy policy (English version) on the operator's personal site; linked from every page footer. */
  privacyUrl: string;
  /** "https" in production, "http" for the local preview build. */
  scheme: "https" | "http";
  /** Port for the local preview build; unset in production. */
  port?: string;
  /** Path of the fingerprinted stylesheet, e.g. /assets/style.abc123.css */
  cssPath: string;
  /** Path of the fingerprinted copy-button script (only loaded on the main page). */
  jsPath: string;
  software: Map<string, Software>;
}

const origin = (ctx: SiteContext, host: string) => `${ctx.scheme}://${host}${ctx.port ? `:${ctx.port}` : ""}`;
export const apexUrl = (ctx: SiteContext, path = "/") => `${origin(ctx, ctx.baseDomain)}${path}`;
export const hostUrl = (ctx: SiteContext, slug: string, path = "/") => `${origin(ctx, `${slug}.${ctx.baseDomain}`)}${path}`;

const maxDate = (dates: string[]) => dates.reduce<string | undefined>((m, d) => (!m || d > m ? d : m), undefined);

function formatDate(d: string): string {
  return new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

/** Serialises JSON-LD so no value can close the script element. */
const jsonLd = (items: Record<string, unknown>[]) =>
  JSON.stringify(items.map((i) => ({ "@context": "https://schema.org", ...i }))).replace(/</g, "\\u003c");

const issueUrl = (ctx: SiteContext, template: string, fields: Record<string, string> = {}) =>
  `${ctx.repoUrl}/issues/new?${new URLSearchParams({ template, ...fields }).toString()}`;

const webSite = (ctx: SiteContext, url: string) => ({ "@type": "WebSite", name: ctx.name, url });

const breadcrumbs = (trail: { name: string; url: string }[]) => ({
  "@type": "BreadcrumbList",
  itemListElement: trail.map((t, i) => ({ "@type": "ListItem", position: i + 1, name: t.name, item: t.url })),
});

function layout(
  ctx: SiteContext,
  opts: {
    title: string;
    description: string;
    canonical?: string;
    updated?: string;
    main: SafeHtml;
    noindex?: boolean;
    script?: boolean;
    /** schema.org objects, rendered as one JSON-LD data block (not executable, so the CSP is unaffected). */
    jsonld?: Record<string, unknown>[];
  },
): string {
  const page = html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>${opts.title}</title>
<meta name="description" content="${opts.description}">
${opts.canonical ? html`<link rel="canonical" href="${opts.canonical}">` : ""}
${opts.noindex ? html`<meta name="robots" content="noindex">` : ""}
<meta property="og:site_name" content="${ctx.name}">
<meta property="og:type" content="website">
<meta property="og:title" content="${opts.title}">
<meta property="og:description" content="${opts.description}">
${opts.canonical ? html`<meta property="og:url" content="${opts.canonical}">` : ""}
<meta name="twitter:card" content="summary">
${opts.jsonld?.length ? html`<script type="application/ld+json">${raw(jsonLd(opts.jsonld))}</script>` : ""}
<link rel="stylesheet" href="${ctx.cssPath}">
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml" sizes="any">
<link rel="icon" href="/assets/favicon-48.png" type="image/png" sizes="48x48">
${opts.script ? html`<script src="${ctx.jsPath}" defer></script>` : ""}
</head>
<body>
<header class="top"><div class="wrap top-in">
<a class="brand" href="${apexUrl(ctx)}" aria-label="${ctx.name}"><span class="brand-star">*</span>2shell<span class="brand-tld">.fyi</span></a>
<nav class="top-nav" aria-label="Site">
<a href="${apexUrl(ctx, "/#software")}">software</a>
<a href="${apexUrl(ctx, SKILL_PATH)}">/skill</a>
<a href="${ctx.repoUrl}">github</a>
</nav>
</div></header>
<main class="wrap">
${opts.main}
</main>
<footer class="foot"><div class="wrap foot-in">
<p>No warranty. Always check the vendor advisory linked on each entry.${
    opts.updated ? html` Data as of <time datetime="${opts.updated}">${formatDate(opts.updated)}</time>.` : ""
  }</p>
<p><a href="${ctx.repoUrl}">Source and contributions on GitHub</a> <span class="sep">/</span> No tracking, no cookies of its own, no third-party content. Delivered via Cloudflare.</p>
<p><a href="${ctx.imprintUrl}" lang="de">Impressum</a> <span class="sep">/</span> <a href="${ctx.privacyUrl}">Privacy policy</a></p>
</div></footer>
</body>
</html>
`;
  return page.value;
}

function displayName(v: Vuln): string {
  return v.nickname ? `${v.nickname}: ${v.title}` : v.title;
}

const sevClass = (v: Vuln) => `sev-${v.severity ?? "unknown"}`;

/** Severity, exploitation and CVE tags. */
function tags(v: Vuln, { cves = true } = {}): SafeHtml {
  const sev =
    v.severity || v.cvss
      ? html`<span class="tag tag-sev">${v.severity ?? "cvss"}${v.cvss ? html` <b>${v.cvss.score.toFixed(1)}</b>` : ""}</span>`
      : "";
  const ex =
    v.exploited_in_the_wild === true
      ? html`<span class="tag tag-hot">Exploited in the wild</span>`
      : v.exploited_in_the_wild === false
        ? html`<span class="tag tag-dim">No known exploitation</span>`
        : v.exploited_in_the_wild === "unknown"
          ? html`<span class="tag tag-dim">Exploitation unknown</span>`
          : "";
  const cve = cves && v.cve?.length ? v.cve.map((c) => html`<span class="tag tag-id">${c}</span>`) : "";
  return html`<p class="tags">${sev}${ex}${cve}</p>`;
}

function versions(items: string[] | undefined, fallback: string): SafeHtml {
  if (!items?.length) return html`<span class="dim">${fallback}</span>`;
  return html`<ul class="vlist">${items.map((i) => html`<li>${i}</li>`)}</ul>`;
}

/** The "what matters first" block: affected, fixed, what to do. */
function keyFacts(v: Vuln): SafeHtml {
  return html`<dl class="facts">
<div class="fact fact-bad"><dt>Affected versions</dt><dd>${versions(v.affected_versions, "See advisory")}</dd></div>
<div class="fact fact-good"><dt>Fixed versions</dt><dd>${versions(v.fixed_versions, "No fixed version listed")}</dd></div>
<div class="fact fact-todo"><dt>What to do</dt><dd>${v.mitigation ?? html`<span class="dim">Follow the vendor advisory in the references.</span>`}</dd></div>
</dl>`;
}

function softwareChips(ctx: SiteContext, v: Vuln): SafeHtml {
  return html`${v.software.map((s) => html`<a class="chip" href="${hostUrl(ctx, s)}">${ctx.software.get(s)?.name ?? s}</a>`)}`;
}

function aka(v: Vuln): SafeHtml | "" {
  return v.aliases?.length ? html`<p class="aka">also known as ${v.aliases.map((a, i) => html`${i ? ", " : ""}<b>${a}</b>`)}</p>` : "";
}

function heading(v: Vuln, href: string, level: "h2" | "h3"): SafeHtml {
  const inner = html`<a href="${href}">${v.nickname ? html`<span class="nick">${v.nickname}</span>` : ""}<span class="vtitle">${v.title}</span></a>`;
  return level === "h2" ? html`<h2 class="vhead">${inner}</h2>` : html`<h3 class="vhead">${inner}</h3>`;
}

export function renderApexIndex(ctx: SiteContext, vulns: Vuln[]): string {
  const sw = [...ctx.software.values()]
    .map((s) => ({ s, vs: vulns.filter((v) => v.software.includes(s.slug)) }))
    .sort((a, b) => (b.vs[0]?.published ?? "").localeCompare(a.vs[0]?.published ?? "") || a.s.name.localeCompare(b.s.name));
  const exploited = vulns.filter((v) => v.exploited_in_the_wild === true).length;
  const updated = maxDate(vulns.map((v) => v.updated));

  const main = html`
<section class="hero">
<p class="kicker">vulnerability bulletin</p>
<h1>Plain facts about <span class="hl">*2Shell</span> bugs.</h1>
<p class="lead">Short, sourced summaries of vulnerabilities named like <code>React2Shell</code> or <code>PHP2Shell</code>: what is affected, what is fixed, and what to do. Every software has its own page at <code>&lt;software&gt;.${ctx.baseDomain}</code>.</p>
<dl class="stats">
<div><dt>entries</dt><dd>${vulns.length}</dd></div>
<div class="${exploited ? "stat-hot" : ""}"><dt>exploited in the wild</dt><dd>${exploited}</dd></div>
<div><dt>software</dt><dd>${ctx.software.size}</dd></div>
${updated ? html`<div><dt>data as of</dt><dd><time datetime="${updated}">${formatDate(updated)}</time></dd></div>` : ""}
</dl>
</section>
<section class="agent" aria-labelledby="agent-heading">
<div class="agent-bar"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><h2 id="agent-heading">Give this to your AI agent</h2></div>
<div class="agent-cmd"><span class="prompt" aria-hidden="true">$</span><code id="agent-prompt">${agentPrompt(ctx)}</code><button type="button" class="copy" data-copy="agent-prompt" hidden>Copy</button></div>
<p class="agent-note">The agent reads <a href="${apexUrl(ctx, SKILL_PATH)}">${apexUrl(ctx, SKILL_PATH).replace(/^https?:\/\//, "")}</a>: instructions plus every entry, as Markdown.</p>
</section>
<section>
<h2 class="section-title">Latest vulnerabilities</h2>
${
  vulns.length
    ? html`<ol class="feed">${vulns.map(
        (v) => html`<li class="entry ${sevClass(v)}">
<time class="entry-date" datetime="${v.published}">${formatDate(v.published)}</time>
<div class="entry-body">
${heading(v, hostUrl(ctx, v.software[0]!, `/${v.id}`), "h3")}
${aka(v)}
${tags(v)}
<p class="entry-summary">${v.summary}</p>
<p class="chips">${softwareChips(ctx, v)}</p>
</div>
</li>`,
      )}</ol>`
    : html`<p class="dim">No entries yet. <a href="${ctx.repoUrl}">Contribute one.</a></p>`
}
</section>
<section id="software">
<h2 class="section-title">Software</h2>
${
  sw.length
    ? html`<ul class="sw-grid">${sw.map(
        ({ s, vs }) => html`<li><a class="sw-tile${vs.some((v) => v.exploited_in_the_wild === true) ? " sw-hot" : ""}" href="${hostUrl(ctx, s.slug)}">
<span class="sw-name">${s.name}</span>
<span class="sw-host">${s.slug}.${ctx.baseDomain}</span>
<span class="sw-meta"><span class="sw-count">${vs.length} ${vs.length === 1 ? "entry" : "entries"}</span>${vs.some((v) => v.exploited_in_the_wild === true) ? html`<span class="sw-flag">exploited</span>` : ""}</span>
</a></li>`,
      )}</ul>`
    : html`<p class="dim">No software yet.</p>`
}
</section>
<section class="help" aria-labelledby="help-heading">
<h2 id="help-heading" class="section-title">Help keep it complete</h2>
<p>2shell.fyi is open source and only as good as its sources. Know a named *2Shell vulnerability that is missing, or new details about one that is listed (fixed versions, exploitation, better sources)? Open an issue or send a pull request on GitHub. Every entry needs a primary source: a vendor advisory, a CVE record or CISA KEV.</p>
<p class="actions">
<a class="btn" href="${issueUrl(ctx, "suggest-vulnerability.yml")}" rel="noopener noreferrer">Suggest a vulnerability</a>
<a class="btn btn-ghost" href="${issueUrl(ctx, "correction.yml")}" rel="noopener noreferrer">Report a correction</a>
<a class="btn btn-ghost" href="${ctx.repoUrl}/blob/main/.github/CONTRIBUTING.md" rel="noopener noreferrer">Contribution guide</a>
</p>
</section>`;

  return layout(ctx, {
    title: `${ctx.name} – *2Shell vulnerabilities`,
    description: "Sourced summaries of *2Shell vulnerabilities: affected versions, fixed versions, and what to do.",
    canonical: apexUrl(ctx),
    updated,
    main,
    script: true,
    jsonld: [webSite(ctx, apexUrl(ctx))],
  });
}

export function renderSoftwareIndex(ctx: SiteContext, sw: Software, vulns: Vuln[]): string {
  const main = html`
<section class="hero hero-sw">
<p class="kicker"><a href="${apexUrl(ctx)}">${ctx.baseDomain}</a> <span class="sep">/</span> ${sw.slug}</p>
<h1>${sw.name}</h1>
<p class="hero-meta">${sw.homepage ? html`<a href="${sw.homepage}" rel="noopener noreferrer">${sw.homepage.replace(/^https:\/\//, "").replace(/\/$/, "")}</a>` : ""}${
    sw.aliases.length ? html`${sw.homepage ? html` <span class="sep">/</span> ` : ""}also ${sw.aliases.map((a, i) => html`${i ? ", " : ""}${a}.${ctx.baseDomain}`)}` : ""
  }</p>
</section>
${
  vulns.length
    ? html`<div class="advisories">${vulns.map(
        (v) => html`<article class="advisory ${sevClass(v)}">
${heading(v, `/${v.id}`, "h2")}
${aka(v)}
${tags(v)}
${keyFacts(v)}
<p class="advisory-summary">${v.summary}</p>
<p class="advisory-foot">Published <time datetime="${v.published}">${formatDate(v.published)}</time> <span class="sep">/</span> updated <time datetime="${v.updated}">${formatDate(v.updated)}</time> <a class="more" href="/${v.id}">Details</a></p>
</article>`,
      )}</div>`
    : html`<p class="dim">No known *2Shell entries for ${sw.name} yet.</p>`
}`;

  return layout(ctx, {
    title: `${sw.name} – ${ctx.name}`,
    description: `*2Shell vulnerabilities affecting ${sw.name}: affected and fixed versions, and what to do.`,
    canonical: hostUrl(ctx, sw.slug),
    updated: maxDate(vulns.map((v) => v.updated)),
    main,
    jsonld: [
      webSite(ctx, hostUrl(ctx, sw.slug)),
      breadcrumbs([
        { name: ctx.name, url: apexUrl(ctx) },
        { name: sw.name, url: hostUrl(ctx, sw.slug) },
      ]),
    ],
  });
}

export function renderVulnDetail(ctx: SiteContext, v: Vuln, onSlug: string): string {
  const sw = ctx.software.get(onSlug)!;
  const cvss = v.cvss;
  const main = html`
<article class="detail ${sevClass(v)}">
<header class="hero hero-detail">
<p class="kicker"><a href="${apexUrl(ctx)}">${ctx.baseDomain}</a> <span class="sep">/</span> <a href="/">${sw.slug}</a> <span class="sep">/</span> ${v.id}</p>
<h1>${v.nickname ? html`<span class="nick">${v.nickname}</span>` : ""}<span class="vtitle">${v.title}</span></h1>
${aka(v)}
${tags(v, { cves: false })}
<p class="lead">${v.summary}</p>
</header>
${keyFacts(v)}
<dl class="meta-grid">
${v.cve?.length ? html`<div><dt>CVE</dt><dd>${v.cve.map((c) => html`<a href="https://www.cve.org/CVERecord?id=${c}" rel="noopener noreferrer">${c}</a>`)}</dd></div>` : ""}
${cvss ? html`<div class="meta-cvss"><dt>CVSS</dt><dd><b>${cvss.score.toFixed(1)}</b> <code class="vector">${cvss.vector}</code></dd></div>` : ""}
<div><dt>Affects</dt><dd>${softwareChips(ctx, v)}</dd></div>
<div><dt>Published</dt><dd><time datetime="${v.published}">${formatDate(v.published)}</time></dd></div>
<div><dt>Updated</dt><dd><time datetime="${v.updated}">${formatDate(v.updated)}</time></dd></div>
</dl>
<div class="prose">${raw(renderMarkdown(v.body))}</div>
<section class="refs-block">
<h2>References</h2>
<ol class="refs">${v.references.map((r) => html`<li><a href="${r}" rel="noopener noreferrer">${r}</a></li>`)}</ol>
</section>
<aside class="help help-inline" aria-label="Improve this entry">
<h2>Something missing or outdated?</h2>
<p>New details, a fixed version or a better source? Tell us, or change the entry yourself and open a pull request.</p>
<p class="actions">
<a class="btn btn-ghost" href="${issueUrl(ctx, "correction.yml", { page: hostUrl(ctx, onSlug, `/${v.id}`) })}" rel="noopener noreferrer">Report a correction</a>
<a class="btn btn-ghost" href="${ctx.repoUrl}/edit/main/data/vulns/${v.id}.md" rel="noopener noreferrer">Edit this entry on GitHub</a>
</p>
</aside>
</article>`;

  return layout(ctx, {
    title: `${displayName(v)} – ${sw.name} – ${ctx.name}`,
    description: v.summary,
    canonical: hostUrl(ctx, v.software[0]!, `/${v.id}`),
    updated: v.updated,
    main,
    jsonld: [
      breadcrumbs([
        { name: ctx.name, url: apexUrl(ctx) },
        { name: sw.name, url: hostUrl(ctx, sw.slug) },
        { name: v.nickname ?? v.id, url: hostUrl(ctx, v.software[0]!, `/${v.id}`) },
      ]),
      {
        "@type": "TechArticle",
        headline: displayName(v),
        description: v.summary,
        url: hostUrl(ctx, v.software[0]!, `/${v.id}`),
        datePublished: v.published,
        dateModified: v.updated,
        inLanguage: "en",
      },
    ],
  });
}

export function renderNotFound(ctx: SiteContext): string {
  const main = html`
<section class="hero hero-404">
<p class="kicker">error 404</p>
<h1>Not found</h1>
<p class="lead">There is no page at this address. The software may not be listed yet, or the entry may have a different ID.</p>
<p class="actions"><a class="btn" href="${apexUrl(ctx)}">Overview of all *2Shell vulnerabilities</a> <a class="btn btn-ghost" href="${ctx.repoUrl}">Contribute an entry on GitHub</a></p>
</section>`;
  return layout(ctx, { title: `Not found – ${ctx.name}`, description: "Page not found.", main, noindex: true });
}
