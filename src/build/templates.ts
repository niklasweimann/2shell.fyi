import { html, raw, type SafeHtml } from "./html.ts";
import { renderMarkdown } from "../lib/markdown.ts";
import type { Software, Vuln } from "../lib/schema.ts";
import { agentPrompt, SKILL_PATH } from "./skill.ts";

export interface SiteContext {
  baseDomain: string;
  name: string;
  tagline: string;
  repoUrl: string;
  /** Path of the fingerprinted stylesheet, e.g. /assets/style.abc123.css */
  cssPath: string;
  /** Path of the fingerprinted copy-button script (only loaded on the main page). */
  jsPath: string;
  software: Map<string, Software>;
}

export const apexUrl = (ctx: SiteContext, path = "/") => `https://${ctx.baseDomain}${path}`;
export const hostUrl = (ctx: SiteContext, slug: string, path = "/") => `https://${slug}.${ctx.baseDomain}${path}`;

const maxDate = (dates: string[]) => dates.reduce<string | undefined>((m, d) => (!m || d > m ? d : m), undefined);

function formatDate(d: string): string {
  return new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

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
  },
): string {
  const page = html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${opts.title}</title>
<meta name="description" content="${opts.description}">
${opts.canonical ? html`<link rel="canonical" href="${opts.canonical}">` : ""}
${opts.noindex ? html`<meta name="robots" content="noindex">` : ""}
<link rel="stylesheet" href="${ctx.cssPath}">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
${opts.script ? html`<script src="${ctx.jsPath}" defer></script>` : ""}
</head>
<body>
<header class="site-header"><div class="wrap">
<a class="brand" href="${apexUrl(ctx)}">${ctx.name}</a>
<span class="tagline">${ctx.tagline}</span>
</div></header>
<main class="wrap">
${opts.main}
</main>
<footer class="site-footer"><div class="wrap">
<p>Information is provided without warranty. Always check the vendor advisory linked on each entry.${
    opts.updated ? html` Data as of <time datetime="${opts.updated}">${formatDate(opts.updated)}</time>.` : ""
  }</p>
<p><a href="${ctx.repoUrl}">Source and contributions on GitHub</a> · No tracking, no cookies.</p>
</div></footer>
</body>
</html>
`;
  return page.value;
}

function displayName(v: Vuln): string {
  return v.nickname ? `${v.nickname}: ${v.title}` : v.title;
}

function severityBadge(v: Vuln): SafeHtml | "" {
  if (!v.severity && !v.cvss) return "";
  const label = v.severity ? v.severity[0]!.toUpperCase() + v.severity.slice(1) : "CVSS";
  return html`<span class="badge sev-${v.severity ?? "unknown"}">${label}${v.cvss ? ` ${v.cvss.score.toFixed(1)}` : ""}</span>`;
}

function exploitedBadge(v: Vuln): SafeHtml | "" {
  if (v.exploited_in_the_wild === true) return html`<span class="badge exploited">Exploited in the wild</span>`;
  if (v.exploited_in_the_wild === false) return html`<span class="badge muted">No known exploitation</span>`;
  if (v.exploited_in_the_wild === "unknown") return html`<span class="badge muted">Exploitation unknown</span>`;
  return "";
}

function list(items: string[] | undefined, fallback: string): SafeHtml {
  if (!items?.length) return html`<span class="muted">${fallback}</span>`;
  return html`<ul class="plain">${items.map((i) => html`<li>${i}</li>`)}</ul>`;
}

/** The "what matters first" block: affected, fixed, what to do. */
function keyFacts(v: Vuln): SafeHtml {
  return html`<dl class="facts">
<div><dt>Affected versions</dt><dd>${list(v.affected_versions, "See advisory")}</dd></div>
<div><dt>Fixed versions</dt><dd>${list(v.fixed_versions, "No fixed version listed")}</dd></div>
<div class="todo"><dt>What to do</dt><dd>${v.mitigation ?? html`<span class="muted">Follow the vendor advisory in the references.</span>`}</dd></div>
</dl>`;
}

function softwareLinks(ctx: SiteContext, v: Vuln, path = "/"): SafeHtml {
  return html`${v.software.map((s, i) => html`${i ? ", " : ""}<a href="${hostUrl(ctx, s, path)}">${ctx.software.get(s)?.name ?? s}</a>`)}`;
}

export function renderApexIndex(ctx: SiteContext, vulns: Vuln[]): string {
  const sw = [...ctx.software.values()]
    .map((s) => ({ s, vs: vulns.filter((v) => v.software.includes(s.slug)) }))
    .sort((a, b) => (b.vs[0]?.published ?? "").localeCompare(a.vs[0]?.published ?? "") || a.s.name.localeCompare(b.s.name));

  const main = html`
<section class="intro">
<h1>*2Shell vulnerabilities</h1>
<p>Short, sourced summaries of vulnerabilities whose names follow the <code>…2Shell</code> pattern: what is affected, what is fixed, and what to do. Each software has its own page at <code>&lt;software&gt;.${ctx.baseDomain}</code>.</p>
</section>
<section class="agent-box" aria-labelledby="agent-heading">
<h2 id="agent-heading">Give this to your AI agent</h2>
<div class="agent-cmd"><span class="prompt" aria-hidden="true">$</span><code id="agent-prompt">${agentPrompt(ctx)}</code><button type="button" class="copy" data-copy="agent-prompt" hidden>Copy</button></div>
<p class="note">Your agent reads <a href="${apexUrl(ctx, SKILL_PATH)}">${ctx.baseDomain}${SKILL_PATH}</a>: instructions plus every entry, as Markdown.</p>
</section>
<section>
<h2>Latest vulnerabilities</h2>
${
  vulns.length
    ? html`<ol class="cards">${vulns.map(
        (v) => html`<li class="card">
<p class="meta"><time datetime="${v.published}">${formatDate(v.published)}</time> · ${softwareLinks(ctx, v)}</p>
<h3><a href="${hostUrl(ctx, v.software[0]!, `/${v.id}`)}">${displayName(v)}</a></h3>
<p class="badges">${severityBadge(v)} ${exploitedBadge(v)} ${v.cve?.length ? html`<span class="badge muted">${v.cve.join(", ")}</span>` : ""}</p>
<p>${v.summary}</p>
</li>`,
      )}</ol>`
    : html`<p class="muted">No entries yet. <a href="${ctx.repoUrl}">Contribute one.</a></p>`
}
</section>
<section>
<h2>Software</h2>
${
  sw.length
    ? html`<ul class="software-list">${sw.map(
        ({ s, vs }) => html`<li><a href="${hostUrl(ctx, s.slug)}">${s.name}</a> <span class="muted">${s.slug}.${ctx.baseDomain} · ${vs.length} ${vs.length === 1 ? "entry" : "entries"}</span></li>`,
      )}</ul>`
    : html`<p class="muted">No software yet.</p>`
}
</section>`;

  return layout(ctx, {
    title: `${ctx.name} – *2Shell vulnerabilities`,
    description: "Sourced summaries of *2Shell vulnerabilities: affected versions, fixed versions, and what to do.",
    canonical: apexUrl(ctx),
    updated: maxDate(vulns.map((v) => v.updated)),
    main,
    script: true,
  });
}

export function renderSoftwareIndex(ctx: SiteContext, sw: Software, vulns: Vuln[]): string {
  const main = html`
<section class="intro">
<p class="crumbs"><a href="${apexUrl(ctx)}">All software</a></p>
<h1>${sw.name}</h1>
<p class="muted">${sw.homepage ? html`<a href="${sw.homepage}" rel="noopener noreferrer">${sw.homepage}</a>` : ""}${
    sw.aliases.length ? html`${sw.homepage ? " · " : ""}also at ${sw.aliases.map((a, i) => html`${i ? ", " : ""}${a}.${ctx.baseDomain}`)}` : ""
  }</p>
</section>
${
  vulns.length
    ? html`<ol class="cards">${vulns.map(
        (v) => html`<li class="card">
<h2><a href="/${v.id}">${displayName(v)}</a></h2>
<p class="badges">${severityBadge(v)} ${exploitedBadge(v)} ${v.cve?.length ? html`<span class="badge muted">${v.cve.join(", ")}</span>` : ""}</p>
${keyFacts(v)}
<p>${v.summary}</p>
<p class="meta">Published <time datetime="${v.published}">${formatDate(v.published)}</time> · Updated <time datetime="${v.updated}">${formatDate(v.updated)}</time> · <a href="/${v.id}">Details</a></p>
</li>`,
      )}</ol>`
    : html`<p class="muted">No known *2Shell entries for ${sw.name} yet.</p>`
}`;

  return layout(ctx, {
    title: `${sw.name} – ${ctx.name}`,
    description: `*2Shell vulnerabilities affecting ${sw.name}: affected and fixed versions, and what to do.`,
    canonical: hostUrl(ctx, sw.slug),
    updated: maxDate(vulns.map((v) => v.updated)),
    main,
  });
}

export function renderVulnDetail(ctx: SiteContext, v: Vuln, onSlug: string): string {
  const sw = ctx.software.get(onSlug)!;
  const cvss = v.cvss;
  const main = html`
<article>
<p class="crumbs"><a href="${apexUrl(ctx)}">All software</a> › <a href="/">${sw.name}</a></p>
<h1>${v.nickname ? html`<span class="nickname">${v.nickname}</span> ` : ""}${v.title}</h1>
<p class="badges">${severityBadge(v)} ${exploitedBadge(v)}</p>
<p class="lead">${v.summary}</p>
${keyFacts(v)}
<dl class="meta-list">
${v.cve?.length ? html`<div><dt>CVE</dt><dd>${v.cve.map((c, i) => html`${i ? ", " : ""}<a href="https://www.cve.org/CVERecord?id=${c}" rel="noopener noreferrer">${c}</a>`)}</dd></div>` : ""}
${cvss ? html`<div><dt>CVSS</dt><dd>${cvss.score.toFixed(1)} <code class="vector">${cvss.vector}</code></dd></div>` : ""}
<div><dt>Affects</dt><dd>${softwareLinks(ctx, v)}</dd></div>
<div><dt>Published</dt><dd><time datetime="${v.published}">${formatDate(v.published)}</time></dd></div>
<div><dt>Updated</dt><dd><time datetime="${v.updated}">${formatDate(v.updated)}</time></dd></div>
</dl>
<div class="prose">${raw(renderMarkdown(v.body))}</div>
<section>
<h2>References</h2>
<ul class="refs">${v.references.map((r) => html`<li><a href="${r}" rel="noopener noreferrer">${r}</a></li>`)}</ul>
</section>
</article>`;

  return layout(ctx, {
    title: `${displayName(v)} – ${sw.name} – ${ctx.name}`,
    description: v.summary,
    canonical: hostUrl(ctx, v.software[0]!, `/${v.id}`),
    updated: v.updated,
    main,
  });
}

export function renderNotFound(ctx: SiteContext): string {
  const main = html`
<section class="intro">
<h1>Not found</h1>
<p>There is no page at this address. The software may not be listed yet, or the entry may have a different ID.</p>
<p><a href="${apexUrl(ctx)}">Go to the overview of all *2Shell vulnerabilities</a></p>
<p>Missing something? <a href="${ctx.repoUrl}">Contribute an entry on GitHub.</a></p>
</section>`;
  return layout(ctx, { title: `Not found – ${ctx.name}`, description: "Page not found.", main, noindex: true });
}
