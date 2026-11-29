# 2shell.fyi

A static info site about vulnerabilities whose names follow the `…2Shell` pattern.
Each software has its own subdomain, e.g. `nginx.2shell.fyi`.
All content lives in this repo; a small TypeScript build script renders it to HTML, and a Cloudflare Worker serves it by hostname.

| URL | Content |
|---|---|
| `2shell.fyi/` | Overview of all vulnerabilities and software, newest first |
| `<slug>.2shell.fyi/` | All vulnerabilities for one software |
| `<slug>.2shell.fyi/<id>` | Detail page (`id` = CVE ID, otherwise a slug) |
| `<alias>.2shell.fyi/*` | 301 to the canonical slug, path and query kept |
| `2shell.fyi/<name>`, `<slug>.2shell.fyi/<name>` | 301 to the detail page, for the nickname and every alias (e.g. `/log4shell`, `/node2shell`) |
| `www.2shell.fyi/*` | 301 to `2shell.fyi`, path kept |
| anything else | 404 page with links to the overview and to this repo |

## Adding an entry

Content rule: **do not invent vulnerability data.** Every fact must come from a source you checked: the vendor advisory, NVD, or CISA KEV. Put those links in `references`.

Please read the [contributing guidelines](.github/CONTRIBUTING.md) first: what is in scope, which sources count, and what must never be posted. Pull requests get a checklist from the [PR template](.github/PULL_REQUEST_TEMPLATE.md).

### 1. The software (once per product)

`data/software/<slug>.yaml`, where the file name is the subdomain:

```yaml
name: nginx                    # required, display name
aliases: [nginx-oss]           # optional, each becomes a redirecting subdomain
homepage: https://nginx.org/   # optional, https only
```

Slugs and aliases must match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`: lowercase, digits and hyphens, **no dots** (`nextjs`, not `next.js`). They must be unique across all slugs and aliases, and `www` is reserved.

### 2. The vulnerability

`data/vulns/<id>.md`, where `<id>` is the CVE ID (uppercase, e.g. `CVE-2026-12345`) or, without a CVE, a lowercase slug (not starting with `cve-`). The file name must equal `id`.

```markdown
---
id: CVE-2026-12345
title: Heap overflow in the example module      # required
nickname: Example2Shell                          # optional, the …2Shell name
aliases: [Example2Root]                          # optional, other names in use
software: [nginx]                                # required, slugs from data/software
summary: One or two sentences.                   # required
published: 2026-11-01                            # required, YYYY-MM-DD
updated: 2026-11-03                              # required, YYYY-MM-DD, shown as "Data as of"
references:                                      # required, at least one https URL
  - https://vendor.example/advisory
  - https://nvd.nist.gov/vuln/detail/CVE-2026-12345
cve: CVE-2026-12345                              # optional, one ID or a list
severity: critical                               # optional: none | low | medium | high | critical
cvss:                                            # optional
  score: 9.8
  vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
affected_versions: ["1.25.0 – 1.27.2"]           # optional, list
fixed_versions: ["1.27.3", "1.28.1"]             # optional, list
exploited_in_the_wild: unknown                   # optional: true | false | unknown
mitigation: Upgrade to 1.27.3 or later.          # optional, shown as "What to do"
---

## Description

What the flaw is and who is affected.

## Detection

How to tell whether you are affected.

## Mitigation

What to do, in more detail than the `mitigation` field.
```

A vulnerability that affects several products lists all of them in `software`; it then appears on each of their subdomains without being duplicated.

The Markdown body is rendered with raw HTML disabled (it is shown as text), only `https:` links are kept, and images are not rendered. **No exploit or PoC code** belongs on the site; link to the vendor advisory instead.

### 3. Check it

```bash
npm run validate
```

```bash
npm run dev
```

The build fails on any schema error, unknown software slug, duplicate or invalid slug/alias, or a non-https URL, and lists every problem at once.

## Development

Requires Node.js 22 or newer.

```bash
npm install
```

| Command | What it does |
|---|---|
| `npm run validate` | Validate `data/` only |
| `npm run build` | Render `data/` into `dist/` and write `src/generated/routes.json` |
| `npm run dev` | Local preview of `data/` in the browser (see below) |
| `npm run dev:fixtures` | Same, with the fictional test fixtures |
| `npm run lint` | ESLint and `tsc --noEmit` (run a build first, the worker imports the generated route table) |
| `npm test` | Unit tests: validation, Markdown safety, build output, host routing, aliases, 404 |
| `npm run test:e2e` | Builds the fixtures, starts a real `wrangler dev`, and checks routing with simulated Host headers |
| `npm run check:kev` | Compares all entries with the CISA KEV catalog; fails if a listed CVE is not marked `exploited_in_the_wild: true` (also runs daily in GitHub Actions) |

### Local preview

```bash
npm run dev
```

Then open <http://localhost:8787/> in the browser. The preview build uses `localhost` as the base domain, so every software page works under its own subdomain and links between pages stay local:

- <http://localhost:8787/>: overview
- <http://nginx.localhost:8787/>: a software page
- <http://php.localhost:8787/php2shell>: a detail page
- <http://wp.localhost:8787/>: an alias, redirects to `wordpress.localhost`

Chrome, Firefox and Edge resolve `*.localhost` on their own. If your browser or OS does not (some Safari setups), add the hosts you need to `/etc/hosts`, for example `127.0.0.1 nginx.localhost`.

After editing data or styles, stop the server (Ctrl+C) and run `npm run dev` again. The preview build is not cached by the browser.

Never deploy a preview build: `npm run deploy` and CI always run a fresh production build first.

### Simulating production hosts

To test the production host names, build normally and send a Host header:

```bash
npm run build && npx wrangler dev --infer-origin-from-routes=false
```

```bash
curl -i -H "Host: nginx.2shell.fyi" http://localhost:8787/
```

### How it works

```
data/software/*.yaml ─┐                    dist/_apex/index.html, 404.html
data/vulns/*.md ──────┼─ src/build ──────▶ dist/_hosts/<slug>/index.html, <id>.html
assets/ ──────────────┘   (validate,       dist/assets/style.<hash>.css, favicon.svg
                           render)         src/generated/routes.json  (bundled into the worker)
```

- The Worker (`src/worker`) runs first for every path except `/assets/*` (`run_worker_first: ["/*", "!/assets/*"]`). It reads the hostname, resolves aliases and `www` to redirects, and maps `/` → `index.html` and `/<id>` → `<id>.html` under `/_apex` or `/_hosts/<slug>`. Any other path is a 404.
- The asset layer uses `html_handling: "none"`, so it never issues its own redirects. The Worker additionally refuses to forward any redirect from the asset layer. Together this keeps the internal `/_apex` and `/_hosts` prefixes out of every URL and `Location` header (covered by unit and e2e tests). Requesting `/_hosts/...` directly returns 404.
- The Worker sets `Content-Security-Policy` (`default-src 'none'; style-src 'self'; img-src 'self'; …`), `Strict-Transport-Security` with `includeSubDomains`, `X-Content-Type-Options`, `Referrer-Policy`, and a few more. `/assets/*` skip the Worker, so `dist/_headers` sets their headers.
- No JavaScript, tracking, cookies, external scripts or fonts.

Test fixtures in `test/fixtures/` are **fictional** and only used by tests and `npm run dev:fixtures`. `npm run build` reads only `data/`, so they are never deployed.

## Deployment

Pushes to `main` run the checks and then `wrangler deploy` (`.github/workflows/ci.yml`). Pull requests run validation, lint, tests, e2e and build without any Cloudflare secrets.

## Configuration

`site.config.ts` holds the domain, site name and repository URL (used for the "contribute" links). Update `repoUrl` if the repository lives somewhere else.
