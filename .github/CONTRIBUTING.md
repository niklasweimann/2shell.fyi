# Contributing to 2shell.fyi

Thanks for helping. 2shell.fyi is only useful if every line on it is correct, so
these rules are strict. Please read them before opening a pull request.

## What belongs here

- **Named vulnerabilities following the `…2Shell` pattern**, such as React2Shell
  or PHP2Shell. Close variants of the pattern (for example NGINX2Root or
  Java4Shell) are decided case by case; mention it in the pull request.
- The name must be in actual use by the researchers, the vendor or established
  press. Do not coin names.
- If the same vulnerability goes by several names, use the best-known one as
  `nickname` and list the others in `aliases`. Every name also works as a short
  URL, for example `2shell.fyi/node2shell`.
- Vulnerabilities with only a CVE and no such name, or named ones outside the
  pattern (for example SSHole), are out of scope for now. Open an issue if you
  think the scope should change.

## Sources: no invented data

Every fact on the site must come from a source you have read yourself.

- **Primary sources first:** the vendor or project advisory (for example a GitHub
  security advisory, release notes, a distribution advisory), the CVE record or
  NVD, and the CISA Known Exploited Vulnerabilities catalog.
- **Researcher write-ups** are fine for the name, background and conditions.
- **Press articles** are fine for the name and context, never as the only source
  for versions, scores or exploitation status.
- If sources disagree (for example two CVSS scores, or a press article and the
  vendor on fixed versions), use the vendor's data and mention the difference in
  the text.
- If you could not verify something, leave the field out rather than guess.
  `exploited_in_the_wild: unknown` is a valid answer.
- Put every source you relied on into `references`. Only `https:` links work.

## Safety

- **No exploit code, proof-of-concept code, payloads or attack steps.** Describe
  the flaw at the level of the vendor advisory and link to it.
- Detection and mitigation advice is welcome: version checks, configuration
  workarounds named by the vendor, what to look for in logs.
- Raw HTML in Markdown is not rendered, and images are not shown.

## Writing style

- English, plain and short. Lead with what is affected, what is fixed and what to
  do; the software page shows exactly those three things first.
- `summary`: one or two sentences, no marketing words.
- `mitigation`: the concrete action, for example "Update to 1.2.3 or later and
  restart the service".
- Body sections: `## Description`, `## Detection`, `## Mitigation`.
- Dates are `YYYY-MM-DD`. `published` is when the fix or advisory was published,
  `updated` is the day you last checked the sources.
- Attribute claims that are not the vendor's: "according to Sysdig", "heise
  reported".

## How to add an entry

The [README](../README.md#adding-an-entry) has the full field reference. In short:

1. If the software is new, add `data/software/<slug>.yaml`. The slug becomes the
   subdomain: lowercase letters, digits and hyphens, **no dots** (`nextjs`, not
   `next.js`).
2. Add `data/vulns/<id>.md`. Use the CVE ID as `<id>` (for example
   `CVE-2026-12345.md`). If there is no CVE or several CVEs, use a lowercase slug
   such as `php2shell`.
3. Check and preview it:

   ```bash
   npm install
   npm run validate
   npm run dev
   ```

   Then open `http://<slug>.localhost:8787/`.
4. Run the tests before pushing:

   ```bash
   npm run lint && npm test
   ```

## Corrections

Found a wrong version, a broken link or a newer advisory? Open a pull request
that changes the entry and sets `updated` to today, or open an issue with the
source.

## Code changes

Changes to the build script, the worker or the design are welcome too. Keep it
dependency-light, without tracking, external scripts or fonts. Tests must pass
(`npm run lint && npm test && npm run test:e2e`).

## Test fixtures

Files under `test/fixtures/` are fictional and must stay clearly marked as such.
Never put real vulnerability data there, and never put fictional data into
`data/`.
