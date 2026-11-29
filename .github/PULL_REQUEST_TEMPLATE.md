<!--
Thanks for contributing! Please read .github/CONTRIBUTING.md first.
Delete the sections that do not apply.
-->

## What does this change?

- [ ] New vulnerability entry
- [ ] New software (subdomain)
- [ ] Correction or update of an existing entry
- [ ] Code, design or documentation

**Entry / software:** <!-- e.g. data/vulns/CVE-2026-12345.md, data/software/example.yaml -->

## Sources

<!-- Every source you read for this change, primary sources first. -->

| Fact | Source (URL) |
|---|---|
| Name (…2Shell) | |
| Affected versions | |
| Fixed versions | |
| CVSS / severity | |
| Exploitation status / CISA KEV | |
| Mitigation | |

**Sources that disagree, and what you did about it:**
<!-- e.g. "heise says CVSS 9.1, the vendor advisory says Moderate: used the vendor's rating, noted in the text" -->

## Checklist for vulnerability entries

- [ ] The name follows the `…2Shell` pattern and is used by researchers, the vendor or the press (not coined by me)
- [ ] Versions, scores and exploitation status come from primary sources (vendor advisory, CVE/NVD, CISA KEV), not only from press articles
- [ ] Everything I could not verify is left out or marked `unknown`
- [ ] All sources I relied on are in `references` (https only)
- [ ] No exploit code, proof of concept, payloads or attack steps
- [ ] `summary` and `mitigation` say plainly what is affected and what to do
- [ ] `updated` is the date I last checked the sources
- [ ] Software slugs and aliases are lowercase without dots, and new software has a `data/software/<slug>.yaml`

## Checks

- [ ] `npm run validate` passes
- [ ] `npm run lint && npm test` pass
- [ ] I looked at the result with `npm run dev` (`http://<slug>.localhost:8787/`)
