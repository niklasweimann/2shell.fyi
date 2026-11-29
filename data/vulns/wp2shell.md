---
id: wp2shell
nickname: wp2shell
title: Unauthenticated remote code execution in WordPress Core via the REST API
software: [wordpress]
summary: >-
  A REST API batch-route confusion combined with an SQL injection in WP_Query
  allows remote code execution in WordPress 6.9 and 7.0. Fixed in WordPress
  7.0.2, 6.9.5 and 6.8.6 on 17 July 2026; WordPress.org forced automatic updates.
  Actively exploited; listed in the CISA KEV catalog since 21 July 2026.
published: 2026-07-17
updated: 2026-11-29
cve: [CVE-2026-63030, CVE-2026-60137]
severity: critical
affected_versions:
  - 7.0.0 – 7.0.1 (both CVEs)
  - 6.9.0 – 6.9.4 (both CVEs)
  - 6.8.0 – 6.8.5 (CVE-2026-60137 only)
fixed_versions:
  - 7.0.2
  - 6.9.5
  - 6.8.6
exploited_in_the_wild: true
mitigation: >-
  Make sure WordPress is on 7.0.2, 6.9.5, 6.8.6 or any later release. Check that
  the forced automatic update actually ran, especially where auto-updates are
  disabled or files are read-only.
references:
  - https://wordpress.org/news/2026/07/wordpress-7-0-2-release/
  - https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-ff9f-jf42-662q
  - https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-fpp7-x2x2-2mjf
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-63030
  - https://www.heise.de/news/wp2shell-Kritische-WordPress-Luecke-erlaubt-Codeeinschleusung-ueber-API-11369660.html
---

## Description

wp2shell is the nickname researchers at Searchlight Cyber gave to two WordPress
Core vulnerabilities fixed on 17 July 2026 (name as reported by heise):

| CVE | WordPress advisory | Severity (GitHub advisory) | Affected |
|---|---|---|---|
| CVE-2026-63030 | REST API batch-route confusion and SQL injection issue leading to Remote Code Execution ([GHSA-ff9f-jf42-662q](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-ff9f-jf42-662q)) | Critical | 6.9.0 – 6.9.4, 7.0.0 – 7.0.1 |
| CVE-2026-60137 | Facilitated SQL injection in the `author__not_in` parameter of `WP_Query` ([GHSA-fpp7-x2x2-2mjf](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-fpp7-x2x2-2mjf)) | Moderate | 6.8.0 – 6.8.5, 6.9.0 – 6.9.4, 7.0.0 – 7.0.1 |

According to the advisories, the SQL injection becomes remote code execution in
WordPress 6.9 and later when combined with the REST API batch-route issue.
WordPress 6.8 is affected only by the SQL injection; versions before 6.8 are
not affected. The 7.1 beta was fixed in 7.1 beta 2.

WordPress.org did not publish CVSS scores. heise reported CVSS 9.1 for
CVE-2026-60137 and 7.5 for CVE-2026-63030, which does not match the severity
labels of the GitHub advisories.

Both CVEs are actively exploited: CISA added them to the Known Exploited
Vulnerabilities catalog on 21 July 2026, four days after the fix.

## Detection

- Check the WordPress version in the dashboard (Dashboard → Updates) or with
  `wp core version` (WP-CLI).
- Sites where automatic background updates are disabled, or where WordPress
  cannot write its own files, did not receive the forced update.
- Sites that ran 6.9.0 – 6.9.4 or 7.0.0 – 7.0.1 after mid-July 2026 should be
  checked for compromise: unknown administrator accounts, new or modified PHP
  files in `wp-content`, and unexpected plugins.

## Mitigation

1. Update to WordPress 7.0.2, 6.9.5 or 6.8.6, or any later release.
   Due to the severity, WordPress.org enabled forced automatic updates for
   affected versions.
2. If you cannot update immediately, heise suggests restricting the REST API
   batch route (`/wp-json/batch/v1`) to authenticated users. WordPress.org does
   not document a workaround; updating is the fix.
