---
id: click2shell
nickname: Click2Shell
title: Crafted link makes WordPress install and preview a theme without a click
software: [wordpress]
summary: >-
  If a WordPress administrator opens a crafted link, WordPress can install and
  preview a theme from WordPress.org without confirmation. Combined with a flaw
  in an installed but inactive theme, this can lead to code execution. Fixed in
  WordPress 7.1.1 on 17 September 2026 and backported to older branches.
published: 2026-09-17
updated: 2026-11-29
severity: medium
cvss:
  score: 5.3
  vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N
affected_versions:
  - 7.1.0
  - 7.0.0 – 7.0.4
  - 6.9.0 – 6.9.7
  - 6.8.0 – 6.8.8
  - all older branches back to 4.8 (see advisory)
fixed_versions:
  - 7.1.1
  - 7.0.5
  - 6.9.8
  - 6.8.9
  - 6.7.8
  - backports for all branches back to 4.8.31 (see advisory)
exploited_in_the_wild: unknown
mitigation: >-
  Update WordPress to 7.1.1 or a later release, or to the patched release of
  your branch. Remove themes you do not use.
references:
  - https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-5qf7-2r5p-ppj8
  - https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/
  - https://pwn.ai/blog/click2shell
  - https://www.heise.de/news/Sicherheitsupdates-Click2Shell-Luecke-zum-Kompromittieren-von-WordPress-Websites-11460973.html
---

## Description

Click2Shell is the name pwn.ai gave to a WordPress Core issue that WordPress
lists as "Specially crafted URLs can automatically install and preview an
inactive theme from WordPress.org"
([GHSA-5qf7-2r5p-ppj8](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-5qf7-2r5p-ppj8)).

If an administrator opens such a link and logs in when prompted, WordPress
installs a theme from WordPress.org and shows its preview without the
administrator clicking "Install". The theme stays inactive. According to
[pwn.ai](https://pwn.ai/blog/click2shell), turning this into code execution
also needs a separate flaw in a theme that runs code while inactive; they name
more than 40 third-party themes.

WordPress rates the Core issue as moderate (CVSS 3.1 5.3). The researchers rate
the full chain higher. As of the advisory, no CVE has been assigned. It was
reported by Paulos Yibelo and pwn.ai and fixed in WordPress 7.1.1, with
backports to all branches back to 4.8.

Do not confuse it with CVE-2026-87902, a different critical issue fixed in
WordPress 7.1.2 on 22 September 2026, which is also fixed by updating to the
latest release.

No source reports exploitation in the wild as of the advisory.

## Detection

- Check the WordPress version (Dashboard → Updates, or `wp core version`).
- Look for themes you did not install on purpose (Appearance → Themes, or
  `wp theme list`), and check the dates of theme directories under
  `wp-content/themes/`.

## Mitigation

1. Update to WordPress 7.1.1 or later, or to the patched release of your branch
   (see the version list in the advisory). The latest 7.1.x release also
   contains later security fixes.
2. Delete themes you do not use; an inactive theme can still contain code that
   can be reached.
3. Administrators should be careful with links to the WordPress admin area from
   untrusted sources.
