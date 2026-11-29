---
id: php2shell
nickname: PHP2Shell
title: Two remote code execution flaws in the PHP runtime
software: [php]
summary: >-
  Two critical memory-safety flaws in the PHP runtime itself (not in a particular
  application) can allow remote code execution. Fixed in PHP 8.2.35, 8.3.36,
  8.4.27 and 8.5.12, released on 21 October 2026. Actively exploited; listed in
  the CISA KEV catalog since 26 October 2026.
published: 2026-10-21
updated: 2026-11-29
cve: [CVE-2026-109618, CVE-2026-109619]
severity: critical
cvss:
  score: 9.2
  vector: CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
affected_versions:
  - 8.2 before 8.2.35
  - 8.3 before 8.3.36
  - 8.4 before 8.4.27
  - 8.5 before 8.5.12
fixed_versions:
  - 8.2.35
  - 8.3.36
  - 8.4.27
  - 8.5.12
  - 8.6.0 (and 8.6.0 RC4)
exploited_in_the_wild: true
mitigation: >-
  Update PHP to 8.2.35, 8.3.36, 8.4.27, 8.5.12 or newer and restart every PHP
  worker. Updating your applications is not enough. Also check appliances,
  hosting and products that bundle their own PHP.
references:
  - https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w
  - https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
  - https://www.php.net/archive/2026.php#2026-10-21-5
  - https://www.bsi.bund.de/dok/PHP2Shell
  - https://github.com/NCSC-NL/php2shell
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-109618
  - https://unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619/
---

## Description

PHP2Shell is the name used for two vulnerabilities in the PHP runtime that the
PHP project disclosed on 21 October 2026:

- **CVE-2026-109618**, "RCE via OOM corruption"
  ([GHSA-w8hw-w9fx-j79w](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w))
- **CVE-2026-109619**, "RCE via stale global state"
  ([GHSA-6wmf-4rv5-p3rp](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp))

Both are rated CVSS v4.0 9.2 (critical) by the PHP project. Because the flaws
are in the runtime, any website or device that serves requests with an affected
PHP version may be exposed, regardless of the application it runs. The German
BSI points out that routers, NAS devices, smart-home hubs and other appliances
with a PHP-based web interface may be affected too.

PHP 8.1 and older no longer receive updates from the PHP project. The project
published source-only backports for 7.4, 8.0 and 8.1 in the php-src repository,
but no releases.

Both CVEs are actively exploited. CISA added them to the Known Exploited
Vulnerabilities catalog on 26 October 2026 and requires forensic triage for
affected systems. According to
[Unit 42](https://unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619/),
attackers exploit PHP2Shell against internet-exposed PAN-OS management
interfaces and chain it with a Linux kernel flaw to gain root. The BSI reported
attack attempts in the tens of millions, but no large-scale successful
exploitation in Germany as of its publication.

## Detection

- Check the PHP version on every server and container (`php -v`, and the version
  your web server's PHP-FPM or module actually runs). Distribution packages may
  carry the fix under a different version number; check your distribution's
  security advisory.
- Use the [NCSC-NL product list](https://github.com/NCSC-NL/php2shell) to find
  products and appliances that ship PHP.
- Because the flaws are exploited, check systems that ran an affected version
  for signs of compromise, not only for the missing update.
- On exposed PHP servers, watch for shells, child processes or download tools
  started by the web server, and for new or modified PHP files and executables
  that could be web shells (BSI recommendation).

## Mitigation

1. Update to PHP 8.2.35, 8.3.36, 8.4.27, 8.5.12 or newer. The PHP project calls
   updating the only complete mitigation. Restart all PHP workers afterwards.
2. Ask your hosting provider and appliance vendors whether the update is installed.
3. If you cannot update immediately, the advisories list partial measures only:
   - CVE-2026-109618: keep `post_max_size` conservative and enforce request size
     limits in front of PHP; do not rely on `RLIMIT_AS` or `RLIMIT_DATA`.
   - CVE-2026-109619: set `session.upload_progress.enabled=0` in `php.ini`, the
     FPM pool or server configuration (not via `ini_set()` or `.user.ini`) and
     restart every worker; on PHP 8.5 also set `fatal_error_backtraces=0`.
4. Do not expose administrative web interfaces of routers and appliances to the
   internet. Where a fix is not available, the BSI suggests a WAF with suitable
   rules or taking the site offline temporarily.
