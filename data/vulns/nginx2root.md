---
id: nginx2root
nickname: NGINX2Root
aliases: [NGINX2Shell]
title: Five memory-safety flaws in nginx, chainable to root with a Linux kernel bug
software: [nginx]
summary: >-
  Five memory-corruption flaws in nginx (HTTP/2, HTTP/3, resolver, mail proxy)
  that researchers combine with an unpatched Linux kernel SCTP bug to go from an
  nginx worker to root. Fixed in nginx 1.31.9 and 1.30.7, released on
  18 November 2026.
published: 2026-11-18
updated: 2026-11-29
cve: [CVE-2026-123007, CVE-2026-123633, CVE-2026-123634, CVE-2026-121810, CVE-2026-113425]
affected_versions:
  - 1.9.5 – 1.31.8 (CVE-2026-123007, HTTP/2)
  - 1.19.7 – 1.31.8 (CVE-2026-123633, HTTP/2)
  - 0.6.18 – 1.31.8 (CVE-2026-123634, resolver)
  - 1.25.0 – 1.31.8 (CVE-2026-121810, HTTP/3)
  - 0.5.33 – 1.31.8 (CVE-2026-113425, mail proxy)
fixed_versions:
  - 1.31.9 (mainline)
  - 1.30.7 (stable)
exploited_in_the_wild: unknown
mitigation: >-
  Update nginx to 1.31.9 / 1.30.7 or newer (current: 1.31.10 / 1.30.8), then
  restart nginx instead of reloading it and make sure old worker processes have
  exited. Distribution packages keep their version numbers, so follow your
  distribution's advisory and rebuild container images.
references:
  - https://nginx.org/en/security_advisories.html
  - https://nginx.org/en/CHANGES-1.30
  - https://nginx.org/
  - https://www.sysdig.com/blog/nginx2root
---

## Description

NGINX2Root is the name the research team Xint gave to five vulnerabilities in
nginx that nginx fixed on 18 November 2026 (some overviews call it NGINX2Shell):

| CVE | nginx advisory title | Vulnerable |
|---|---|---|
| CVE-2026-123007 | Memory corruption in HTTP/2 flow control | 1.9.5 – 1.31.8 |
| CVE-2026-123633 | Use-after-free in HTTP/2 | 1.19.7 – 1.31.8 |
| CVE-2026-123634 | Use-after-free during response processing in resolver | 0.6.18 – 1.31.8 |
| CVE-2026-121810 | Use-after-free in HTTP/3 | 1.25.0 – 1.31.8 |
| CVE-2026-113425 | Use-after-free in mail proxy module | 0.5.33 – 1.31.8 |

According to the [nginx security advisories](https://nginx.org/en/security_advisories.html),
1.31.9+ and 1.30.7+ are not vulnerable. Whether an installation is exposed
depends on its configuration: HTTP/2 or HTTP/3 enabled, the `resolver`
directive with name resolution at request time (for example a variable in
`proxy_pass`, SSI or `mirror`), or the mail proxy.

The name refers to the second step that [Sysdig](https://www.sysdig.com/blog/nginx2root)
describes: researchers chain code execution in an nginx worker with a
use-after-free and double-free in the Linux kernel's SCTP code (introduced in
Linux 4.15) to gain root on the host. As of Sysdig's report on 19 November 2026,
that kernel bug had no CVE and no patch, and details were being withheld. The
`sctp` module loads automatically when a process opens an SCTP socket, so hosts
that never use SCTP can be affected as well.

Sysdig reports CVSS 3.1 8.1 (high) and CVSS 4.0 9.2 (critical) for all five
nginx CVEs, and fixed NGINX Plus releases 37.3.0.1 and 37.0.8.1. The F5
advisories that state these values could not be checked for this entry.

As of Sysdig's report there was no public proof of concept and no reported
exploitation in the wild; the research teams state they built working exploits.

## Detection

- Check the nginx version (`nginx -v`) on every host and container image, and
  the configuration features listed above. For distribution packages, compare
  with your distribution's security advisory rather than the upstream version.
- Watch for nginx worker crashes (segmentation faults) in the error log or
  core dump records.
- Runtime detection (for example Falco rules): shells or binaries started by an
  nginx worker, programs executed from `/tmp`, `/var/tmp` or `/dev/shm`, reverse
  shells, and SCTP sockets created or the `sctp` module loaded on hosts that do
  not use SCTP.

## Mitigation

1. Update to nginx 1.31.9 (mainline) or 1.30.7 (stable) or newer. The later
   releases 1.31.10 and 1.30.8 (23 November 2026) fix a further, unrelated issue.
2. Restart nginx rather than reloading it, and confirm that old worker processes
   have exited.
3. Until you can update, Sysdig lists these temporary measures:
   - Disable HTTP/2 and HTTP/3 (including blocking the QUIC UDP port).
   - Avoid request-time DNS resolution: use fixed upstreams instead of variables
     in `proxy_pass`, and turn off `mirror` and SSI where not needed.
   - Restrict mail proxy listeners (IMAP, POP3, SMTP) to trusted sources.
4. Against the kernel step: prevent the `sctp` module from loading on hosts that
   do not need SCTP (`install sctp /bin/false` in a file under
   `/etc/modprobe.d/`). This does not unload a module that is already loaded,
   does not help if SCTP is built into the kernel, and breaks SCTP workloads.
