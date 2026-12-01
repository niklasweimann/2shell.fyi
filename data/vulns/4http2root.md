---
id: 4http2root
nickname: 4HTTP2ROOT
title: SQL injection in Cacti lets a normal user, or a guest, become administrator
software: [cacti]
summary: >-
  A saved user preference in Cacti reaches an SQL query without validation, so
  any logged-in "Normal User" can take over the installation and run commands as
  the web server user. With the guest account enabled, no login is needed. Cacti
  1.2.31 and earlier are affected; the fix will ship in 1.2.32, which is not yet
  released.
published: 2026-11-29
updated: 2026-12-01
severity: high
cvss:
  score: 8.8
  vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
affected_versions:
  - Cacti 1.2.31 and earlier
fixed_versions:
  - 1.2.32 (announced, not yet released)
  - for 1.2.31, apply the upstream patch in commit 8910e2a
exploited_in_the_wild: unknown
mitigation: >-
  Apply the upstream patch to Cacti 1.2.31 (commit 8910e2a) or update to 1.2.32
  as soon as it is released. Until then, set the guest user to "No User" and
  restrict the web interface to trusted networks.
references:
  - https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53
  - https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb
  - https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/
  - https://tldrcve.com/cacti-4http2root/
---

## Description

4HTTP2ROOT is the name [watchTowr](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/)
uses for a Cacti zero-day. [tldrcve](https://tldrcve.com/cacti-4http2root/)
maps it to the Cacti security advisory
[GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53);
the symptoms watchTowr describes fit that advisory, but neither Cacti nor
watchTowr states the link themselves. The advisory has no CVE ID yet.

According to the Cacti advisory, the profile page stores a posted setting value
without validating it. One such setting, the number of graphs per page, is later
placed into the `LIMIT` clause of an unprepared database query, and the database
connection allows several statements per query. A user with the default
"Normal User" permissions (View Graphs and Update Profile) can use this to give
themselves administrator rights. From there Cacti's own features allow command
execution as the web server or poller user, which is often not root. Cacti rates
it CVSS 3.1 8.8.

watchTowr reports that a researcher published a chain starting from the guest
account on 26 November 2026, so with the guest user enabled no login is needed.
The guest user is off by default. watchTowr reported attacks on 27 November, and
a public exploit exists. The vulnerability is not in the CISA KEV catalog as of
30 November 2026, and the field above stays `unknown` because there is no
primary-source statement of exploitation.

## Detection

Based on watchTowr's FAQ:

- Check `settings_user` for non-numeric values in the graph display settings
  such as `preview_graphs_per_page`.
- Look in the Cacti log for warnings about non-numeric values in graph display
  settings, poller commands you did not create, and unexpected new files written
  by the poller.
- A clean result does not prove safety. If you find signs of abuse, treat the
  server as compromised and rotate SNMP community strings and device logins.

## Mitigation

1. Apply the upstream patch for 1.2.31 from
   [commit 8910e2a](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb),
   or update to Cacti 1.2.32 once it is released.
2. In Console > Configuration > Settings > Authentication, set Guest User to
   "No User".
3. Restrict the web interface to trusted networks or a VPN.
4. Until patched, remove the Update Profile permission from accounts you do not
   trust.
