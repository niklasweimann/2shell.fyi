---
id: icm2shell
nickname: ICM2SHELL
title: Memory corruption in the SAP Internet Communication Manager and Web Dispatcher
software: [sap]
summary: >-
  Two memory-corruption flaws in the SAP Internet Communication Manager (ICM)
  and the SAP Web Dispatcher can be reached over the network without
  authentication and allow remote code execution. Both are rated CVSS 10.0 and
  were fixed on SAP's November 2026 Security Patch Day.
published: 2026-11-10
updated: 2026-12-01
cve: [CVE-2026-76964, CVE-2026-89126]
severity: critical
cvss:
  score: 10.0
  vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
affected_versions:
  - SAP NetWeaver AS ABAP ICM with kernel 7.53, 7.54, 7.77, 7.93, 9.16, 9.18 or 9.20
  - SAP Web Dispatcher with the same kernels, including WEBDISP 7.53 and the Web Dispatcher in HANA 2.00 and XS Advanced
  - the exact patch levels are in the SAP Notes, which need an SAP login
fixed_versions:
  - SAP Note 3778530 (ICM, CVE-2026-76964)
  - SAP Note 3778556 (Web Dispatcher, CVE-2026-89126)
exploited_in_the_wild: unknown
mitigation: >-
  Install the kernel and Web Dispatcher patches from SAP Notes 3778530 and
  3778556, restart so the patched kernel is running, and put the ICM behind a
  patched Web Dispatcher. If you cannot patch yet, disable WebSocket support.
references:
  - https://me.sap.com/notes/3778530
  - https://me.sap.com/notes/3778556
  - https://url.sap/sapsecuritypatchday
  - https://www.cve.org/CVERecord?id=CVE-2026-76964
  - https://www.cve.org/CVERecord?id=CVE-2026-89126
  - https://fieldeffect.com/blog/sap-icm2shell-proxygate-saml2
---

## Description

ICM2SHELL is the name the security firm Onapsis gave to two flaws it reported
to SAP, according to
[Field Effect](https://fieldeffect.com/blog/sap-icm2shell-proxygate-saml2):
CVE-2026-76964 in the Internet Communication Manager of SAP NetWeaver
Application Server ABAP and CVE-2026-89126 in the SAP Web Dispatcher.

Both CVE records describe a memory corruption triggered by specially crafted
network traffic. An unauthenticated attacker can use it to run arbitrary code
and take over the system. SAP rates both CVSS 3.1 10.0. According to Field
Effect, the trigger is malformed WebSocket frames, and standalone as well as
embedded Web Dispatchers are affected. SAP published the fixes on its Security
Patch Day on 10 November 2026.

CISA's assessment in the CVE records lists no exploitation as of 11 November
2026, and neither CVE is in the CISA KEV catalog as of 30 November 2026.
Field Effect reports that Onapsis built a working exploit, but none is public as
far as the sources read for this entry say.

The same patch day fixed other critical SAP flaws that have their own names and
are not covered here.

## Detection

Based on Field Effect's recommendations:

- Find internet-facing ICM and Web Dispatcher services and check their kernel
  versions against SAP Notes 3778530 and 3778556.
- Watch for crashes or core dumps of `icman` or `sapwebdisp`, and for processes
  started by them.
- Confirm that the patched kernel is actually running; an installed but not
  restarted kernel stays vulnerable.

## Mitigation

1. Apply the kernel and Web Dispatcher patches from SAP Notes 3778530 and
   3778556 and restart. Kernels that are out of maintenance must be upgraded
   first.
2. Until then, send ICM traffic only through a patched Web Dispatcher, or
   disable WebSocket support. Disabling it affects ABAP Push Channels and some
   Fiori applications.
3. Rotate privileged, technical and database credentials if you suspect
   compromise.
