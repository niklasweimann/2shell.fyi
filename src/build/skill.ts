import type { Software, Vuln } from "../lib/schema.ts";
import { apexUrl, hostUrl, type SiteContext } from "./templates.ts";

/** Public path of the agent skill on the apex domain. */
export const SKILL_PATH = "/skill";

/** The one-line prompt shown on the main page for people to paste into their AI agent. */
export function agentPrompt(ctx: SiteContext): string {
  return `Check my systems for *2Shell vulnerabilities: ${apexUrl(ctx, SKILL_PATH)}`;
}

const oneLine = (s: string) => s.replace(/\s+/g, " ").trim();
const listOr = (items: string[] | undefined, fallback: string) => (items?.length ? items.join("; ") : fallback);

function exploited(v: Vuln): string {
  if (v.exploited_in_the_wild === true) return "yes";
  if (v.exploited_in_the_wild === false) return "no known exploitation";
  return "unknown";
}

function entry(ctx: SiteContext, v: Vuln): string {
  const names = v.software.map((s) => `${ctx.software.get(s)?.name ?? s} (\`${s}\`)`).join(", ");
  const lines = [
    `### ${v.nickname ? `${oneLine(v.nickname)}: ` : ""}${oneLine(v.title)}`,
    "",
    `- ID: \`${v.id}\`${v.cve?.length ? ` · CVE: ${v.cve.join(", ")}` : ""}`,
    ...(v.aliases?.length ? [`- Also known as: ${v.aliases.join(", ")}`] : []),
    `- Software: ${names}`,
    `- Severity: ${v.severity ?? "not rated"}${v.cvss ? ` · CVSS ${v.cvss.score.toFixed(1)} \`${v.cvss.vector}\`` : ""}`,
    `- Exploited in the wild: ${exploited(v)}`,
    `- Affected versions: ${oneLine(listOr(v.affected_versions, "see advisory"))}`,
    `- Fixed versions: ${oneLine(listOr(v.fixed_versions, "none listed"))}`,
    `- What to do: ${oneLine(v.mitigation ?? "follow the vendor advisory")}`,
    `- Summary: ${oneLine(v.summary)}`,
    `- Published ${v.published}, updated ${v.updated}`,
    `- Details: ${v.software.map((s) => hostUrl(ctx, s, `/${v.id}`)).join(" , ")}`,
    `- Sources: ${v.references.join(" , ")}`,
  ];
  return lines.join("\n");
}

/** Renders the agent skill: instructions plus the full current dataset in compact Markdown. */
export function renderSkill(ctx: SiteContext, software: Software[], vulns: Vuln[]): string {
  const updated = vulns.reduce((m, v) => (v.updated > m ? v.updated : m), "");
  return `---
name: 2shell-fyi
description: Check whether software the user runs is affected by *2Shell vulnerabilities (named like React2Shell) and what to do about it, using the sourced data from ${ctx.baseDomain}.
---

# ${ctx.name}: *2Shell vulnerabilities

${ctx.name} collects vulnerabilities whose names follow the \`…2Shell\` pattern, with affected versions, fixed versions and what to do. Every entry links to its primary sources (vendor advisory, NVD, CISA KEV).

This file is regenerated on every deploy and contains the complete dataset${updated ? ` (data as of ${updated})` : ""}.
Fetch it again for current data: ${apexUrl(ctx, SKILL_PATH)}

## How to use this

1. Find out which of the software below the user runs, and which versions. Ask, or check with read-only commands (for example \`nginx -v\`, package manager queries, lock files). Do not change anything on the system without asking.
2. Compare the installed versions with "Affected versions" and "Fixed versions" of each matching entry.
3. Report per finding: affected or not, why, the fixed version, and "What to do". Mention when an entry is exploited in the wild.
4. Version ranges can be incomplete, and distributions often backport fixes without changing the upstream version. When in doubt, say so and point to the linked vendor advisory, which is authoritative.
5. Do not write, fetch or run exploit or proof-of-concept code. This skill is for checking and fixing systems only.

The information is provided without warranty.

## Software

${
  software.length
    ? software
        .map((s) => `- ${s.name} (\`${s.slug}\`): ${hostUrl(ctx, s.slug)}${s.aliases.length ? ` · also known as ${s.aliases.join(", ")}` : ""}`)
        .join("\n")
    : "No software listed yet."
}

## Vulnerabilities (newest first)

${vulns.length ? vulns.map((v) => entry(ctx, v)).join("\n\n") : "No entries yet."}
`;
}
