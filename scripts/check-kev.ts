/**
 * Compares every entry with the CISA Known Exploited Vulnerabilities catalog.
 * Fails if a CVE of an entry is in KEV but the entry does not say
 * `exploited_in_the_wild: true`.
 *
 *   npm run check:kev
 */
import { join } from "node:path";
import { loadDataset } from "../src/lib/load.ts";
import { ROOT } from "../src/build/build.ts";

const FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

interface KevEntry {
  cveID: string;
  dateAdded: string;
  vulnerabilityName: string;
}

const res = await fetch(FEED, { headers: { "User-Agent": "2shell.fyi-kev-check" } });
if (!res.ok) throw new Error(`KEV feed: HTTP ${res.status}`);
const kev = (await res.json()) as { catalogVersion: string; vulnerabilities: KevEntry[] };
const byId = new Map(kev.vulnerabilities.map((v) => [v.cveID, v]));

const { vulns } = loadDataset(join(ROOT, "data"));
const problems: string[] = [];
for (const v of vulns) {
  for (const cve of v.cve ?? []) {
    const hit = byId.get(cve);
    if (!hit) continue;
    const status = v.exploited_in_the_wild === true ? "ok  " : "FAIL";
    console.log(`${status} ${v.id}: ${cve} in KEV since ${hit.dateAdded} ("${hit.vulnerabilityName}")`);
    if (v.exploited_in_the_wild !== true) {
      problems.push(`${v.id}: ${cve} is in CISA KEV since ${hit.dateAdded}, but exploited_in_the_wild is ${v.exploited_in_the_wild ?? "unset"}`);
    }
  }
}

console.log(`\nKEV catalog ${kev.catalogVersion}, ${vulns.length} entries checked.`);
if (problems.length) {
  console.error(`\n${problems.length} entr${problems.length === 1 ? "y needs" : "ies need"} an update:\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
