import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SITE } from "../site.config.ts";
import { buildFixtures } from "./helpers.ts";

function htmlFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
    d.isDirectory() ? htmlFiles(join(dir, d.name)) : d.name.endsWith(".html") ? [join(dir, d.name)] : [],
  );
}

describe("imprint and privacy policy", () => {
  it("point to https pages", () => {
    expect(SITE.imprintUrl).toMatch(/^https:\/\/[^/]+\/impressum$/);
    expect(SITE.privacyUrl).toMatch(/^https:\/\/[^/]+\/privacy$/);
  });

  // § 5 DDG: the Impressum must be reachable from every page, including 404s and subdomains.
  it("are linked from the footer of every generated HTML page", () => {
    const { outDir } = buildFixtures();
    const pages = htmlFiles(outDir);
    expect(pages.length).toBeGreaterThan(0);
    for (const page of pages) {
      const footer = readFileSync(page, "utf8").split('<footer class="foot">')[1] ?? "";
      expect(footer, page).toContain(`href="${SITE.imprintUrl}"`);
      expect(footer, page).toContain(`href="${SITE.privacyUrl}"`);
    }
  });
});
