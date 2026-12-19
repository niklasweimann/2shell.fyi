import { describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadDataset, ValidationError, splitFrontmatter } from "../src/lib/load.ts";
import { renderMarkdown } from "../src/lib/markdown.ts";
import { ROOT, buildSite } from "../src/build/build.ts";
import { buildFixtures, FIXTURES } from "./helpers.ts";

/** Creates a dataset dir from a map of relative path -> content. */
function dataset(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "2shell-data-"));
  mkdirSync(join(dir, "software"));
  mkdirSync(join(dir, "vulns"));
  for (const [p, c] of Object.entries(files)) writeFileSync(join(dir, p), c);
  return dir;
}

const SW = "name: Thing\n";
function vuln(over: Record<string, string | undefined> = {}, body = "Body text.") {
  const fields: Record<string, string | undefined> = {
    id: "fixture-a",
    title: "FICTIONAL",
    software: "[thing]",
    summary: "Fictional.",
    published: "2026-01-01",
    updated: "2026-01-02",
    references: "[https://example.com/a]",
    ...over,
  };
  const yaml = Object.entries(fields)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
  return `---\n${yaml}\n---\n${body}\n`;
}

function problems(files: Record<string, string>): string[] {
  try {
    loadDataset(dataset(files));
  } catch (e) {
    if (e instanceof ValidationError) return e.problems;
    throw e;
  }
  return [];
}

describe("validation", () => {
  it("accepts the fixtures and the real data", () => {
    expect(() => loadDataset(FIXTURES)).not.toThrow();
    expect(() => loadDataset(join(ROOT, "data"))).not.toThrow();
  });

  it("accepts a minimal valid dataset", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln() })).toEqual([]);
  });

  it.each([
    ["dots", "next.js"],
    ["uppercase", "Nginx"],
    ["leading hyphen", "-nginx"],
    ["trailing hyphen", "nginx-"],
    ["underscore", "my_app"],
    ["too long", "a".repeat(64)],
  ])("rejects software file names with %s", (_, slug) => {
    expect(problems({ [`software/${slug}.yaml`]: SW }).join("\n")).toMatch(/not a valid slug/);
  });

  it("rejects invalid aliases", () => {
    expect(problems({ "software/thing.yaml": "name: T\naliases: [next.js]\n" }).join()).toMatch(/aliases/);
  });

  it("reserves www as slug and alias", () => {
    expect(problems({ "software/www.yaml": SW }).join()).toMatch(/reserved/);
    expect(problems({ "software/thing.yaml": "name: T\naliases: [www]\n" }).join()).toMatch(/reserved/);
  });

  it("requires aliases to be unique across slugs and aliases", () => {
    expect(problems({ "software/a.yaml": "name: A\naliases: [b]\n", "software/b.yaml": SW }).join()).toMatch(
      /already used by software "b"/,
    );
    expect(
      problems({ "software/a.yaml": "name: A\naliases: [x]\n", "software/b.yaml": "name: B\naliases: [x]\n" }).join(),
    ).toMatch(/alias "x" is already used/);
    expect(problems({ "software/a.yaml": "name: A\naliases: [a]\n" }).join()).toMatch(/already used/);
  });

  it("requires name and rejects unknown software keys", () => {
    expect(problems({ "software/thing.yaml": "homepage: https://example.com\n" }).join()).toMatch(/name/);
    expect(problems({ "software/thing.yaml": "name: T\nfoo: 1\n" }).join()).toMatch(/foo/i);
  });

  it("requires https homepages", () => {
    expect(problems({ "software/thing.yaml": "name: T\nhomepage: http://example.com\n" }).join()).toMatch(/https/);
  });

  it.each(["id", "title", "software", "summary", "published", "updated", "references"])(
    "requires vuln field %s",
    (field) => {
      const p = problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ [field]: undefined }) });
      expect(p.length).toBeGreaterThan(0);
    },
  );

  it("requires at least one https reference", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ references: "[]" }) }).length).toBeGreaterThan(0);
    expect(
      problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ references: "[http://example.com]" }) }).join(),
    ).toMatch(/https/);
    expect(
      problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ references: "['javascript:alert(1)']" }) }).join(),
    ).toMatch(/https/);
  });

  it("requires every referenced software to exist", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ software: "[thing, ghost]" }) }).join()).toMatch(
      /unknown software "ghost"/,
    );
  });

  it("rejects lowercase CVE ids", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/cve-2026-1234.md": vuln({ id: "cve-2026-1234" }) }).join()).toMatch(
      /not a valid id/,
    );
  });

  it("requires vulnerability names to be unique and usable as short URLs", () => {
    const two = (a: string, b: string) => ({
      "software/thing.yaml": SW,
      "vulns/fixture-a.md": vuln({ nickname: a }),
      "vulns/fixture-b.md": vuln({ id: "fixture-b", nickname: b }),
    });
    expect(problems(two("Same2Shell", "same2shell")).join()).toMatch(/already used/);
    expect(problems(two("fixture-b", "Other2Shell")).join()).toMatch(/collides with the id/);
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ aliases: "[Skill]" }) }).join()).toMatch(/reserved/);
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ aliases: "['Two Words']" }) }).join()).toMatch(/short URL/);
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({ nickname: "Fixture-A" }) })).toEqual([]);
  });

  it("requires the id to match the file name", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-b.md": vuln() }).join()).toMatch(/does not match/);
  });

  it("validates optional fields", () => {
    const bad = (over: Record<string, string>) =>
      problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln(over) }).length;
    expect(bad({ severity: "apocalyptic" })).toBeGreaterThan(0);
    expect(bad({ cvss: "{ score: 11, vector: 'CVSS:3.1/AV:N' }" })).toBeGreaterThan(0);
    expect(bad({ cvss: "{ score: 9.8 }" })).toBeGreaterThan(0);
    expect(bad({ exploited_in_the_wild: "maybe" })).toBeGreaterThan(0);
    expect(bad({ cve: "CVE-12-1" })).toBeGreaterThan(0);
    expect(bad({ published: "2026-02-30" })).toBeGreaterThan(0);
    expect(bad({ published: "2026-03-01", updated: "2026-02-01" })).toBeGreaterThan(0);
    expect(bad({ unknown_field: "x" })).toBeGreaterThan(0);
    expect(bad({ exploited_in_the_wild: "unknown", severity: "high", cve: "CVE-0000-0001" })).toBe(0);
  });

  it("rejects files without frontmatter, empty bodies and stray files", () => {
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": "no frontmatter" }).join()).toMatch(/frontmatter/);
    expect(problems({ "software/thing.yaml": SW, "vulns/fixture-a.md": vuln({}, "") }).join()).toMatch(/empty/);
    expect(problems({ "software/thing.yml": SW }).join()).toMatch(/unexpected file/);
  });

  it("reports invalid YAML and duplicate keys", () => {
    expect(problems({ "software/thing.yaml": "name: [unclosed\n" }).join()).toMatch(/invalid YAML/);
    expect(problems({ "software/thing.yaml": "name: A\nname: B\n" }).join()).toMatch(/invalid YAML/);
  });

  it("collects all problems instead of stopping at the first", () => {
    const p = problems({ "software/Bad.yaml": SW, "software/www.yaml": SW, "vulns/fixture-a.md": vuln() });
    expect(p.length).toBeGreaterThanOrEqual(3);
  });

  it("splits frontmatter with CRLF line endings", () => {
    expect(splitFrontmatter("---\r\na: 1\r\n---\r\nbody")).toEqual({ yaml: "a: 1\n", body: "body" });
  });
});

describe("markdown safety", () => {
  it("escapes raw HTML", () => {
    const out = renderMarkdown('<script>alert(1)</script>\n\n<img src=x onerror="alert(1)">');
    expect(out).not.toContain("<script");
    expect(out).not.toContain("<img");
  });

  it("only allows https links", () => {
    const out = renderMarkdown(
      "[a](https://example.com/) [b](http://example.com/) [c](javascript:alert(1)) [d](data:text/html,x) [e](/relative) <http://example.com/auto>",
    );
    expect(out.match(/<a /g)?.length).toBe(1);
    expect(out).toContain('href="https://example.com/"');
  });

  it("does not render images", () => {
    expect(renderMarkdown("![x](https://example.com/x.png)")).not.toContain("<img");
  });
});

describe("build output", () => {
  const built = buildFixtures();
  const read = (p: string) => readFileSync(join(built.outDir, p), "utf8");

  it("writes apex, host, detail and shared asset files", () => {
    expect(read("_apex/index.html")).toContain("Fixture2Shell");
    expect(read("_apex/404.html")).toContain("Not found");
    expect(read("_hosts/examplehttpd/index.html")).toContain("Affected versions");
    expect(read("_hosts/examplehttpd/CVE-0000-00001.html")).toContain("CVSS:3.1/AV:N");
    // A vuln affecting two products is rendered on both hosts.
    expect(read("_hosts/democms/CVE-0000-00001.html")).toContain("Fixture2Shell");
    expect(read("_headers")).toContain("/assets/*");
  });

  it("lists newest first on the apex", () => {
    const html = read("_apex/index.html");
    expect(html.indexOf("CVE-0000-00001")).toBeLessThan(html.indexOf("fixture-older"));
  });

  it("shows affected, fixed and what to do before the summary on software pages", () => {
    const html = read("_hosts/examplehttpd/index.html");
    const facts = html.indexOf("Affected versions");
    expect(facts).toBeGreaterThan(0);
    expect(facts).toBeLessThan(html.indexOf("Fixed versions"));
    expect(html.indexOf("Fixed versions")).toBeLessThan(html.indexOf("What to do"));
    expect(html.indexOf("What to do")).toBeLessThan(html.indexOf("Fictional fixture used to test"));
  });

  it("emits the alias map for the worker", () => {
    expect(built.routes).toEqual({
      baseDomain: "2shell.fyi",
      hosts: ["democms", "examplehttpd"],
      aliases: { "example-httpd": "examplehttpd", exhttpd: "examplehttpd" },
      names: {
        example2shell: { id: "CVE-0000-00001", hosts: ["examplehttpd", "democms"] },
        fixture2shell: { id: "CVE-0000-00001", hosts: ["examplehttpd", "democms"] },
      },
    });
  });

  it("shows the data date in the footer", () => {
    expect(read("_hosts/examplehttpd/CVE-0000-00001.html")).toContain('Data as of <time datetime="2026-01-12">');
    expect(read("_apex/index.html")).toContain('datetime="2026-01-12"');
  });

  it("contains no internal prefixes, scripts or external resources in pages", () => {
    for (const p of ["_apex/index.html", "_apex/404.html", "_hosts/democms/index.html", "_hosts/democms/CVE-0000-00001.html"]) {
      const html = read(p);
      expect(html).not.toMatch(/_apex|_hosts/);
      // Only the self-hosted copy script and JSON-LD data blocks (not executable), no inline scripts.
      for (const tag of html.match(/<script[^>]*>/gi) ?? [])
        expect(tag).toMatch(/^(<script src="\/assets\/copy\.[0-9a-f]{12}\.js" defer>|<script type="application\/ld\+json">)$/);
      expect(html).not.toMatch(/<link rel="(stylesheet|icon)"[^>]+href="https?:/i);
      expect(html).not.toMatch(/<img/i);
    }
  });

  it("adds the agent box with the skill prompt to the main page only", () => {
    const apex = read("_apex/index.html");
    expect(apex).toContain("Give this to your AI agent");
    expect(apex).toContain("Check my systems for *2Shell vulnerabilities: https://2shell.fyi/skill");
    expect(apex).toMatch(/<script src="\/assets\/copy\./);
    expect(read("_hosts/democms/index.html")).not.toMatch(/<script(?! type="application\/ld\+json")/);
  });

  it("writes the agent skill with instructions and all entries", () => {
    const skill = read("_apex/skill.md");
    expect(skill).toMatch(/^---\nname: 2shell-fyi\ndescription: /);
    expect(skill).toContain("Do not write, fetch or run exploit or proof-of-concept code");
    expect(skill).toContain("### Fixture2Shell: FICTIONAL: request parsing flaw in ExampleHTTPd");
    expect(skill).toContain("- Fixed versions: 1.4.3");
    expect(skill).toContain("https://examplehttpd.2shell.fyi/CVE-0000-00001 , https://democms.2shell.fyi/CVE-0000-00001");
    expect(skill).toContain("also known as exhttpd, example-httpd");
    expect(skill.indexOf("CVE-0000-00001")).toBeLessThan(skill.indexOf("fixture-older"));
  });

  it("builds a local preview on http://*.localhost:<port> with --dev", () => {
    const dir = mkdtempSync(join(tmpdir(), "2shell-dev-"));
    const dev = buildSite({ dataDir: FIXTURES, outDir: join(dir, "dist"), routesFile: join(dir, "r.json"), dev: { port: "8787" } });
    expect(dev.routes.baseDomain).toBe("localhost");
    const apex = readFileSync(join(dir, "dist/_apex/index.html"), "utf8");
    expect(apex).toContain('href="http://examplehttpd.localhost:8787/CVE-0000-00001"');
    // the GitHub repository URL contains the project name; every other 2shell.fyi URL must be local
    expect(apex.replaceAll("github.com/niklasweimann/2shell.fyi", "")).not.toContain("2shell.fyi/");
    expect(readFileSync(join(dir, "dist/_headers"), "utf8")).toContain("no-store");
    // the production build never points at localhost
    expect(read("_apex/index.html")).not.toContain("localhost");
  });

  it("does not deploy fixtures in the real build", () => {
    const tmp = mkdtempSync(join(tmpdir(), "2shell-real-"));
    cpSync(join(ROOT, "data"), join(tmp, "data"), { recursive: true });
    const real = loadDataset(join(tmp, "data"));
    expect([...real.software.keys()]).not.toContain("examplehttpd");
    expect(real.vulns.some((v) => v.id.startsWith("CVE-0000") || v.id.startsWith("fixture"))).toBe(false);
  });
});
