import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, basename, extname } from "node:path";
import { parse as parseYaml } from "yaml";
import type { ZodError } from "zod";
import {
  SoftwareSchema,
  VulnSchema,
  SLUG_RE,
  VULN_ID_RE,
  RESERVED_LABELS,
  type Software,
  type Vuln,
} from "./schema.ts";

export interface Dataset {
  software: Map<string, Software>;
  vulns: Vuln[];
}

export class ValidationError extends Error {
  constructor(public readonly problems: string[]) {
    super(`Validation failed with ${problems.length} problem(s):\n` + problems.map((p) => `  - ${p}`).join("\n"));
    this.name = "ValidationError";
  }
}

function zodProblems(file: string, err: ZodError): string[] {
  return err.issues.map((i) => `${file}: ${i.path.length ? i.path.join(".") + ": " : ""}${i.message}`);
}

/** Splits `---\n<yaml>\n---\n<markdown>`. Returns null if there is no frontmatter. */
export function splitFrontmatter(text: string): { yaml: string; body: string } | null {
  const src = text.replace(/\r\n?/g, "\n").replace(/^\uFEFF/, "");
  if (!src.startsWith("---\n")) return null;
  const end = src.indexOf("\n---", 3);
  if (end === -1) return null;
  const after = src.slice(end + 4);
  if (after !== "" && !after.startsWith("\n")) return null;
  return { yaml: src.slice(4, end + 1), body: after.replace(/^\n/, "") };
}

function listFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((d) => !d.name.startsWith("."))
    .map((d) => (d.isFile() ? d.name : `${d.name}/`))
    .sort();
}

function safeYaml(file: string, src: string, problems: string[]): unknown {
  try {
    return parseYaml(src, { uniqueKeys: true, prettyErrors: true });
  } catch (e) {
    problems.push(`${file}: invalid YAML: ${(e as Error).message.split("\n")[0]}`);
    return undefined;
  }
}

/** Loads and validates the whole dataset. Throws ValidationError listing every problem found. */
export function loadDataset(dataDir: string): Dataset {
  const problems: string[] = [];
  const software = new Map<string, Software>();
  const vulns: Vuln[] = [];

  const swDir = join(dataDir, "software");
  const vulnDir = join(dataDir, "vulns");
  if (!existsSync(swDir)) problems.push(`missing directory ${swDir}`);
  if (!existsSync(vulnDir)) problems.push(`missing directory ${vulnDir}`);

  for (const name of listFiles(swDir)) {
    const file = `software/${name}`;
    if (extname(name) !== ".yaml") {
      problems.push(`${file}: unexpected file, software entries must be <slug>.yaml`);
      continue;
    }
    const slug = basename(name, ".yaml");
    if (!SLUG_RE.test(slug)) {
      problems.push(`${file}: file name "${slug}" is not a valid slug (lowercase letters, digits, hyphens; no dots)`);
      continue;
    }
    const raw = safeYaml(file, readFileSync(join(swDir, name), "utf8"), problems);
    if (raw === undefined) continue;
    const res = SoftwareSchema.safeParse(raw ?? {});
    if (!res.success) {
      problems.push(...zodProblems(file, res.error));
      continue;
    }
    software.set(slug, { slug, ...res.data });
  }

  for (const name of listFiles(vulnDir)) {
    const file = `vulns/${name}`;
    if (extname(name) !== ".md") {
      problems.push(`${file}: unexpected file, vulnerability entries must be <id>.md`);
      continue;
    }
    const stem = basename(name, ".md");
    if (!VULN_ID_RE.test(stem)) {
      problems.push(`${file}: file name "${stem}" is not a valid id (CVE-YYYY-NNNN or lowercase slug)`);
      continue;
    }
    const fm = splitFrontmatter(readFileSync(join(vulnDir, name), "utf8"));
    if (!fm) {
      problems.push(`${file}: missing YAML frontmatter (file must start with ---)`);
      continue;
    }
    const raw = safeYaml(file, fm.yaml, problems);
    if (raw === undefined) continue;
    const res = VulnSchema.safeParse(raw ?? {});
    if (!res.success) {
      problems.push(...zodProblems(file, res.error));
      continue;
    }
    if (res.data.id !== stem) problems.push(`${file}: id "${res.data.id}" does not match file name "${stem}"`);
    if (fm.body.trim() === "") problems.push(`${file}: markdown body is empty`);
    vulns.push({ ...res.data, body: fm.body });
  }

  problems.push(...crossCheck(software, vulns));
  if (problems.length) throw new ValidationError(problems);

  vulns.sort((a, b) => b.published.localeCompare(a.published) || a.id.localeCompare(b.id));
  return { software, vulns };
}

/** Nickname and other names of an entry. */
export function vulnNames(v: Vuln): string[] {
  return [...(v.nickname ? [v.nickname] : []), ...(v.aliases ?? [])];
}

/** The short-URL form of a vulnerability name: Node2Shell -> node2shell. */
export function nameSlug(name: string): string {
  return name.toLowerCase();
}

/** Checks that span files: uniqueness of host labels and software references. */
export function crossCheck(software: Map<string, Software>, vulns: Vuln[]): string[] {
  const problems: string[] = [];
  const owner = new Map<string, string>();
  for (const sw of software.values()) owner.set(sw.slug, `software "${sw.slug}"`);

  for (const sw of software.values()) {
    if (RESERVED_LABELS.has(sw.slug)) problems.push(`software/${sw.slug}.yaml: slug "${sw.slug}" is reserved`);
    for (const alias of sw.aliases) {
      const where = `software/${sw.slug}.yaml`;
      if (RESERVED_LABELS.has(alias)) problems.push(`${where}: alias "${alias}" is reserved`);
      else if (owner.has(alias)) problems.push(`${where}: alias "${alias}" is already used by ${owner.get(alias)}`);
      else owner.set(alias, `an alias of "${sw.slug}"`);
    }
  }

  // Vulnerability names (nickname + aliases) double as short URLs: /<name in lowercase>.
  const idsLower = new Set(vulns.map((v) => v.id.toLowerCase()));
  const nameOwner = new Map<string, string>();
  for (const v of vulns) {
    for (const name of vulnNames(v)) {
      const where = `vulns/${v.id}.md`;
      const slug = nameSlug(name);
      if (slug === v.id.toLowerCase()) continue;
      if (!SLUG_RE.test(slug) || slug.startsWith("cve-")) {
        problems.push(`${where}: name "${name}" cannot be used as a short URL (letters, digits and hyphens only)`);
      } else if (slug === "skill") {
        problems.push(`${where}: name "${name}" is reserved`);
      } else if (idsLower.has(slug)) {
        problems.push(`${where}: name "${name}" collides with the id of another entry`);
      } else if (nameOwner.has(slug) && nameOwner.get(slug) !== v.id) {
        problems.push(`${where}: name "${name}" is already used by vulns/${nameOwner.get(slug)}.md`);
      } else {
        nameOwner.set(slug, v.id);
      }
    }
  }

  const ids = new Set<string>();
  for (const v of vulns) {
    const where = `vulns/${v.id}.md`;
    if (ids.has(v.id)) problems.push(`${where}: duplicate id "${v.id}"`);
    ids.add(v.id);
    const seen = new Set<string>();
    for (const s of v.software) {
      if (seen.has(s)) problems.push(`${where}: software "${s}" listed twice`);
      seen.add(s);
      if (!software.has(s)) problems.push(`${where}: unknown software "${s}" (no data/software/${s}.yaml)`);
    }
  }
  return problems;
}
