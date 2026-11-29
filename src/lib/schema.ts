import { z } from "zod";

import { SLUG_RE, VULN_ID_RE, CVE_RE } from "./patterns.ts";

export { SLUG_RE, VULN_ID_RE, CVE_RE };
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Labels that can never be a software slug or alias. */
export const RESERVED_LABELS = new Set(["www"]);

const cveId = z.string().regex(CVE_RE, "must be a CVE ID (CVE-YYYY-NNNN)");
const slug = z.string().regex(SLUG_RE, "must match ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ (lowercase, no dots)");

export const httpsUrl = z
  .string()
  .refine((v) => {
    try {
      return new URL(v).protocol === "https:";
    } catch {
      return false;
    }
  }, "must be an absolute https: URL");

const date = z
  .string()
  .regex(DATE_RE, "must be a date YYYY-MM-DD")
  .refine((v) => !Number.isNaN(Date.parse(v)) && new Date(v).toISOString().startsWith(v), "is not a valid date");

export const SoftwareSchema = z.strictObject({
  name: z.string().min(1),
  aliases: z.array(slug).default([]),
  homepage: httpsUrl.optional(),
});

export const VulnSchema = z
  .strictObject({
    id: z.string().regex(VULN_ID_RE, "must be a CVE ID (CVE-YYYY-NNNN) or a lowercase slug"),
    title: z.string().min(1),
    software: z.array(slug).min(1),
    summary: z.string().min(1),
    published: date,
    updated: date,
    references: z.array(httpsUrl).min(1),
    nickname: z.string().min(1).optional(),
    /** Other names in use, e.g. Node2Shell for HTTP2Shell. Each also works as a short URL. */
    aliases: z.array(z.string().min(1)).optional(),
    cve: z
      .union([cveId, z.array(cveId).min(1)])
      .transform((v) => (Array.isArray(v) ? v : [v]))
      .optional(),
    severity: z.enum(["none", "low", "medium", "high", "critical"]).optional(),
    cvss: z
      .strictObject({
        score: z.number().min(0).max(10),
        vector: z.string().regex(/^CVSS:[34]\.\d\/[A-Z:/]+$/, "must be a CVSS v3/v4 vector string"),
      })
      .optional(),
    affected_versions: z.array(z.string().min(1)).optional(),
    fixed_versions: z.array(z.string().min(1)).optional(),
    exploited_in_the_wild: z.union([z.boolean(), z.literal("unknown")]).optional(),
    mitigation: z.string().min(1).optional(),
  })
  .refine((v) => v.updated >= v.published, { message: "updated must not be before published", path: ["updated"] });

export type SoftwareData = z.infer<typeof SoftwareSchema>;
export type VulnData = z.infer<typeof VulnSchema>;

export interface Software extends SoftwareData {
  slug: string;
}

export interface Vuln extends VulnData {
  /** Markdown body, unrendered. */
  body: string;
}
