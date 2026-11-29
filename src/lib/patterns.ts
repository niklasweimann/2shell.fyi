/** Shared patterns, dependency-free so the worker can import them without pulling in zod. */

/** One DNS label, lowercase, no dots. Used for software slugs and aliases. */
export const SLUG_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
/** Vulnerability IDs: an uppercase CVE ID or a slug (not starting with "cve-"). Also the URL path and the file name. */
export const VULN_ID_RE = /^(CVE-\d{4}-\d{4,}|(?!cve-)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)$/;
export const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
