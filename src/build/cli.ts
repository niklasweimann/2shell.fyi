import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { loadDataset, ValidationError } from "../lib/load.ts";
import { buildSite, ROOT } from "./build.ts";

const { values } = parseArgs({
  options: {
    data: { type: "string", default: join(ROOT, "data") },
    out: { type: "string", default: join(ROOT, "dist") },
    routes: { type: "string", default: join(ROOT, "src/generated/routes.json") },
    check: { type: "boolean", default: false },
  },
});

try {
  if (values.check) {
    const d = loadDataset(resolve(values.data));
    console.log(`OK: ${d.software.size} software, ${d.vulns.length} vulnerabilities`);
  } else {
    const r = buildSite({ dataDir: resolve(values.data), outDir: resolve(values.out), routesFile: resolve(values.routes) });
    console.log(`Built ${r.files} files for ${r.routes.hosts.length} software hosts into ${values.out}`);
  }
} catch (e) {
  console.error(e instanceof ValidationError ? e.message : e);
  process.exit(1);
}
