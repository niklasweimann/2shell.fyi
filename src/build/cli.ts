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
    /** Local preview: links and host routing use http://*.localhost:<port>. Never deploy this build. */
    dev: { type: "boolean", default: false },
    port: { type: "string", default: "8787" },
  },
});

try {
  if (values.check) {
    const d = loadDataset(resolve(values.data));
    console.log(`OK: ${d.software.size} software, ${d.vulns.length} vulnerabilities`);
  } else {
    const r = buildSite({
      dataDir: resolve(values.data),
      outDir: resolve(values.out),
      routesFile: resolve(values.routes),
      dev: values.dev ? { port: values.port } : undefined,
    });
    console.log(`Built ${r.files} files for ${r.routes.hosts.length} software hosts into ${values.out}`);
    if (values.dev) console.log(`Local preview build: open http://localhost:${values.port}/ (do not deploy this build)`);
  }
} catch (e) {
  console.error(e instanceof ValidationError ? e.message : e);
  process.exit(1);
}
