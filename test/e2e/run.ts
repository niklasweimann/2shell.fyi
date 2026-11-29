/**
 * End-to-end check against a real `wrangler dev` (workerd + the real asset layer
 * with html_handling "none"). Builds the FICTIONAL fixtures, simulates Host headers.
 *
 *   npm run test:e2e
 */
import { spawn, execFileSync } from "node:child_process";
import { request } from "node:http";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "../../src/build/build.ts";

const PORT = Number(process.env.E2E_PORT ?? 8788);

interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function get(host: string, path: string, method = "GET"): Promise<Res> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: PORT, path, method, headers: { Host: host } }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function waitForServer() {
  for (let i = 0; i < 120; i++) {
    try {
      await get("2shell.fyi", "/");
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  throw new Error("wrangler dev did not start");
}

const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `  ${detail}`}`);
  if (!ok) failures.push(name);
}

execFileSync("npx", ["tsx", "src/build/cli.ts", "--data", "test/fixtures/data", "--out", "dist"], {
  cwd: ROOT,
  stdio: "inherit",
});
const css = readdirSync(join(ROOT, "dist/assets")).find((f) => f.startsWith("style."))!;
const js = readdirSync(join(ROOT, "dist/assets")).find((f) => f.startsWith("copy."))!;

const dev = spawn("npx", ["wrangler", "dev", "--port", String(PORT), "--ip", "127.0.0.1", "--infer-origin-from-routes=false"], {
  cwd: ROOT,
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
let log = "";
dev.stdout.on("data", (d) => (log += d));
dev.stderr.on("data", (d) => (log += d));

try {
  await waitForServer();

  const cases: [string, string, string, number, ((r: Res) => boolean)?][] = [
    ["apex", "2shell.fyi", "/", 200, (r) => r.body.includes("Latest vulnerabilities")],
    ["software host", "examplehttpd.2shell.fyi", "/", 200, (r) => r.body.includes("ExampleHTTPd (fictional)")],
    ["detail page", "democms.2shell.fyi", "/CVE-0000-00001", 200, (r) => r.body.includes("Fixture2Shell")],
    ["slug detail page", "democms.2shell.fyi", "/fixture-older", 200],
    ["alias", "exhttpd.2shell.fyi", "/CVE-0000-00001?x=1", 301,
      (r) => r.headers.location === "http://examplehttpd.2shell.fyi/CVE-0000-00001?x=1"],
    ["www", "www.2shell.fyi", "/some/path", 301, (r) => r.headers.location === "http://2shell.fyi/some/path"],
    ["unknown subdomain", "nope.2shell.fyi", "/", 404, (r) => r.body.includes("Not found")],
    ["two-level subdomain", "a.democms.2shell.fyi", "/", 404],
    ["unknown path", "democms.2shell.fyi", "/nope", 404, (r) => r.body.includes("Contribute an entry")],
    ["vuln on wrong host", "examplehttpd.2shell.fyi", "/fixture-older", 404],
    ["apex has no detail pages", "2shell.fyi", "/CVE-0000-00001", 404],
    // internal prefixes must not be reachable nor appear in redirects
    ["internal path (file)", "democms.2shell.fyi", "/_hosts/democms/index.html", 404],
    ["internal path (dir)", "democms.2shell.fyi", "/_hosts/democms/", 404],
    ["internal apex path", "2shell.fyi", "/_apex/", 404],
    ["internal apex index", "2shell.fyi", "/_apex/index.html", 404],
    ["index.html", "democms.2shell.fyi", "/index.html", 404],
    [".html suffix", "democms.2shell.fyi", "/CVE-0000-00001.html", 404],
    ["trailing slash", "democms.2shell.fyi", "/CVE-0000-00001/", 301,
      (r) => r.headers.location === "http://democms.2shell.fyi/CVE-0000-00001"],
    ["lowercase CVE", "democms.2shell.fyi", "/cve-0000-00001", 301,
      (r) => r.headers.location === "http://democms.2shell.fyi/CVE-0000-00001"],
    ["shared stylesheet", "democms.2shell.fyi", `/assets/${css}`, 200,
      (r) => String(r.headers["cache-control"]).includes("immutable")],
    ["favicon", "nope.2shell.fyi", "/assets/favicon.svg", 200],
    ["agent skill", "2shell.fyi", "/skill", 200,
      (r) => String(r.headers["content-type"]).startsWith("text/markdown") && r.body.includes("name: 2shell-fyi")],
    ["skill only on apex", "democms.2shell.fyi", "/skill", 404],
    ["copy script", "2shell.fyi", `/assets/${js}`, 200],
  ];

  for (const [name, host, path, status, extra] of cases) {
    const r = await get(host, path);
    const loc = String(r.headers.location ?? "");
    check(
      `${name}: ${host}${path} -> ${status}`,
      r.status === status && !/_apex|_hosts/.test(loc) && (!extra || extra(r)),
      `got ${r.status} ${loc}`,
    );
  }

  const page = await get("democms.2shell.fyi", "/");
  check("CSP header", String(page.headers["content-security-policy"]).includes("default-src 'none'"));
  check("HSTS includeSubDomains", String(page.headers["strict-transport-security"]).includes("includeSubDomains"));
  check("nosniff", page.headers["x-content-type-options"] === "nosniff");
  check("Referrer-Policy", page.headers["referrer-policy"] === "no-referrer");
  const nf = await get("nope.2shell.fyi", "/");
  check("CSP on 404", String(nf.headers["content-security-policy"]).includes("default-src 'none'"));
  const post = await get("2shell.fyi", "/", "POST");
  check("POST rejected", post.status === 405);
} finally {
  try {
    process.kill(-dev.pid!, "SIGTERM");
  } catch {
    dev.kill("SIGTERM");
  }
}

if (failures.length) {
  console.error(`\n${failures.length} e2e check(s) failed.\n--- wrangler log ---\n${log.slice(-4000)}`);
  process.exit(1);
}
console.log("\nAll e2e checks passed.");
