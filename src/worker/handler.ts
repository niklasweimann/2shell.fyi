import { resolveRequest, type RouteTable } from "./router.ts";

export interface AssetFetcher {
  fetch(request: Request): Promise<Response>;
}

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};

const HTML_CACHE = "public, max-age=300";

function withHeaders(res: Response, status = res.status, extra: Record<string, string> = {}): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...extra })) headers.set(k, v);
  return new Response(res.body, { status, headers });
}

async function notFound(url: URL, assets: AssetFetcher, method: string): Promise<Response> {
  const page = await assets.fetch(new Request(new URL("/_apex/404.html", url.origin)));
  const ok = page.status === 200;
  const res = ok ? page : new Response("Not found\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } });
  const out = withHeaders(res, 404, { "Cache-Control": "public, max-age=60" });
  out.headers.delete("ETag");
  return method === "HEAD" ? new Response(null, { status: 404, headers: out.headers }) : out;
}

export async function handle(request: Request, assets: AssetFetcher, table: RouteTable): Promise<Response> {
  const url = new URL(request.url);

  if (request.method !== "GET" && request.method !== "HEAD") {
    return withHeaders(new Response("Method not allowed\n", { headers: { Allow: "GET, HEAD" } }), 405);
  }

  const r = resolveRequest(url, table);

  if (r.kind === "redirect") {
    return withHeaders(new Response(null, { headers: { Location: r.location } }), 301, {
      "Cache-Control": "public, max-age=3600",
    });
  }
  if (r.kind === "notfound") return notFound(url, assets, request.method);

  // Pass conditional headers through so ETag revalidation keeps working.
  const headers = new Headers();
  for (const h of ["If-None-Match", "If-Modified-Since"]) {
    const v = request.headers.get(h);
    if (v) headers.set(h, v);
  }
  const res = await assets.fetch(new Request(new URL(r.path, url.origin), { method: request.method, headers }));

  // Never forward the asset layer's redirects: they would expose /_apex or /_hosts.
  if (res.status === 200 || res.status === 304) {
    // Local preview (*.localhost): never cache, so rebuilt pages show up immediately.
    const local = url.hostname === "localhost" || url.hostname.endsWith(".localhost");
    const extra: Record<string, string> = { "Cache-Control": local ? "no-store" : HTML_CACHE };
    if (r.path.endsWith(".md")) {
      extra["Content-Type"] = "text/markdown; charset=utf-8";
      extra["Access-Control-Allow-Origin"] = "*";
    } else if (r.path.endsWith(".xml")) {
      extra["Content-Type"] = "application/xml; charset=utf-8";
    } else if (r.path.endsWith(".txt")) {
      extra["Content-Type"] = "text/plain; charset=utf-8";
    } else if (r.path.endsWith(".html")) {
      extra["Content-Type"] = "text/html; charset=utf-8";
    }
    return withHeaders(res, res.status, extra);
  }
  return notFound(url, assets, request.method);
}
