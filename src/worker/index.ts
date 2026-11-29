import routes from "../generated/routes.json";
import { handle } from "./handler.ts";
import type { RouteTable } from "./router.ts";

interface Env {
  ASSETS: Fetcher;
}

export default {
  fetch(request, env) {
    return handle(request, env.ASSETS, routes as RouteTable);
  },
} satisfies ExportedHandler<Env>;
