// Vercel entry: every /api/* request is rewritten here (see vercel.json) with the original path in ?__p=
import handle from "../lib/core.js";

export default {
  async fetch(req: Request): Promise<Response> {
    const u = new URL(req.url);
    const p = u.searchParams.get("__p");
    if (p !== null) {
      u.searchParams.delete("__p");
      u.pathname = "/api/" + p.replace(/^\/+/, "");
      const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer();
      req = new Request(u.toString(), { method: req.method, headers: req.headers, body });
    }
    return handle(req);
  },
};
