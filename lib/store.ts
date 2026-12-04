// Tiny key-value store on Postgres (Neon on Vercel, or any Postgres), shaped like the old Netlify Blobs API
// so the app code didn't have to change: get / set / setJSON / delete / list({prefix}).
import pg from "pg";

let pool: pg.Pool | null = null;
let ready: Promise<void> | null = null;
function db() {
  if (!pool) {
    const cs = process.env.DATABASE_URL || process.env.POSTGRES_URL || "";
    if (!cs) throw new Error("no database connected (DATABASE_URL is empty)");
    pool = new pg.Pool({ connectionString: cs, max: 4, idleTimeoutMillis: 10_000 });
  }
  if (!ready) ready = pool.query(`create table if not exists kv (k text primary key, j jsonb, b bytea, t timestamptz default now());
    create index if not exists kv_k_prefix on kv (k text_pattern_ops);`).then(() => undefined).catch((e) => { ready = null; throw e; });
  return { pool, ready };
}
async function q(sql: string, args: unknown[] = []) { const { pool, ready } = db(); await ready; return pool.query(sql, args); }

export type Store = ReturnType<typeof getStore>;
export function getStore(_opts?: unknown) {
  return {
    async get(k: string, o: { type?: "json" | "arrayBuffer" | "text" } = {}) {
      const r = await q("select j, b from kv where k = $1", [k]);
      if (!r.rows.length) return null;
      const row = r.rows[0];
      if (o.type === "arrayBuffer") { const buf: Buffer | null = row.b; return buf ? buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) : null; }
      if (o.type === "json") return row.j;
      return row.j == null ? null : JSON.stringify(row.j);
    },
    async setJSON(k: string, v: unknown, o: { onlyIfNew?: boolean } = {}) {
      const j = JSON.stringify(v);
      if (o.onlyIfNew) await q("insert into kv (k, j) values ($1, $2::jsonb) on conflict (k) do nothing", [k, j]);
      else await q("insert into kv (k, j) values ($1, $2::jsonb) on conflict (k) do update set j = excluded.j, b = null, t = now()", [k, j]);
    },
    async set(k: string, data: ArrayBuffer | Uint8Array | string) {
      const buf = typeof data === "string" ? Buffer.from(data) : Buffer.from(data instanceof Uint8Array ? data : new Uint8Array(data));
      await q("insert into kv (k, b) values ($1, $2) on conflict (k) do update set b = excluded.b, j = null, t = now()", [k, buf]);
    },
    async delete(k: string) { await q("delete from kv where k = $1", [k]); },
    async list(o: { prefix?: string } = {}) {
      const p = (o.prefix || "").replace(/[\\%_]/g, (c) => "\\" + c);
      const r = await q("select k from kv where k like $1 order by k", [p + "%"]);
      return { blobs: r.rows.map((row: any) => ({ key: row.k as string })) };
    },
  };
}
