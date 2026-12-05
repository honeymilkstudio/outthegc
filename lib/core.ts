import { getStore } from "./store.js";
import { waitUntil as vercelWaitUntil } from "@vercel/functions";
import { createRemoteJWKSet, jwtVerify } from "jose";
import nodemailer from "nodemailer";
// keep sending push notifications after the response goes out (Vercel), or just let them run (local)
const context = { waitUntil(p: Promise<unknown>) { try { vercelWaitUntil(p); } catch { p.catch(() => {}); } } };
import webpush from "web-push";
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from "@simplewebauthn/server";

/*
  outthegc — one calendar per person, groups are shared windows into it.

  Blob keys (store "outthegc"):
    u/<uid>                 person: name, days {date: free|maybe}, reactions {planId: down|maybe|pass}, push level
    cred/<credentialId>     passkey: uid, publicKey (b64url), counter, transports
    sess/<hash(token)>      session -> uid
    ch/<id>                 pending passkey challenge (5 min)
    dl/<hash(code)>         "sign in on another device" code -> uid (10 min)
    g/<gid>                 group: name, emoji, photoV, members [uid], admins [uid], inviteHash
    gp/<gid>                group photo (jpeg)
    ug/<uid>/<gid>          membership index
    uf/<uid>/<uid2>         friendship (both directions written)
    fl/<uid>                my "my plans" link code hash
    x/<planId>              plan: owner, kind idea|locked|mine, title, dates, ..., audience {groups, people, friends}
    ox/<owner>/<planId>     index: plans I own
    gx/<gid>/<planId>       index: plans shared with a group
    px/<uid>/<planId>       index: plans shared directly with a person
    fx/<owner>/<planId>     index: plans owner shared with all their friends
    s/<uid>/<hash>          push subscription
    feed/<hash(token)>      calendar feed token -> uid
    _vapid                  push keys

  The rule: you see a plan if you own it, it's shared with a group you're in, with you directly,
  or with "all my friends" by someone you're connected to.
*/

const store = () => getStore({ name: "pullup", consistency: "strong" });
const ID = /^[a-z0-9]{6,32}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const TIME = /^\d{2}:\d{2}$/;
const SLOTS = ["", "morning", "afternoon", "evening", "late"];
const VIBES = ["", "🎉", "✨", "🪩", "❄️", "💖", "🍕", "🎤", "🌿", "🎬", "☕", "🫧"];
const COLORS = ["#ff2e9a", "#1fae4b", "#7a4dff", "#ff7a1a", "#1f6bff", "#c41fd6", "#0f9c9c", "#e0476b"];

const json = (data: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...extra } });
const bad = (msg: string, status = 400) => json({ error: msg }, status);
const str = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const rid = (n = 6) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");
async function sha(s: string) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const b64u = (u8: Uint8Array) => btoa(String.fromCharCode(...u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
const cleanEmoji = (v: unknown) => { const s = str(v, 16); return /^(\p{Extended_Pictographic}|\p{Regional_Indicator})[\p{Extended_Pictographic}\p{Emoji_Modifier}\p{Regional_Indicator}\u200d\ufe0f]*$/u.test(s) ? s : ""; };
const today = () => new Date(Date.now() - 5 * 3600e3).toISOString().slice(0, 10); // close enough to US time for pruning

async function getJ<T = any>(k: string): Promise<T | null> { return (await store().get(k, { type: "json" })) as T | null; }
async function keysUnder(prefix: string) { const { blobs } = await store().list({ prefix }); return blobs.map((b) => b.key.slice(prefix.length)); }

/* ---------------- sessions ---------------- */
async function newSession(uid: string) {
  const tok = rid(24);
  await store().setJSON(`sess/${await sha(tok)}`, { uid, created: Date.now() });
  return tok;
}
async function whoami(req: Request, url: URL) {
  const tok = req.headers.get("x-pu-token") || "";
  if (!tok) return null;
  const s: any = await getJ(`sess/${await sha(tok)}`);
  return s?.uid || null;
}
const rp = (url: URL) => ({ rpID: url.hostname, origin: url.origin });

/* ---------------- recovery codes ---------------- */
// shown once when you make an account. typing it on any device lets you set up a new passkey.
// one-time: using it (or making a new one) turns the old one off.
const WORDS = "PEACH RAVEN MANGO COMET DAISY TULIP MAPLE OTTER PANDA KOALA LEMON MELON BERRY CHERRY OLIVE BASIL HONEY CLOVER AMBER CORAL PEARL RUBY JADE ONYX TOPAZ OPAL LUNA NOVA ORBIT PIXEL DISCO DREAM CLOUD STORM FROST BLAZE EMBER SPARK GLOW NEON VELVET SATIN DENIM LINEN CANDY COCOA LATTE MOCHA CHAI BAGEL WAFFLE NOODLE DUMPLING TACO NACHO PICKLE PEPPER GINGER SUGAR TOFFEE FUDGE MOCHI BOBA SUSHI RAMEN KIWI GUAVA PAPAYA FIG PLUM APRICOT BANANA COCONUT FERN MOSS CEDAR WILLOW LILAC IRIS POPPY ROSE LOTUS ORCHID SUNNY MISTY RAINY BREEZY STARRY COSMIC LUCKY HAPPY COZY ZESTY FIZZY BUBBLY GIGGLE WIGGLE JINGLE BOOGIE GROOVE TANGO SALSA DISCO JAZZ BLUES ROCKET COMET SATURN VENUS MARS PLUTO GALAXY METEOR TIGER LION ZEBRA LLAMA ALPACA BUNNY FOX OWL ROBIN FINCH SWAN DOVE PENGUIN DOLPHIN WHALE SHARK SQUID CRAB".split(" ");
const normRecovery = (s: string) => String(s || "").toUpperCase().replace(/[^A-Z0-9]+/g, "-").replace(/^-|-$/g, "");
async function issueRecovery(uid: string) {
  const s = store(), u: any = await getJ(`u/${uid}`);
  if (u?.rcHash) await s.delete(`rc/${u.rcHash}`);
  const r = crypto.getRandomValues(new Uint32Array(4));
  const code = `${WORDS[r[0] % WORDS.length]}-${WORDS[r[1] % WORDS.length]}-${WORDS[r[2] % WORDS.length]}-${String(r[3] % 10000).padStart(4, "0")}`;
  const h = await sha(code);
  await s.setJSON(`rc/${h}`, { uid, t: Date.now() });
  await s.setJSON(`u/${uid}`, { ...u, rcHash: h });
  return code;
}

/* ---------------- @usernames ----------------
   h/<handle> -> { uid }  (taken)  or  { reserved, by, gid, code }  (saved for a friend by a group creator)
   2-20 chars: a-z 0-9 . _  */
const HANDLE = /^[a-z0-9](?:[a-z0-9._]{0,18}[a-z0-9])?$/;
const normHandle = (v: unknown) => String(v || "").trim().toLowerCase().replace(/^@+/, "");
const RESERVED_WORDS = new Set(["admin", "owner", "wya", "outthegc", "gc", "support", "help", "team", "official", "mod", "root", "api", "null", "undefined"]);
async function handleStatus(h: string) {
  if (!HANDLE.test(h)) return "invalid";
  if (RESERVED_WORDS.has(h)) return "taken";
  const rec: any = await getJ(`h/${h}`);
  if (!rec) return "free";
  return rec.uid ? "taken" : "saved";
}
async function setHandle(uid: string, h: string) {
  const s = store(), u: any = await getJ(`u/${uid}`);
  if (u?.handle && u.handle !== h) await s.delete(`h/${u.handle}`);
  await s.setJSON(`h/${h}`, { uid, t: Date.now() });
  await s.setJSON(`u/${uid}`, { ...u, handle: h });
}

/* ---------------- people / groups helpers ---------------- */
const publicUser = (u: any, visiblePlans?: Set<string>) => ({
  id: u.id, name: u.name, handle: u.handle || "", color: u.color, photoV: u.photoV || 0, days: u.days || {},
  reactions: visiblePlans ? Object.fromEntries(Object.entries(u.reactions || {}).filter(([k]) => visiblePlans.has(k))) : {},
  votes: visiblePlans ? Object.fromEntries(Object.entries(u.votes || {}).filter(([k]) => visiblePlans.has(k))) : {},
});
async function myGroups(uid: string) { return keysUnder(`ug/${uid}/`); }
async function myFriends(uid: string) { return keysUnder(`uf/${uid}/`); }
async function befriend(a: string, b: string) {
  if (a === b) return;
  const s = store(), t = Date.now();
  await Promise.all([s.setJSON(`uf/${a}/${b}`, { t }), s.setJSON(`uf/${b}/${a}`, { t })]);
}

async function joinGroupDirect(gid: string, uid: string, by?: string) {
  const s = store(), g: any = await getJ(`g/${gid}`);
  if (!g) return;
  if (!g.members.includes(uid)) { g.members.push(uid); await s.setJSON(`g/${gid}`, g); }
  await s.setJSON(`ug/${uid}/${gid}`, { t: Date.now() });
  if (by && by !== uid) await befriend(uid, by);
}

/* who can see a plan, as a set of uids (for notifications) */
async function audienceOf(plan: any) {
  const out = new Set<string>([plan.owner]);
  for (const gid of plan.audience?.groups || []) { const g: any = await getJ(`g/${gid}`); (g?.members || []).forEach((m: string) => out.add(m)); }
  (plan.audience?.people || []).forEach((p: string) => out.add(p));
  if (plan.audience?.friends) (await myFriends(plan.owner)).forEach((f) => out.add(f));
  // surprise: people it's kept secret from never get it, not even a notification
  for (const h of plan.audience?.hide || []) if (h !== plan.owner) out.delete(h);
  return out;
}
async function canSee(uid: string, plan: any) {
  if (!plan) return false;
  if (plan.owner === uid) return true;
  if ((plan.audience?.hide || []).includes(uid)) return false; // it's a surprise for them
  if ((plan.audience?.people || []).includes(uid)) return true;
  const gs = new Set(await myGroups(uid));
  if ((plan.audience?.groups || []).some((g: string) => gs.has(g))) return true;
  if (plan.audience?.friends && (await getJ(`uf/${plan.owner}/${uid}`))) return true;
  return false;
}
/* group-shared plans are group property: any member of one of its groups can lock/cancel/edit, like the group chat */
async function canEdit(uid: string, plan: any) {
  if (plan.owner === uid) return true;
  if ((plan.audience?.hide || []).includes(uid)) return false;
  if (plan.kind === "mine") return false;
  const gs = new Set(await myGroups(uid));
  return (plan.audience?.groups || []).some((g: string) => gs.has(g));
}

async function reindex(prev: any, next: any | null) {
  const s = store(), id = (next || prev).id;
  const keysFor = (p: any) => p ? [
    `ox/${p.owner}/${id}`,
    ...(p.audience?.groups || []).map((g: string) => `gx/${g}/${id}`),
    ...(p.audience?.people || []).map((u: string) => `px/${u}/${id}`),
    ...(p.audience?.friends ? [`fx/${p.owner}/${id}`] : []),
  ] : [];
  const before = new Set(keysFor(prev)), after = new Set(keysFor(next));
  await Promise.all([...before].filter((k) => !after.has(k)).map((k) => s.delete(k)));
  await Promise.all([...after].filter((k) => !before.has(k)).map((k) => s.setJSON(k, { t: Date.now() })));
}

async function cleanAudience(uid: string, a: any) {
  const gs = new Set(await myGroups(uid));
  const groups = Array.isArray(a?.groups) ? [...new Set(a.groups.filter((g: unknown) => typeof g === "string" && gs.has(g)))].slice(0, 20) as string[] : [];
  // you can share directly with friends or with anyone you share a group with
  const allowed = new Set(await myFriends(uid));
  for (const g of gs) { const gd: any = await getJ(`g/${g}`); (gd?.members || []).forEach((m: string) => allowed.add(m)); }
  const people = Array.isArray(a?.people) ? [...new Set(a.people.filter((p: unknown) => typeof p === "string" && allowed.has(p as string) && p !== uid))].slice(0, 50) as string[] : [];
  // "keep it a secret from": anyone u could share with (or who's in one of the picked groups)
  const hide = Array.isArray(a?.hide) ? [...new Set(a.hide.filter((p: unknown) => typeof p === "string" && allowed.has(p as string) && p !== uid))].slice(0, 20) as string[] : [];
  return { groups, people: people.filter((p) => !hide.includes(p)), friends: a?.friends === true, hide };
}

function cleanPlan(b: any, id: string, owner: string, audience: any, created: number) {
  const kind = b.kind === "locked" || b.kind === "mine" ? b.kind : "idea";
  let dates: string[] = Array.isArray(b.dates) ? b.dates.filter((d: unknown) => typeof d === "string" && DATE.test(d)) : [];
  dates = [...new Set(dates)].sort().slice(0, kind === "idea" ? 7 : 1);
  const link = str(b.link, 500), tickets = str(b.tickets, 500);
  return {
    id, owner, kind, title: str(b.title, 80), dates,
    slot: SLOTS.includes(b.slot) ? b.slot : "",
    time: typeof b.time === "string" && TIME.test(b.time) ? b.time : "",
    link: /^https:\/\//i.test(link) ? link : "",
    tickets: /^https:\/\//i.test(tickets) ? tickets : "",
    note: str(b.note, 300),
    cancelled: b.cancelled === true,
    image: typeof b.image === "string" && /^https:\/\/[^\s"'<>]{8,700}$/.test(b.image) ? b.image : "",
    vibe: VIBES.includes(b.vibe) ? b.vibe : "",
    voteBy: kind === "idea" && dates.length > 1 && typeof b.voteBy === "string" && DATE.test(b.voteBy) ? b.voteBy : "",
    location: str(b.location, 120),
    audience, created, updated: Date.now(),
  };
}

/* ---------------- push ---------------- */
async function vapid() {
  const s = store();
  let k: any = await getJ("_vapid");
  if (!k) { await s.setJSON("_vapid", webpush.generateVAPIDKeys(), { onlyIfNew: true }); k = await getJ("_vapid"); }
  return k as { publicKey: string; privateKey: string };
}
async function notify(uids: Set<string>, by: string, title: string, body: string, locked: boolean, url: string) {
  const s = store(), keys = await vapid();
  for (const uid of uids) {
    if (uid === by) continue;
    const u: any = await getJ(`u/${uid}`);
    if (!u || u.push === "off" || (u.push === "locked" && !locked)) continue;
    const { blobs } = await s.list({ prefix: `s/${uid}/` });
    await Promise.all(blobs.map(async (b) => {
      const rec: any = await getJ(b.key);
      if (!rec) return;
      try {
        await webpush.sendNotification(rec.sub, JSON.stringify({ title, body, url, tag: url }), {
          vapidDetails: { subject: "https://outthegc.vercel.app", publicKey: keys.publicKey, privateKey: keys.privateKey }, TTL: 86400,
        });
      } catch (e: any) { if (e?.statusCode === 404 || e?.statusCode === 410) await s.delete(b.key); else console.error("push", e?.statusCode); }
    }));
  }
}
const shortDate = (k: string) => { const [y, m, d] = k.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" }).toLowerCase(); };
async function describe(prev: any, next: any, byName: string) {
  // title reads like the group chat the plan lives in
  let where = "outthegc";
  if (next.audience?.groups?.length) { const g: any = await getJ(`g/${next.audience.groups[0]}`); if (g) where = `${g.emoji ? g.emoji + " " : ""}${g.name}`; }
  const n = byName || "someone", d = next.dates[0] ? shortDate(next.dates[0]) : "";
  if (next.cancelled && !prev?.cancelled) return { title: where, body: `cancelled ✕ ${next.title} on ${d} is off`, locked: true };
  if (prev?.cancelled && !next.cancelled) return { title: where, body: `it's back on ✦ ${next.title} · ${d}`, locked: true };
  if (next.kind === "mine" && !prev) return { title: where, body: `${n} has plans: ${next.title} · ${d}. wanna come?`, locked: false };
  if (next.kind === "locked" && prev?.kind === "mine") return { title: where, body: `${n} is joining ${next.title} · ${d}. it's a group thing now ✦`, locked: true };
  if (next.kind === "locked" && prev?.kind !== "locked") return { title: where, body: `it's happening ✦ ${next.title} · ${d}${next.tickets ? " · grab tickets" : next.link ? " · rsvp at the link" : ""}`, locked: true };
  if (!prev && next.kind === "idea") return { title: where, body: next.dates.length > 1 ? `${n} floated ${next.title}: which day works? ${next.dates.map((x: string) => shortDate(x).split(",")[0] + " " + Number(x.slice(5, 7)) + "/" + Number(x.slice(8))).join(", ")}${next.voteBy ? " · vote by " + shortDate(next.voteBy).split(",")[0] : ""}` : `${n} floated an idea: ${next.title}? · ${d}`, locked: false };
  return null;
}


/* ---------------- day voting ---------------- */
const planUrl = (p: any) => p.audience?.groups?.[0] ? `/g/${p.audience.groups[0]}${p.kind === "idea" && p.dates.length > 1 ? "?v=" + p.id : ""}` : "/";
const dayName = (k: string) => shortDate(k).split(",")[0];
async function tally(plan: any) {
  const who = await audienceOf(plan); who.add(plan.owner);
  const users = (await Promise.all([...who].map((u) => getJ(`u/${u}`)))).filter(Boolean) as any[];
  const counts: Record<string, number> = {}, free: Record<string, number> = {}, voters: Record<string, string[]> = {};
  plan.dates.forEach((d: string) => { counts[d] = 0; free[d] = 0; voters[d] = []; });
  for (const u of users) {
    const v: string[] = (u.votes || {})[plan.id] || [];
    for (const d of v) if (d in counts) { counts[d]++; voters[d].push(u.id); }
    for (const d of plan.dates) if ((u.days || {})[d] === "free") free[d]++;
  }
  const order = [...plan.dates].sort((a: string, b: string) => counts[b] - counts[a] || free[b] - free[a] || a.localeCompare(b));
  return { users, counts, voters, top: order[0], voted: users.filter((u) => ((u.votes || {})[plan.id] || []).length).map((u) => u.id) };
}
async function lockPlan(plan: any, day: string, byUid: string, auto: boolean) {
  const s = store();
  if (plan.kind !== "idea" || !plan.dates.includes(day)) return plan;
  const t = await tally(plan);
  const next = { ...plan, kind: "locked", dates: [day], voteBy: "", updated: Date.now(), lockedFrom: plan.dates };
  await s.setJSON(`x/${plan.id}`, next); await reindex(plan, next);
  // the people who picked the winning day are going
  for (const uid of t.voters[day] || []) {
    const u: any = await getJ(`u/${uid}`); if (!u) continue;
    if (!(u.reactions || {})[plan.id]) await s.setJSON(`u/${uid}`, { ...u, reactions: { ...(u.reactions || {}), [plan.id]: "down" } });
  }
  const n = (t.counts[day] || 0);
  const who = await audienceOf(next);
  await notify(who, auto ? "" : byUid, `🔒 ${dayName(day)} it is!`, `${next.title} is locked in for ${shortDate(day)}${next.slot ? ", " + next.slot : ""}. ${n} voted for it. ur in?`, true, next.audience?.groups?.[0] ? `/g/${next.audience.groups[0]}` : "/");
  return next;
}
async function runCron(kind: string) {
  const s = store(), now = today(); let n = 0;
  for (const id of await keysUnder("x/")) {
    const p: any = await getJ(`x/${id}`);
    if (!p || p.kind !== "idea" || !p.voteBy || p.cancelled) continue;
    if (kind === "lock" && p.voteBy <= now) { const t = await tally(p); await lockPlan(p, t.top, "", true); n++; }
    else if (kind === "remind" && p.voteBy === now && p.remindedFor !== now) {
      const t = await tally(p);
      await s.setJSON(`x/${id}`, { ...p, remindedFor: now });
      const who = await audienceOf(p); t.voted.forEach((v) => who.delete(v));
      await notify(who, "", "⏰ voting closes tonight", `${p.title}: ${dayName(t.top)} ${Number(t.top.slice(5, 7))}/${Number(t.top.slice(8))} is winning. last call to vote`, false, planUrl(p)); n++;
    }
  }
  return n;
}
/* ---------------- link previews for shared links ---------------- */
let shellCache: { html: string; t: number } | null = null;
const escH = (v: string) => String(v).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
async function sharePage(url: URL, gid: string) {
  if (!shellCache || Date.now() - shellCache.t > 300000) { const r = await fetch(`${url.origin}/index.html`); shellCache = { html: await r.text(), t: Date.now() }; }
  let html = shellCache.html;
  const g: any = ID.test(gid) ? await getJ(`g/${gid}`) : null;
  const okInvite = g && g.inviteHash && (await sha(url.searchParams.get("i") || "")) === g.inviteHash;
  let title = "", desc = "", img = "";
  if (g && okInvite) {
    const gname = `${g.emoji ? g.emoji + " " : ""}${g.name}`;
    const vid = url.searchParams.get("v") || "";
    const p: any = ID.test(vid) ? await getJ(`x/${vid}`) : null;
    if (p && !p.cancelled && (p.audience?.groups || []).includes(gid) && !(p.audience?.hide || []).length) {
      const t = await tally(p);
      if (p.kind === "idea" && p.dates.length > 1) {
        title = `${p.vibe ? p.vibe + " " : ""}${p.title}? · which day works?`;
        desc = `${p.dates.map((d: string) => dayName(d) + " " + Number(d.slice(5, 7)) + "/" + Number(d.slice(8))).join(" · ")} · ${t.voted.length} voted${p.voteBy ? " · vote by " + dayName(p.voteBy) : ""}`;
      } else {
        const going = new Set<string>([p.owner]); t.users.forEach((u) => { if ((u.reactions || {})[p.id] === "down") going.add(u.id); });
        title = `${p.vibe ? p.vibe + " " : ""}${p.title} · ${shortDate(p.dates[0])}`;
        desc = `${going.size} pulling up · tap to say ur in · ${gname}`;
      }
      img = p.photoV ? `${url.origin}/api/plans/${p.id}/photo?v=${p.photoV}` : p.image || "";
    } else {
      const names = (await Promise.all(g.members.slice(0, 3).map((m: string) => getJ(`u/${m}`)))).filter(Boolean).map((u: any) => u.name);
      title = `join ${gname} on outthegc`;
      desc = `${names.join(", ")}${g.members.length > 3 ? ` +${g.members.length - 3}` : ""} ${g.members.length === 1 ? "is" : "are"} planning here. tap the days ur free.`;
    }
    if (!img && g.photoV) img = `${url.origin}/api/g/${g.id}/photo?v=${g.photoV}`;
  }
  if (title) {
    html = html.replace(/<meta property="og:title" content="[^"]*">/, `<meta property="og:title" content="${escH(title)}">`)
      .replace(/<meta property="og:description" content="[^"]*">/, `<meta property="og:description" content="${escH(desc)}">`)
      .replace(/<meta property="og:url" content="[^"]*">/, `<meta property="og:url" content="${escH(url.origin + url.pathname)}">`);
    if (img) html = html.replace(/<meta property="og:image" content="[^"]*">/, `<meta property="og:image" content="${escH(img)}">`).replace(/<meta name="twitter:image" content="[^"]*">/, `<meta name="twitter:image" content="${escH(img)}">`).replace(/<meta property="og:image:width"[^>]*>\s*<meta property="og:image:height"[^>]*>/, "");
  }
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=0, s-maxage=60" } });
}
/* ---------------- event link preview ----------------
   Reads only what a page publishes for link previews (Open Graph / Twitter tags) and
   schema.org Event data (what pages publish for search engines). Same thing iMessage or
   Slack show when you paste a link. No logged-in data, no guest lists, no app internals.
   Only well-known event sites, so the server can't be pointed at random addresses. */
const EVENT_HOSTS = ["partiful.com", "partiful.co", "eventbrite.com", "lu.ma", "luma.com", "dice.fm", "ticketmaster.com", "livenation.com", "posh.vip", "ra.co", "shotgun.live", "seetickets.us", "axs.com", "tixr.com", "eventbrite.co.uk", "meetup.com", "facebook.com", "fb.me", "universe.com", "withfriends.co", "songkick.com", "bandsintown.com", "etix.com", "eventim.com", "tock.com", "resy.com", "opentable.com"];
const okHost = (h: string) => EVENT_HOSTS.some((d) => h === d || h.endsWith("." + d));
const unent = (s: string) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&#x27;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
async function unfurl(raw: string) {
  let u: URL; try { u = new URL(raw); } catch { throw new Error("that's not a link"); }
  let res: Response | null = null;
  for (let hop = 0; hop < 4; hop++) {
    if (u.protocol !== "https:" || !okHost(u.hostname)) throw new Error("auto-fill works for links from event sites like partiful, eventbrite, luma or dice. u can still paste any link, just fill in the rest by hand.");
    res = await fetch(u.toString(), { redirect: "manual", headers: { "user-agent": "Mozilla/5.0 (compatible; link preview)", accept: "text/html" }, signal: AbortSignal.timeout(8000) });
    if (res.status >= 300 && res.status < 400 && res.headers.get("location")) { u = new URL(res.headers.get("location")!, u); continue; }
    break;
  }
  if (!res || !res.ok) throw new Error("couldn't open that page, fill it in by hand");
  const html = (await res.text()).slice(0, 2_000_000);
  const meta = (p: string) => { const m = html.match(new RegExp(`<meta[^>]+(?:property|name)=["']${p}["'][^>]+content=["']([^"']*)["']`, "i")) || html.match(new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]+(?:property|name)=["']${p}["']`, "i")); return m ? unent(m[1]) : ""; };
  let ld: any = null;
  const isEvent = (x: any) => x && /Event$/.test(String(x["@type"] || ""));
  for (const m of html.matchAll(/<script[^>]*application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)) {
    try { const j = JSON.parse(m[1]); const arr = Array.isArray(j) ? j : j["@graph"] || [j]; ld = arr.find(isEvent) || ld; } catch {}
  }
  const site = meta("og:site_name");
  const title = str((ld?.name || meta("og:title") || meta("twitter:title")).replace(new RegExp(`\\s*[|·–-]\\s*${site ? site.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : "Partiful"}\\s*$`, "i"), ""), 80);
  const loc = typeof ld?.location === "string" ? ld.location : ld?.location?.name || "";
  const img = meta("og:image") || meta("twitter:image") || (typeof ld?.image === "string" ? ld.image : Array.isArray(ld?.image) ? ld.image[0] : "");
  const cancelled = /EventCancelled/i.test(ld?.eventStatus || "");
  const offers = Array.isArray(ld?.offers) ? ld.offers[0] : ld?.offers;
  const ticketish = /eventbrite|dice\.fm|ticketmaster|livenation|axs|tixr|seetickets|shotgun|etix|eventim|ra\.co|posh|universe/i.test(u.hostname) || !!offers?.price;
  if (!title) throw new Error("that page didn't share any details, so fill it in by hand");
  return { url: u.toString(), site: site || u.hostname.replace(/^www\./, ""), title, start: typeof ld?.startDate === "string" ? ld.startDate : "", location: str(loc, 120), image: /^https:\/\//.test(img) ? img : "", cancelled, tickets: ticketish };
}

/* ---------------- calendar feed ---------------- */
const icsEsc = (s: string) => String(s).replace(/\\/g, "\\\\").replace(/;/g, "\\;").replace(/,/g, "\\,").replace(/\r?\n/g, "\\n");
const fold = (line: string) => { const out = []; let l = line; while (l.length > 74) { out.push(l.slice(0, 74)); l = " " + l.slice(74); } out.push(l); return out.join("\r\n"); };
const ymd = (k: string) => k.replace(/-/g, "");
const nextDay = (k: string) => { const [y, m, d] = k.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d + 1)).toISOString().slice(0, 10).replace(/-/g, ""); };
const stamp = (ms: number) => new Date(ms).toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
function buildIcs(name: string, plans: any[], names: Record<string, string>, me: any, site: string) {
  const L = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//outthegc//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH", `X-WR-CALNAME:${icsEsc(name)}`, "REFRESH-INTERVAL;VALUE=DURATION:PT1H", "X-PUBLISHED-TTL:PT1H"];
  for (const p of plans) {
    // your feed: group plans that are locked in, plus your own plans; plans you said "can't" to are left out
    if (!p.dates?.length || p.kind === "idea") continue;
    if (p.kind === "mine" && p.owner !== me.id) continue;
    if ((me.reactions || {})[p.id] === "pass") continue;
    const d = p.dates[0];
    const desc = [p.owner && names[p.owner] ? `${names[p.owner]}'s plan` : "", p.note || "", p.link ? `rsvp: ${p.link}` : "", site].filter(Boolean).join("\n");
    L.push("BEGIN:VEVENT", `UID:${p.id}@wya`, `DTSTAMP:${stamp(p.updated || Date.now())}`, `SEQUENCE:${Math.floor((p.updated || 0) / 1000) % 2147483647}`);
    if (p.time) {
      const [h, mi] = p.time.split(":").map(Number), eh = h + 2, mm = String(mi).padStart(2, "0");
      L.push(`DTSTART:${ymd(d)}T${p.time.replace(":", "")}00`, `DTEND:${eh >= 24 ? nextDay(d) + "T" + String(eh - 24).padStart(2, "0") : ymd(d) + "T" + String(eh).padStart(2, "0")}${mm}00`);
    } else L.push(`DTSTART;VALUE=DATE:${ymd(d)}`, `DTEND;VALUE=DATE:${nextDay(d)}`);
    L.push(`SUMMARY:${icsEsc((p.cancelled ? "cancelled: " : "") + p.title)}`, `DESCRIPTION:${icsEsc(desc)}`, `STATUS:${p.cancelled ? "CANCELLED" : "CONFIRMED"}`);
    if (p.link) L.push(`URL:${icsEsc(p.link)}`);
    if (p.location) L.push(`LOCATION:${icsEsc(p.location)}`);
    L.push("END:VEVENT");
  }
  L.push("END:VCALENDAR");
  return L.map(fold).join("\r\n") + "\r\n";
}

/* ---------------- owner fixes: merge duplicates, delete people ---------------- */
// move everything from one account into another: groups, friends, plans, free days, passkeys, sessions
async function mergeUsers(from: string, into: string) {
  const s = store();
  const A: any = await getJ(`u/${from}`), B: any = await getJ(`u/${into}`);
  for (const gid of await keysUnder(`ug/${from}/`)) {
    const g: any = await getJ(`g/${gid}`);
    if (g) {
      g.members = [...new Set(g.members.map((m: string) => (m === from ? into : m)))];
      g.admins = [...new Set(g.admins.map((m: string) => (m === from ? into : m)))];
      await s.setJSON(`g/${gid}`, g); await s.setJSON(`ug/${into}/${gid}`, { t: Date.now() });
    }
    await s.delete(`ug/${from}/${gid}`);
  }
  for (const f of await keysUnder(`uf/${from}/`)) { await s.delete(`uf/${from}/${f}`); await s.delete(`uf/${f}/${from}`); if (f !== into) await befriend(into, f); }
  const planIds = new Set([...(await keysUnder(`ox/${from}/`)), ...(await keysUnder(`px/${from}/`))]);
  for (const pid of planIds) {
    const p: any = await getJ(`x/${pid}`); if (!p) continue;
    const next = { ...p, owner: p.owner === from ? into : p.owner, audience: { ...p.audience, people: [...new Set((p.audience?.people || []).map((x: string) => (x === from ? into : x)))].filter((x) => x !== (p.owner === from ? into : p.owner)) } };
    await s.setJSON(`x/${pid}`, next); await reindex(p, next);
  }
  if (A.handle) { if (!B.handle) { B.handle = A.handle; await s.setJSON(`h/${A.handle}`, { uid: into, t: Date.now() }); } else await s.delete(`h/${A.handle}`); }
  if (A.email) { if (!B.email) { B.email = A.email; await s.setJSON(`em/${await sha(A.email)}`, { uid: into, t: Date.now() }); } else await s.delete(`em/${await sha(A.email)}`); }
  if (A.googleSub) { if (!B.googleSub) { B.googleSub = A.googleSub; B.googleEmail = A.googleEmail; await s.setJSON(`gs/${A.googleSub}`, { uid: into, t: Date.now() }); } else await s.delete(`gs/${A.googleSub}`); }
  B.days = { ...(A.days || {}), ...(B.days || {}) };
  B.reactions = { ...(A.reactions || {}), ...(B.reactions || {}) };
  await s.setJSON(`u/${into}`, B);
  for (const k of await keysUnder("cred/")) { const c: any = await getJ(`cred/${k}`); if (c?.uid === from) await s.setJSON(`cred/${k}`, { ...c, uid: into }); }
  for (const k of await keysUnder("sess/")) { const c: any = await getJ(`sess/${k}`); if (c?.uid === from) await s.setJSON(`sess/${k}`, { ...c, uid: into }); }
  for (const k of await keysUnder(`s/${from}/`)) { const c = await getJ(`s/${from}/${k}`); if (c) await s.setJSON(`s/${into}/${k}`, c); await s.delete(`s/${from}/${k}`); }
  if (A.rcHash) await s.delete(`rc/${A.rcHash}`);
  await s.delete(`fl/${from}`); await s.delete(`u/${from}`);
}
async function deleteUser(uid: string) {
  const s = store();
  for (const gid of await keysUnder(`ug/${uid}/`)) {
    const g: any = await getJ(`g/${gid}`);
    if (g) { g.members = g.members.filter((m: string) => m !== uid); g.admins = g.admins.filter((m: string) => m !== uid); if (!g.admins.length && g.members.length) g.admins = [g.members[0]]; await s.setJSON(`g/${gid}`, g); }
    await s.delete(`ug/${uid}/${gid}`);
  }
  for (const f of await keysUnder(`uf/${uid}/`)) { await s.delete(`uf/${uid}/${f}`); await s.delete(`uf/${f}/${uid}`); }
  for (const pid of await keysUnder(`ox/${uid}/`)) { const p: any = await getJ(`x/${pid}`); if (p) { await s.delete(`x/${pid}`); await reindex(p, null); } }
  for (const pid of await keysUnder(`px/${uid}/`)) { const p: any = await getJ(`x/${pid}`); if (p) { const next = { ...p, audience: { ...p.audience, people: p.audience.people.filter((x: string) => x !== uid) } }; await s.setJSON(`x/${pid}`, next); await reindex(p, next); } }
  for (const k of await keysUnder("cred/")) { const c: any = await getJ(`cred/${k}`); if (c?.uid === uid) await s.delete(`cred/${k}`); }
  for (const k of await keysUnder("sess/")) { const c: any = await getJ(`sess/${k}`); if (c?.uid === uid) await s.delete(`sess/${k}`); }
  for (const k of await keysUnder(`s/${uid}/`)) await s.delete(`s/${uid}/${k}`);
  const u: any = await getJ(`u/${uid}`); if (u?.rcHash) await s.delete(`rc/${u.rcHash}`); if (u?.handle) await s.delete(`h/${u.handle}`);
  if (u?.email) await s.delete(`em/${await sha(u.email)}`); if (u?.googleSub) await s.delete(`gs/${u.googleSub}`);
  await s.delete(`up/${uid}`);
  await s.delete(`fl/${uid}`); await s.delete(`u/${uid}`);
}


/* ---------------- other ways in: google + email codes ---------------- */
// public by design (google shows it in every sign-in button); env can override
const GOOGLE_ID = () => process.env.GOOGLE_CLIENT_ID || "724987703181-kb8da0moqtese3b166ijif4sbqjmt1m5.apps.googleusercontent.com";
// email codes go out through resend (needs ur own domain) or a gmail account with an app password
const GMAIL_USER = () => (process.env.GMAIL_USER || "").trim();
const GMAIL_PASS = () => (process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, "");
const MAIL_KEY = () => process.env.RESEND_API_KEY || (GMAIL_USER() && GMAIL_PASS() ? "gmail" : "");
const MAIL_FROM = () => process.env.EMAIL_FROM || (GMAIL_USER() ? `outthegc <${GMAIL_USER()}>` : "");
let gmailT: ReturnType<typeof nodemailer.createTransport> | null = null;
async function sendMail(to: string, subject: string, text: string, html: string) {
  if (process.env.RESEND_API_KEY) {
    const r = await fetch("https://api.resend.com/emails", { method: "POST", headers: { authorization: `Bearer ${process.env.RESEND_API_KEY}`, "content-type": "application/json" }, body: JSON.stringify({ from: MAIL_FROM(), to: [to], subject, text, html }) });
    if (!r.ok) { console.error("resend", r.status, await r.text().catch(() => "")); throw new Error("couldn't send the email. try again in a sec."); }
    return;
  }
  gmailT ||= nodemailer.createTransport({ host: "smtp.gmail.com", port: 465, secure: true, auth: { user: GMAIL_USER(), pass: GMAIL_PASS() } });
  try { await gmailT.sendMail({ from: MAIL_FROM(), to, subject, text, html }); }
  catch (e) { console.error("gmail", e); throw new Error("couldn't send the email. try again in a sec."); }
}
const EMAIL_RE = /^[^\s@<>,;"]+@[^\s@<>,;"]+\.[a-z]{2,}$/i;
const normEmail = (e: unknown) => String(e || "").trim().toLowerCase().slice(0, 120);
let gJwks: ReturnType<typeof createRemoteJWKSet> | null = null;
async function verifyGoogle(credential: unknown) {
  if (!GOOGLE_ID()) throw new Error("google sign-in isn't set up yet");
  gJwks ||= createRemoteJWKSet(new URL("https://www.googleapis.com/oauth2/v3/certs"));
  const { payload } = await jwtVerify(String(credential || ""), gJwks, { issuer: ["https://accounts.google.com", "accounts.google.com"], audience: GOOGLE_ID() });
  if (!payload.sub) throw new Error("bad google token");
  return { sub: String(payload.sub), email: payload.email_verified ? normEmail(payload.email) : "", name: String((payload as any).given_name || (payload as any).name || "").slice(0, 30) };
}
// check a new person's name + username (same rules as passkey sign-up). returns an error string or the profile
async function checkNewProfile(body: any): Promise<string | { name: string; handle: string; claim: any }> {
  const name = String(body.name || "").trim().slice(0, 30);
  if (!name) return "type ur name first";
  const handle = normHandle(body.handle);
  if (!HANDLE.test(handle)) return "usernames are 2-20 letters, numbers, dots or underscores";
  const st = await handleStatus(handle);
  let claim: any = null;
  if (st === "saved") {
    const rec: any = await getJ(`h/${handle}`);
    if (!body.claim || String(body.claim).slice(0, 64) !== rec.code) return `@${handle} is saved for someone. pick another one, or use the link they sent u.`;
    claim = { gid: rec.gid, by: rec.by };
  } else if (st !== "free") return `@${handle} is taken. try another one.`;
  return { name, handle, claim };
}
async function createPerson(p: { name: string; handle: string; claim: any }, extra: Record<string, unknown> = {}) {
  const uid = rid(6);
  const color = COLORS[parseInt((await sha(uid)).slice(0, 6), 16) % COLORS.length];
  await store().setJSON(`u/${uid}`, { id: uid, name: p.name, color, days: {}, reactions: {}, push: "all", created: Date.now(), ...extra });
  await setHandle(uid, p.handle);
  if (p.claim?.gid) await joinGroupDirect(p.claim.gid, uid, p.claim.by);
  return uid;
}
async function linkEmail(uid: string, email: string) {
  const s = store(); const k = `em/${await sha(email)}`;
  const cur: any = await getJ(k); if (cur && cur.uid !== uid) return false;
  const u: any = await getJ(`u/${uid}`); if (!u) return false;
  if (u.email && u.email !== email) await s.delete(`em/${await sha(u.email)}`);
  await s.setJSON(k, { uid, t: Date.now() }); u.email = email; await s.setJSON(`u/${uid}`, u); return true;
}
async function linkGoogle(uid: string, g: { sub: string; email: string }) {
  const s = store(); const cur: any = await getJ(`gs/${g.sub}`); if (cur && cur.uid !== uid) return false;
  const u: any = await getJ(`u/${uid}`); if (!u) return false;
  if (u.googleSub && u.googleSub !== g.sub) await s.delete(`gs/${u.googleSub}`);
  await s.setJSON(`gs/${g.sub}`, { uid, t: Date.now() }); u.googleSub = g.sub; u.googleEmail = g.email; await s.setJSON(`u/${uid}`, u);
  if (g.email && !u.email) await linkEmail(uid, g.email);
  return true;
}
// a short-lived, few-tries code; limits so nobody can spam someone's inbox
async function startEmailCode(email: string, ip: string, purpose: string) {
  if (!MAIL_KEY() || !MAIL_FROM()) throw new Error("email sign-in isn't set up yet");
  if (!EMAIL_RE.test(email)) throw new Error("that email doesn't look right");
  const s = store(); const eh = await sha(email); const now = Date.now();
  for (const [k, max] of [[`er/${eh}`, 5], [`eri/${await sha(ip || "?")}`, 25]] as const) {
    const r: any = (await getJ(k)) || { n: 0, t: now };
    if (now - r.t > 3600_000) { r.n = 0; r.t = now; }
    if (r.n >= max) throw new Error("too many codes. wait a bit and try again.");
    r.n++; await s.setJSON(k, r);
  }
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0");
  await s.setJSON(`ec/${eh}`, { h: await sha(code + eh + purpose), exp: now + 10 * 60_000, tries: 0 });
  await sendMail(email, `${code} is ur outthegc code`,
    `ur outthegc code is ${code}\n\nit works for 10 minutes. if u didn't ask for this, ignore it.`,
    `<div style="font-family:system-ui,sans-serif;max-width:420px;margin:auto;padding:24px;color:#160b12"><p style="font-size:15px;margin:0 0 12px">ur outthegc code:</p><p style="font-size:40px;font-weight:800;letter-spacing:.18em;margin:0 0 16px;color:#1c0a14">${code}</p><p style="font-size:13px;color:#6d6470;margin:0">it works for 10 minutes. if u didn't ask for this, just ignore it.</p></div>`);
}
async function checkEmailCode(email: string, code: string, purpose: string, consume: boolean) {
  const s = store(); const eh = await sha(email); const k = `ec/${eh}`;
  const ec: any = await getJ(k);
  if (!ec || Date.now() > ec.exp) return "that code expired. send a new one.";
  if (ec.tries >= 5) { await s.delete(k); return "too many tries. send a new code."; }
  if (ec.h !== await sha(String(code || "").replace(/\D/g, "") + eh + purpose)) { ec.tries++; await s.setJSON(k, ec); return "that code didn't match. check the email again."; }
  if (consume) await s.delete(k);
  return "";
}

/* ---------------- everything one person can see ---------------- */
async function snapshot(uid: string) {
  const me: any = await getJ(`u/${uid}`);
  const gids = await myGroups(uid);
  const fids = await myFriends(uid);
  const groups = (await Promise.all(gids.map((g) => getJ(`g/${g}`)))).filter(Boolean) as any[];
  const planIds = new Set<string>();
  const lists = await Promise.all([
    keysUnder(`ox/${uid}/`), keysUnder(`px/${uid}/`),
    ...gids.map((g) => keysUnder(`gx/${g}/`)),
    ...fids.map((f) => keysUnder(`fx/${f}/`)),
  ]);
  lists.flat().forEach((k) => planIds.add(k));
  const cutoff = (() => { const d = new Date(); d.setDate(d.getDate() - 45); return d.toISOString().slice(0, 10); })();
  const plans = ((await Promise.all([...planIds].map((p) => getJ(`x/${p}`)))).filter(Boolean) as any[])
    .filter((p) => p.dates?.some((d: string) => d >= cutoff))
    .filter((p) => p.owner === uid || !(p.audience?.hide || []).includes(uid)); // surprises stay hidden from the person they're for
  for (let i = 0; i < plans.length; i++) { const p = plans[i]; if (p.kind === "idea" && p.voteBy && p.voteBy < today() && !p.cancelled) { try { plans[i] = await lockPlan(p, (await tally(p)).top, "", true); } catch (e) { console.error(e); } } }
  const visible = new Set(plans.map((p) => p.id));
  const uids = new Set<string>([uid, ...fids]);
  groups.forEach((g) => g.members.forEach((m: string) => uids.add(m)));
  // people invited to the same plan see each other's names, like a guest list
  plans.forEach((p) => { uids.add(p.owner); (p.audience?.people || []).forEach((x: string) => uids.add(x)); });
  const people = (await Promise.all([...uids].map((u) => getJ(`u/${u}`)))).filter(Boolean).map((u: any) => publicUser(u, visible));
  return {
    me: { id: me.id, name: me.name, handle: me.handle || "", color: me.color, photoV: me.photoV || 0, days: me.days || {}, reactions: me.reactions || {}, votes: me.votes || {}, push: me.push || "all" },
    groups: await Promise.all(groups.map(async (g) => ({ id: g.id, name: g.name, emoji: g.emoji || "", photoV: g.photoV || 0, members: g.members, admins: g.admins, created: g.created,
      jar: ((await Promise.all((await keysUnder(`jar/${g.id}/`)).map((k) => getJ(`jar/${g.id}/${k}`)))).filter((x: any) => x && !x.used) as any[]).sort((a, b) => (b.fire?.length || 0) - (a.fire?.length || 0) || b.t - a.t) }))),
    friends: fids, people, plans,
  };
}

export default async function handle(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const parts = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean);
  const method = req.method;
  // quick status check: is the database connected? (says yes/no only, never the connection details)
  if (parts[0] === "health") {
    const hasDb = !!(process.env.DATABASE_URL || process.env.POSTGRES_URL);
    let dbOk = false, why = "";
    if (hasDb) { try { await store().get("_health", { type: "json" }); dbOk = true; } catch (e: any) { why = String(e?.code || e?.name || "error"); } }
    return new Response(JSON.stringify({ app: "ok", database_connected: hasDb, database_working: dbOk, problem: why || undefined }), { headers: { "content-type": "application/json" } });
  }
  let body: any = {};
  if (method === "POST") {
    try { body = await req.json(); } catch { return bad("bad json"); }
    if (!body || typeof body !== "object") return bad("bad json");
  }
  const s = store();
  const [a, b, c, d] = parts;

  try {
  /* ---------- public bits ---------- */
  if (a === "pushkey" && method === "GET") return json({ key: (await vapid()).publicKey });

  if (a === "page" && b === "g" && c && method === "GET") return sharePage(url, c);
  if (a === "cron" && (b === "lock" || b === "remind") && method === "GET") {
    const sec = process.env.CRON_SECRET;
    if (sec && req.headers.get("authorization") !== `Bearer ${sec}`) return bad("nope", 401);
    return json({ ok: true, n: await runCron(b) });
  }
  if (a === "plans" && c === "photo" && method === "GET" && ID.test(b || "")) {
    const img = await s.get(`xp/${b}`, { type: "arrayBuffer" });
    if (!img) return bad("no photo", 404);
    return new Response(img, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
  }
  if (a === "u" && c === "photo" && method === "GET" && ID.test(b || "")) {
    const img = await s.get(`up/${b}`, { type: "arrayBuffer" });
    if (!img) return bad("no photo", 404);
    return new Response(img, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
  }
  if (a === "g" && c === "photo" && method === "GET") {
    const img = await s.get(`gp/${b}`, { type: "arrayBuffer" });
    if (!img) return bad("no photo", 404);
    return new Response(img, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
  }
  // what a join link shows before you sign in: just the name, photo and how many people
  if (a === "g" && c === "preview" && method === "GET") {
    const g: any = await getJ(`g/${b}`);
    if (!g || !g.inviteHash || (await sha(url.searchParams.get("i") || "")) !== g.inviteHash) return bad("that invite link doesn't work anymore. ask for a new one.", 404);
    return json({ id: g.id, name: g.name, emoji: g.emoji || "", photoV: g.photoV || 0, count: g.members.length });
  }
  if (a === "handle" && b && method === "GET") return json({ status: await handleStatus(normHandle(b)) });
  if (a === "c" && b && c === "preview" && method === "GET") {
    const h = normHandle(b), rec: any = await getJ(`h/${h}`);
    if (!rec || rec.uid || rec.code !== (url.searchParams.get("i") || "")) return bad("that link already got used or doesn't work anymore. ask for a new one.", 404);
    const g: any = rec.gid ? await getJ(`g/${rec.gid}`) : null, by: any = await getJ(`u/${rec.by}`);
    return json({ handle: h, name: rec.name || "", by: by?.name || "someone", group: g ? { id: g.id, name: g.name, emoji: g.emoji || "", photoV: g.photoV || 0, count: g.members.length } : null });
  }
  if (a === "u" && c === "preview" && method === "GET") {
    const fl: any = await getJ(`fl/${b}`), u: any = await getJ(`u/${b}`);
    if (!fl || !u || (await sha(url.searchParams.get("i") || "")) !== fl.hash) return bad("that link doesn't work anymore. ask for a new one.", 404);
    return json({ id: u.id, name: u.name, color: u.color });
  }
  if (a === "cal.ics" && method === "GET") {
    const f: any = await getJ(`feed/${await sha(url.searchParams.get("k") || "")}`);
    if (!f) return new Response("not found", { status: 404 });
    const snap = await snapshot(f.uid);
    const names = Object.fromEntries(snap.people.map((p: any) => [p.id, p.name]));
    return new Response(buildIcs(`outthegc · ${snap.me.name}`, snap.plans, names, snap.me, url.origin), { headers: { "content-type": "text/calendar; charset=utf-8", "cache-control": "no-store" } });
  }
  if (a === "manifest" && method === "GET") {
    const g: any = b ? await getJ(`g/${b}`) : null;
    return new Response(JSON.stringify({
      name: g ? g.name : "outthegc", short_name: (g ? g.name : "otgc").slice(0, 12), description: "plans for the group chat",
      start_url: g ? `/g/${g.id}` : "/", scope: "/", display: "standalone", background_color: "#140f1c", theme_color: "#140f1c",
      icons: [
        ...(g?.photoV ? [{ src: `/api/g/${g.id}/photo?v=${g.photoV}`, sizes: "512x512", type: "image/jpeg" }] : []),
        { src: "/icon-192.png", sizes: "192x192", type: "image/png" },
        { src: "/icon-512.png", sizes: "512x512", type: "image/png" },
        { src: "/icon-512-maskable.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
      ],
    }), { headers: { "content-type": "application/manifest+json", "cache-control": "no-store" } });
  }

  /* ---------- passkeys ---------- */
  if (a === "auth") {
    const { rpID, origin } = rp(url);
    // which sign-in options are switched on (the google client id is public by design)
    if (b === "config" && method === "GET") return json({ google: GOOGLE_ID(), email: !!(MAIL_KEY() && MAIL_FROM()) });
    // sign in / sign up with google or an emailed code. no account yet + no name/username -> needProfile
    const finishAlt = async (found: string | null, make: (p: { name: string; handle: string; claim: any }) => Promise<string>) => {
      if (found) return json({ token: await newSession(found) });
      if (body.mode === "signin") return json({ needProfile: true, suggest: "" });
      const p = await checkNewProfile(body);
      if (typeof p === "string") return json({ needProfile: true, problem: body.name ? p : "" });
      const uid = await make(p);
      return json({ token: await newSession(uid), created: true });
    };
    if (b === "google" && method === "POST") {
      let g; try { g = await verifyGoogle(body.credential); } catch (e: any) { return bad(String(e?.message || "").includes("set up") ? e.message : "google sign-in didn't go through. try again."); }
      let found: any = await getJ(`gs/${g.sub}`);
      if (!found && g.email) { const byEmail: any = await getJ(`em/${await sha(g.email)}`); if (byEmail) { await linkGoogle(byEmail.uid, g); found = byEmail; } }
      const res = await finishAlt(found?.uid || null, async (p) => { const uid = await createPerson(p); await linkGoogle(uid, g); return uid; });
      if (!found && body.mode !== "signin") { const j: any = await res.clone().json(); if (j.needProfile) return json({ ...j, suggest: g.name }); }
      return res;
    }
    if (b === "email" && c === "start" && method === "POST") {
      try { await startEmailCode(normEmail(body.email), req.headers.get("x-forwarded-for")?.split(",")[0].trim() || "", "in"); return json({ ok: true }); }
      catch (e: any) { return bad(e.message); }
    }
    if (b === "email" && c === "verify" && method === "POST") {
      const email = normEmail(body.email);
      const found: any = await getJ(`em/${await sha(email)}`);
      // keep the code alive until we know whether they still need to pick a name
      const problem = await checkEmailCode(email, body.code, "in", false);
      if (problem) return bad(problem);
      const res = await finishAlt(found?.uid || null, async (p) => { const uid = await createPerson(p); await linkEmail(uid, email); return uid; });
      const j: any = await res.clone().json();
      if (!j.needProfile) await store().delete(`ec/${await sha(email)}`);
      return res;
    }
    // 1a. start making an account (or adding this device to one, with a code from your other device)
    if (b === "register" && c === "options" && method === "POST") {
      let uid = "", name = str(body.name, 30), recoveryHash = "";
      if (body.recovery) {
        recoveryHash = await sha(normRecovery(str(body.recovery, 80)));
        const rc: any = await getJ(`rc/${recoveryHash}`);
        if (!rc) return bad("that recovery code didn't work. check the spelling (dashes don't matter).");
        uid = rc.uid; const u: any = await getJ(`u/${uid}`); name = u?.name || name;
      } else if (body.code) {
        const dl: any = await getJ(`dl/${await sha(str(body.code, 64))}`);
        if (!dl || Date.now() - dl.t > 10 * 60_000) return bad("that sign-in code expired. make a new one on ur other device.");
        uid = dl.uid; const u: any = await getJ(`u/${uid}`); name = u?.name || name;
      } else if (!name) return bad("type ur name first");
      let handle = "", claim: any = null;
      if (!uid) {
        handle = normHandle(body.handle);
        if (!HANDLE.test(handle)) return bad("usernames are 2-20 letters, numbers, dots or underscores");
        const st = await handleStatus(handle);
        if (st === "saved") {
          const rec: any = await getJ(`h/${handle}`);
          if (!body.claim || str(body.claim, 64) !== rec.code) return bad(`@${handle} is saved for someone. pick another one, or use the link they sent u.`);
          claim = { gid: rec.gid, by: rec.by };
        } else if (st !== "free") return bad(`@${handle} is taken. try another one.`);
      }
      const userId = uid || rid(6);
      const opts = await generateRegistrationOptions({
        rpName: "outthegc", rpID, userName: name, userDisplayName: name, userID: new TextEncoder().encode(userId),
        attestationType: "none", authenticatorSelection: { residentKey: "required", userVerification: "preferred" },
      });
      const chId = rid(12);
      await s.setJSON(`ch/${chId}`, { challenge: opts.challenge, uid: userId, name, existing: !!uid, code: body.code && !recoveryHash ? await sha(str(body.code, 64)) : "", recoveryHash, handle, claim, t: Date.now() });
      return json({ chId, options: opts });
    }
    // 1b. finish: save the passkey, make (or update) the person, sign in
    if (b === "register" && c === "verify" && method === "POST") {
      const ch: any = await getJ(`ch/${str(body.chId, 40)}`);
      if (!ch || Date.now() - ch.t > 5 * 60_000) return bad("that took too long, try again");
      await s.delete(`ch/${str(body.chId, 40)}`);
      let v;
      try { v = await verifyRegistrationResponse({ response: body.response, expectedChallenge: ch.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: false }); }
      catch (e: any) { return bad("face id didn't go through. try again."); }
      if (!v.verified || !v.registrationInfo) return bad("face id didn't go through. try again.");
      const cr = v.registrationInfo.credential;
      await s.setJSON(`cred/${cr.id}`, { uid: ch.uid, publicKey: b64u(cr.publicKey), counter: cr.counter, transports: cr.transports || [], t: Date.now() });
      if (!ch.existing) {
        const color = COLORS[parseInt((await sha(ch.uid)).slice(0, 6), 16) % COLORS.length];
        // grab the username for real now (someone may have taken it in the last minute)
        if (ch.handle) {
          const st = await handleStatus(ch.handle);
          if (st === "taken" || (st === "saved" && !ch.claim)) return bad(`@${ch.handle} just got taken. pick another one.`);
        }
        await s.setJSON(`u/${ch.uid}`, { id: ch.uid, name: ch.name, color, days: {}, reactions: {}, push: "all", created: Date.now() });
        if (ch.handle) await setHandle(ch.uid, ch.handle);
        if (ch.claim?.gid) await joinGroupDirect(ch.claim.gid, ch.uid, ch.claim.by);
      } else if (ch.code) await s.delete(`dl/${ch.code}`);
      // new accounts get a recovery code; using a recovery code swaps it for a fresh one
      const recovery = !ch.existing || ch.recoveryHash ? await issueRecovery(ch.uid) : "";
      return json({ token: await newSession(ch.uid), recovery });
    }
    // 2. sign in with a passkey this device already has
    if (b === "login" && c === "options" && method === "POST") {
      const opts = await generateAuthenticationOptions({ rpID, userVerification: "preferred" });
      const chId = rid(12);
      await s.setJSON(`ch/${chId}`, { challenge: opts.challenge, t: Date.now() });
      return json({ chId, options: opts });
    }
    if (b === "login" && c === "verify" && method === "POST") {
      const ch: any = await getJ(`ch/${str(body.chId, 40)}`);
      if (!ch || Date.now() - ch.t > 5 * 60_000) return bad("that took too long, try again");
      await s.delete(`ch/${str(body.chId, 40)}`);
      const credId = str(body.response?.id, 600);
      const cred: any = credId && /^[A-Za-z0-9_-]+$/.test(credId) ? await getJ(`cred/${credId}`) : null;
      if (!cred) return bad("this device doesn't have an outthegc passkey yet. make an account, or use a sign-in code from ur other device.");
      let v;
      try {
        v = await verifyAuthenticationResponse({ response: body.response, expectedChallenge: ch.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: false,
          credential: { id: credId, publicKey: unb64u(cred.publicKey), counter: cred.counter || 0, transports: cred.transports } });
      } catch { return bad("face id didn't go through. try again."); }
      if (!v.verified) return bad("face id didn't go through. try again.");
      await s.setJSON(`cred/${credId}`, { ...cred, counter: v.authenticationInfo.newCounter });
      return json({ token: await newSession(cred.uid) });
    }
  }

  /* ---------- everything below needs you signed in ---------- */
  const uid = await whoami(req, url);
  if (!uid) return bad("signed out", 401);

  if (a === "auth" && b === "logout" && method === "POST") { await s.delete(`sess/${await sha(req.headers.get("x-pu-token") || "")}`); return json({ ok: true }); }
  if (a === "auth" && b === "device-code" && method === "POST") {
    const code = rid(4).toUpperCase().slice(0, 8);
    await s.setJSON(`dl/${await sha(code)}`, { uid, t: Date.now() });
    return json({ code, url: `${url.origin}/#device=${code}` });
  }

  if (a === "sync" && method === "GET") return json(await snapshot(uid));
  // backup ways in for an existing account
  if (a === "me" && b === "email" && c === "start" && method === "POST") {
    const email = normEmail(body.email);
    const other: any = await getJ(`em/${await sha(email)}`); if (other && other.uid !== uid) return bad("that email is already on another outthegc account");
    try { await startEmailCode(email, req.headers.get("x-forwarded-for")?.split(",")[0].trim() || "", "link"); return json({ ok: true }); } catch (e: any) { return bad(e.message); }
  }
  if (a === "me" && b === "email" && c === "verify" && method === "POST") {
    const email = normEmail(body.email);
    const problem = await checkEmailCode(email, body.code, "link", true); if (problem) return bad(problem);
    if (!(await linkEmail(uid, email))) return bad("that email is already on another outthegc account");
    return json({ ok: true, email });
  }
  if (a === "me" && b === "google" && method === "POST") {
    let g; try { g = await verifyGoogle(body.credential); } catch { return bad("google didn't go through. try again."); }
    if (!(await linkGoogle(uid, g))) return bad("that google account is already on another outthegc account");
    return json({ ok: true, google: g.email });
  }
  if (a === "me" && b === "signins" && method === "GET") {
    const u: any = await getJ(`u/${uid}`);
    return json({ email: u?.email || "", google: u?.googleSub ? (u.googleEmail || "connected") : "", config: { google: GOOGLE_ID(), email: !!(MAIL_KEY() && MAIL_FROM()) } });
  }

  /* me: name, free days, reactions, notification level (only ever my own doc) */
  if (a === "me" && !b && method === "POST") {
    const u: any = await getJ(`u/${uid}`);
    const next = { ...u };
    if (typeof body.name === "string" && str(body.name, 30)) next.name = str(body.name, 30);
    if (body.days && typeof body.days === "object") {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(body.days).slice(0, 600)) if (DATE.test(k) && (v === "free" || v === "maybe")) out[k] = v as string;
      next.days = out;
    }
    if (body.reactions && typeof body.reactions === "object") {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(body.reactions).slice(0, 600)) if (ID.test(k) && (v === "down" || v === "maybe" || v === "pass")) out[k] = v as string;
      next.reactions = out;
    }
    if (body.votes && typeof body.votes === "object") {
      const out: Record<string, string[]> = {};
      for (const [k, v] of Object.entries(body.votes).slice(0, 300)) {
        if (!ID.test(k) || !Array.isArray(v)) continue;
        const ds = [...new Set((v as unknown[]).filter((d) => typeof d === "string" && (DATE.test(d) || d === "none")))].slice(0, 7) as string[];
        out[k] = ds.includes("none") ? ["none"] : ds;
      }
      next.votes = out;
    }
    if (["all", "locked", "off"].includes(body.push)) next.push = body.push;
    if (typeof body.color === "string" && COLORS.includes(body.color)) next.color = body.color;
    await s.setJSON(`u/${uid}`, next);
    return json({ ok: true });
  }
  if (a === "me" && b === "photo" && method === "POST") {
    const u: any = await getJ(`u/${uid}`);
    if (body.remove === true) { await s.delete(`up/${uid}`); await s.setJSON(`u/${uid}`, { ...u, photoV: 0 }); return json({ photoV: 0 }); }
    const m = String(body.data || "").match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/);
    if (!m) return bad("send a jpeg");
    const bytes = Uint8Array.from(atob(m[1]), (ch) => ch.charCodeAt(0));
    if (bytes.length > 400_000 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return bad("that photo is too big or not a jpeg");
    await s.set(`up/${uid}`, bytes.buffer);
    const photoV = Date.now(); await s.setJSON(`u/${uid}`, { ...u, photoV });
    return json({ photoV });
  }
  if (a === "me" && b === "handle" && method === "POST") {
    const h = normHandle(body.handle);
    const st = await handleStatus(h);
    const mine: any = await getJ(`u/${uid}`);
    if (mine?.handle === h) return json({ handle: h });
    if (st === "invalid") return bad("usernames are 2-20 letters, numbers, dots or underscores");
    if (st !== "free") return bad(`@${h} is ${st === "saved" ? "saved for someone" : "taken"}. try another one.`);
    await setHandle(uid, h); return json({ handle: h });
  }
  // a saved-name link opened by someone who's already signed in
  if (a === "c" && b && c === "claim" && method === "POST") {
    const h = normHandle(b), rec: any = await getJ(`h/${h}`);
    if (!rec || rec.uid || rec.code !== str(body.code, 64)) return bad("that link already got used or doesn't work anymore. ask for a new one.");
    const me: any = await getJ(`u/${uid}`);
    if (!me.handle) await setHandle(uid, h); else await s.delete(`h/${h}`); // already have a username? keep it, free the saved one
    if (rec.gid) await joinGroupDirect(rec.gid, uid, rec.by);
    return json({ ok: true, gid: rec.gid || "", handle: me.handle || h });
  }
  if (a === "me" && b === "recovery" && method === "POST") return json({ recovery: await issueRecovery(uid) });
  if (a === "me" && b === "feed" && method === "POST") {
    const tok = rid(20);
    await s.setJSON(`feed/${await sha(tok)}`, { uid, t: Date.now() });
    return json({ url: `${url.origin}/api/cal.ics?k=${tok}` });
  }
  // my personal "my plans" link for friends outside my groups
  if (a === "me" && b === "link" && method === "POST") {
    const code = rid(8);
    await s.setJSON(`fl/${uid}`, { hash: await sha(code), t: Date.now() });
    return json({ url: `${url.origin}/u/${uid}?i=${code}` });
  }
  if (a === "u" && c === "connect" && method === "POST") {
    const fl: any = await getJ(`fl/${b}`);
    if (!fl || (await sha(str(body.code, 64))) !== fl.hash) return bad("that link doesn't work anymore. ask for a new one.");
    await befriend(uid, b);
    return json({ ok: true });
  }
  if (a === "friends" && b && c === "remove" && method === "POST") {
    await Promise.all([s.delete(`uf/${uid}/${b}`), s.delete(`uf/${b}/${uid}`)]);
    return json({ ok: true });
  }

  /* groups */
  if (a === "groups" && !b && method === "POST") {
    const gid = rid(10), invite = rid(8);
    const g = { id: gid, name: str(body.name, 60) || "the group chat", emoji: cleanEmoji(body.emoji), photoV: 0, members: [uid], admins: [uid], inviteHash: await sha(invite), inviteCode: invite, created: Date.now() };
    await s.setJSON(`g/${gid}`, g);
    await s.setJSON(`ug/${uid}/${gid}`, { t: Date.now() });
    return json({ id: gid, invite: `${url.origin}/g/${gid}?i=${invite}` });
  }
  if (a === "g" && b) {
    const g: any = await getJ(`g/${b}`);
    if (!g) return bad("that group doesn't exist", 404);
    const member = g.members.includes(uid), admin = g.admins.includes(uid);
    if (c === "join" && method === "POST") {
      if (!g.inviteHash || (await sha(str(body.code, 64))) !== g.inviteHash) return bad("that invite link doesn't work anymore. ask for a new one.");
      if (!member) { g.members.push(uid); await s.setJSON(`g/${b}`, g); await s.setJSON(`ug/${uid}/${b}`, { t: Date.now() }); }
      return json({ ok: true });
    }
    if (!member) return bad("ur not in this group", 403);
    // any member can grab the invite link, like adding someone to the chat. making a new one turns the old one off (admins).
    if (c === "invite" && method === "POST") {
      if (body.reset && !admin) return bad("only the group's creator can turn off the old link");
      const code = rid(8);
      if (body.reset || !g.inviteHash || !g.inviteCode) { g.inviteHash = await sha(code); g.inviteCode = code; await s.setJSON(`g/${b}`, g); }
      return json({ url: `${url.origin}/g/${b}?i=${g.inviteCode || code}` });
    }
    // creators save @names for specific friends; each gets a personal link that signs them up AND adds them here
    if (c === "reserved" && method === "GET") {
      if (!admin) return bad("only the group's creator can see saved names");
      const out = [];
      for (const h of g.saved || []) { const rec: any = await getJ(`h/${h}`); if (!rec) continue; out.push(rec.uid ? { handle: h, claimed: true, uid: rec.uid } : { handle: h, claimed: false, name: rec.name || "", url: `${url.origin}/c/${h}?i=${rec.code}` }); }
      return json({ saved: out });
    }
    if (c === "reserve" && method === "POST") {
      if (!admin) return bad("only the group's creator can save names");
      const list = (Array.isArray(body.handles) ? body.handles : String(body.handles || "").split(/[\s,]+/)).map(normHandle).filter(Boolean).slice(0, 40);
      const results = [];
      g.saved = g.saved || [];
      for (const h of [...new Set(list)] as string[]) {
        const st = await handleStatus(h);
        if (st !== "free") { results.push({ handle: h, error: st === "invalid" ? "not a valid username" : st === "saved" ? "already saved" : "taken" }); continue; }
        const code = rid(8);
        await s.setJSON(`h/${h}`, { reserved: true, by: uid, gid: b, code, t: Date.now() }, { onlyIfNew: true });
        const rec: any = await getJ(`h/${h}`);
        if (rec?.code !== code) { results.push({ handle: h, error: "taken" }); continue; }
        g.saved.push(h); results.push({ handle: h, url: `${url.origin}/c/${h}?i=${code}` });
      }
      await s.setJSON(`g/${b}`, g);
      return json({ results });
    }
    if (c === "unreserve" && d && method === "POST") {
      if (!admin) return bad("only the group's creator can do that");
      const h = normHandle(d), rec: any = await getJ(`h/${h}`);
      if (rec && !rec.uid && rec.gid === b) await s.delete(`h/${h}`);
      g.saved = (g.saved || []).filter((x: string) => x !== h); await s.setJSON(`g/${b}`, g);
      return json({ ok: true });
    }
    if (c === "meta" && method === "POST") {
      g.name = str(body.name, 60) || g.name; g.emoji = cleanEmoji(body.emoji);
      await s.setJSON(`g/${b}`, g);
      return json({ ok: true });
    }
    if (c === "photo" && method === "POST") {
      if (body.remove === true) { await s.delete(`gp/${b}`); g.photoV = 0; await s.setJSON(`g/${b}`, g); return json({ photoV: 0 }); }
      const m = String(body.data || "").match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/);
      if (!m) return bad("send a jpeg");
      const bytes = Uint8Array.from(atob(m[1]), (ch) => ch.charCodeAt(0));
      if (bytes.length > 400_000 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return bad("that photo is too big or not a jpeg");
      await s.set(`gp/${b}`, bytes.buffer);
      g.photoV = Date.now(); await s.setJSON(`g/${b}`, g);
      return json({ photoV: g.photoV });
    }
    // ideas jar: someday ideas for this group, no date yet
    if (c === "jar" && !d && method === "POST") {
      const text = str(body.text, 80);
      if (!text) return bad("write the idea first");
      if ((await keysUnder(`jar/${b}/`)).length >= 80) return bad("the jar is full. pull some out first");
      const item = { id: rid(6), text, by: uid, t: Date.now(), fire: [uid] };
      await s.setJSON(`jar/${b}/${item.id}`, item);
      return json(item);
    }
    if (c === "jar" && d && ID.test(d)) {
      const item: any = await getJ(`jar/${b}/${d}`);
      if (!item) return bad("that idea's gone", 404);
      if (method === "DELETE") {
        if (item.by !== uid && !admin) return bad("only whoever added it can take it out");
        await s.delete(`jar/${b}/${d}`); return json({ ok: true });
      }
      if (method === "POST" && body.fire !== undefined) {
        const f = new Set<string>(item.fire || []); if (body.fire) f.add(uid); else f.delete(uid);
        const next = { ...item, fire: [...f] }; await s.setJSON(`jar/${b}/${d}`, next); return json(next);
      }
      if (method === "POST" && typeof body.used === "string") {
        const next = { ...item, used: str(body.used, 32), usedBy: uid, usedT: Date.now() }; await s.setJSON(`jar/${b}/${d}`, next); return json(next);
      }
    }
    if (c === "leave" && method === "POST") {
      const target = admin && typeof body.uid === "string" ? body.uid : uid; // creators can remove people
      g.members = g.members.filter((m: string) => m !== target); g.admins = g.admins.filter((m: string) => m !== target);
      if (!g.admins.length && g.members.length) g.admins = [g.members[0]];
      await s.setJSON(`g/${b}`, g); await s.delete(`ug/${target}/${b}`);
      return json({ ok: true });
    }
  }

  /* plans */
  if (a === "plans" && method === "POST" && !b) {
    const id = str(body.id, 32);
    if (!ID.test(id)) return bad("bad id");
    const prev: any = await getJ(`x/${id}`);
    let owner = uid, audience;
    if (prev) {
      if (!(await canSee(uid, prev))) return bad("not found", 404);
      const joining = prev.kind === "mine" && body.kind === "locked" && prev.owner !== uid; // "i'll come"
      if (!joining && !(await canEdit(uid, prev))) return bad("only the person who made this can change it");
      owner = prev.owner;
      audience = prev.owner === uid ? await cleanAudience(uid, body.audience) : prev.audience; // only the owner changes who sees it
      if (joining) {
        const keep = { ...prev, kind: "locked", updated: Date.now() };
        // the joiner can now see it even if they found it through a link
        if (!(await audienceOf(prev)).has(uid)) keep.audience = { ...prev.audience, people: [...(prev.audience.people || []), uid] };
        await s.setJSON(`x/${id}`, keep); await reindex(prev, keep);
        const me: any = await getJ(`u/${uid}`);
        const msg = await describe(prev, keep, me?.name || "");
        if (msg) context.waitUntil(audienceOf(keep).then((who) => notify(who, uid, msg.title, msg.body, msg.locked, "/")).catch(() => {}));
        return json(keep);
      }
    } else audience = await cleanAudience(uid, body.audience);
    const plan: any = cleanPlan(body, id, owner, audience, prev?.created || Date.now());
    plan.photoV = prev?.photoV || 0;
    if (prev?.nudgedAt) plan.nudgedAt = prev.nudgedAt;
    if (prev?.remindedFor && prev.remindedFor === plan.voteBy) plan.remindedFor = prev.remindedFor;
    if (!plan.title) return bad("plans need a name");
    if (!plan.dates.length) return bad("pick a day");
    await s.setJSON(`x/${id}`, plan);
    await reindex(prev, plan);
    const me: any = await getJ(`u/${uid}`);
    const msg = await describe(prev, plan, me?.name || "");
    if (msg) context.waitUntil(audienceOf(plan).then((who) => notify(who, uid, msg.title, msg.body, msg.locked, planUrl(plan))).catch((e) => console.error(e)));
    return json(plan);
  }
  if (a === "plans" && b && (c === "lock" || c === "nudge")) {
    const prev: any = await getJ(`x/${b}`);
    if (!prev || !(await canSee(uid, prev))) return bad("not found", 404);
    if (!(await canEdit(uid, prev))) return bad("only the person who floated it can do that");
    if (c === "lock" && method === "POST") {
      if (prev.kind !== "idea") return json(prev);
      const day = typeof body.date === "string" && prev.dates.includes(body.date) ? body.date : (await tally(prev)).top;
      return json(await lockPlan(prev, day, uid, false));
    }
    const t = await tally(prev);
    const pending = t.users.filter((u) => u.id !== uid && !t.voted.includes(u.id) && !(prev.audience?.hide || []).includes(u.id));
    const withPush = new Set<string>();
    for (const u of pending) if ((await keysUnder(`s/${u.id}/`)).length && u.push !== "off" && u.push !== "locked") withPush.add(u.id);
    const wait = prev.nudgedAt ? Math.max(0, prev.nudgedAt + 12 * 3600e3 - Date.now()) : 0;
    if (c === "nudge" && method === "GET") return json({ pending: pending.map((u) => ({ id: u.id, push: withPush.has(u.id) })), wait });
    if (c === "nudge" && method === "POST") {
      if (wait > 0) return bad(`u can nudge again in ${Math.ceil(wait / 3600e3)}h`);
      await s.setJSON(`x/${b}`, { ...prev, nudgedAt: Date.now() });
      const me: any = await getJ(`u/${uid}`);
      const days = prev.dates.map((d: string) => dayName(d) + " " + Number(d.slice(5, 7)) + "/" + Number(d.slice(8)));
      await notify(withPush, uid, `${me?.name || "someone"}'s waiting on u 👀`, `which day works for ${prev.title}? ${days.slice(0, -1).join(", ")}${days.length > 1 ? " or " : ""}${days[days.length - 1]}${prev.voteBy ? " · vote by " + dayName(prev.voteBy) : ""}`, false, planUrl(prev));
      return json({ pinged: withPush.size });
    }
  }
  if (a === "plans" && b && c === "photo" && method === "POST") {
    const prev: any = await getJ(`x/${b}`);
    if (!prev || !(await canSee(uid, prev))) return bad("not found", 404);
    if (!(await canEdit(uid, prev))) return bad("only the person who made this can change it");
    if (body.remove === true) { await s.delete(`xp/${b}`); const next = { ...prev, photoV: 0 }; await s.setJSON(`x/${b}`, next); return json(next); }
    const m = String(body.data || "").match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/);
    if (!m) return bad("send a jpeg");
    const bytes = Uint8Array.from(atob(m[1]), (ch) => ch.charCodeAt(0));
    if (bytes.length > 600_000 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return bad("that photo is too big or not a jpeg");
    await s.set(`xp/${b}`, bytes.buffer);
    const next = { ...prev, photoV: Date.now() }; await s.setJSON(`x/${b}`, next);
    return json(next);
  }
  if (a === "plans" && b && method === "DELETE") {
    const prev: any = await getJ(`x/${b}`);
    if (!prev) return json({ ok: true });
    if (prev.owner !== uid) return bad("only the person who made this can delete it");
    await s.delete(`x/${b}`); await s.delete(`xp/${b}`); await reindex(prev, null);
    return json({ ok: true });
  }

  /* ---------- owner tools (/admin) ---------- */
  if (a === "admin") {
    // the owner is whoever signs in with kyra's email or google account (OWNER_EMAIL can change it).
    // nobody else can ever claim it, even if they find /admin first.
    const ownerEmails = (process.env.OWNER_EMAIL || "kyra@honeymilk.studio").split(",").map(normEmail).filter(Boolean);
    const meU: any = await getJ(`u/${uid}`);
    const mine = [normEmail(meU?.email), normEmail(meU?.googleEmail)].filter(Boolean);
    const emailOwner = mine.some((e) => ownerEmails.includes(e));
    let owner: any = await getJ("_owner");
    if (emailOwner && owner?.uid !== uid) { owner = { uid, t: Date.now() }; await s.setJSON("_owner", owner); }
    if (b === "claim" && method === "POST") {
      if (owner?.uid === uid) return json({ ok: true });
      return bad(`owner tools are only for ${ownerEmails[0]}. sign in with that email or google account.`, 403);
    }
    if (b === "status" && method === "GET") return json({ owner: !!owner, you: owner?.uid === uid, ownerEmail: ownerEmails[0] });
    if (!owner || owner.uid !== uid) return bad("owner only", 403);

    if (b === "all" && method === "GET") {
      const ids = await keysUnder("u/");
      const users = (await Promise.all(ids.map((i) => getJ(`u/${i}`)))).filter(Boolean) as any[];
      const credKeys = await keysUnder("cred/");
      const creds = (await Promise.all(credKeys.map((k) => getJ(`cred/${k}`)))) as any[];
      const devices: Record<string, number> = {};
      creds.forEach((c) => { if (c) devices[c.uid] = (devices[c.uid] || 0) + 1; });
      const gids = await keysUnder("g/");
      const groups = (await Promise.all(gids.map((g) => getJ(`g/${g}`)))).filter(Boolean) as any[];
      const pids = await keysUnder("x/");
      const plans = (await Promise.all(pids.map((p) => getJ(`x/${p}`)))).filter(Boolean) as any[];
      const friendCount: Record<string, number> = {};
      for (const k of await keysUnder("uf/")) { const [x] = k.split("/"); friendCount[x] = (friendCount[x] || 0) + 1; }
      return json({
        users: users.map((u) => ({ id: u.id, name: u.name, handle: u.handle || "", color: u.color, created: u.created, devices: devices[u.id] || 0, friends: friendCount[u.id] || 0, hasRecovery: !!u.rcHash, push: u.push, email: u.email || "", google: u.googleSub ? (u.googleEmail || "yes") : "" })),
        groups: groups.map((g) => ({ id: g.id, name: g.name, emoji: g.emoji, created: g.created, members: g.members, admins: g.admins })),
        plans: plans.map((p) => ({ id: p.id, title: p.title, owner: p.owner, kind: p.kind, dates: p.dates, cancelled: p.cancelled, audience: p.audience, updated: p.updated })),
      });
    }
    if (b === "user" && c && d === "rename" && method === "POST") {
      const u: any = await getJ(`u/${c}`); if (!u) return bad("no such person", 404);
      u.name = str(body.name, 30) || u.name; await s.setJSON(`u/${c}`, u); return json({ ok: true });
    }
    if (b === "user" && c && d === "email" && method === "POST") {
      // for when a friend is locked out: give their account the email they can get into now
      const email = normEmail(body.email);
      if (!EMAIL_RE.test(email)) return bad("that email doesn't look right");
      if (!(await getJ(`u/${c}`))) return bad("no such person", 404);
      if (!(await linkEmail(c, email))) return bad("that email is already on another account. merge them instead.");
      return json({ ok: true });
    }
    if (b === "user" && c && d === "recovery" && method === "POST") {
      // for when a friend is locked out: make them a new recovery code to send them privately
      if (!(await getJ(`u/${c}`))) return bad("no such person", 404);
      return json({ recovery: await issueRecovery(c) });
    }
    if (b === "user" && c && d === "delete" && method === "POST") { await deleteUser(c); return json({ ok: true }); }
    if (b === "merge" && method === "POST") {
      const from = str(body.from, 40), into = str(body.into, 40);
      if (!from || !into || from === into) return bad("pick two different people");
      if (!(await getJ(`u/${from}`)) || !(await getJ(`u/${into}`))) return bad("no such person", 404);
      await mergeUsers(from, into); return json({ ok: true });
    }
    if (b === "group" && c && d === "remove" && method === "POST") {
      const g: any = await getJ(`g/${c}`); if (!g) return bad("no such group", 404);
      const who = str(body.uid, 40);
      g.members = g.members.filter((m: string) => m !== who); g.admins = g.admins.filter((m: string) => m !== who);
      if (!g.admins.length && g.members.length) g.admins = [g.members[0]];
      await s.setJSON(`g/${c}`, g); await s.delete(`ug/${who}/${c}`); return json({ ok: true });
    }
    if (b === "group" && c && d === "delete" && method === "POST") {
      const g: any = await getJ(`g/${c}`); if (!g) return json({ ok: true });
      await Promise.all(g.members.map((m: string) => s.delete(`ug/${m}/${c}`)));
      for (const pid of await keysUnder(`gx/${c}/`)) { const p: any = await getJ(`x/${pid}`); if (p) { const next = { ...p, audience: { ...p.audience, groups: p.audience.groups.filter((x: string) => x !== c) } }; await s.setJSON(`x/${pid}`, next); await reindex(p, next); } }
      for (const k of await keysUnder(`jar/${c}/`)) await s.delete(`jar/${c}/${k}`);
      await s.delete(`gp/${c}`); await s.delete(`g/${c}`); return json({ ok: true });
    }
    // full backup before big updates. leaves out secrets (sessions, passkey keys, codes, push keys).
    if (b === "export" && method === "GET") {
      const { blobs } = await s.list();
      const skip = /^(sess|cred|ch|dl|rc|feed|s|_vapid|gp)\b/;
      const out: Record<string, unknown> = {};
      for (const bl of blobs) if (!skip.test(bl.key)) out[bl.key] = await getJ(bl.key);
      return new Response(JSON.stringify({ exported: new Date().toISOString(), data: out }, null, 1), { headers: { "content-type": "application/json", "content-disposition": `attachment; filename="wya-backup-${new Date().toISOString().slice(0, 10)}.json"` } });
    }
  }

  if (a === "unfurl" && method === "POST") {
    try { return json(await unfurl(str(body.url, 500))); }
    catch (e: any) { return bad(e?.name === "TimeoutError" ? "that site took too long, try again" : e?.message || "couldn't read that link"); }
  }

  if (a === "push" && method === "POST") {
    if (b === "sub") {
      const sub = body.sub;
      if (!sub || typeof sub.endpoint !== "string" || !/^https:\/\//.test(sub.endpoint) || !sub.keys?.p256dh || !sub.keys?.auth) return bad("bad subscription");
      await s.setJSON(`s/${uid}/${await sha(sub.endpoint)}`, { sub: { endpoint: sub.endpoint, keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) } }, t: Date.now() });
      return json({ ok: true });
    }
    if (b === "unsub") { if (typeof body.endpoint === "string") await s.delete(`s/${uid}/${await sha(body.endpoint)}`); return json({ ok: true }); }
  }

  return bad("not found", 404);
  } catch (e: any) {
    console.error(e);
    return bad("something broke on our end. try again in a sec.", 500);
  }
};
