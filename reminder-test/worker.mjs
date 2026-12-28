// ABC Garden reminders: the sender for elementary.abcgarden.jp, plus Brian's list page.
// Needs a KV binding named KV and a cron trigger every 5 minutes. KEEP the KV key "vapid": every family's reminder depends on it.
// KV: p:<id> = one phone, k:<app>:<code> = finished days of one code. Code words only, never names.
const LOCK = "FHvJZCjzX5rEfQ3PxLRZgP3FTFg1QTt9stFxNweIdbk"; // SHA-256 of the key; the page only opens with ?k=key
const PUSH = /^https:\/\/(fcm\.googleapis\.com|web\.push\.apple\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com)\//;
const SITE = "https://elementary.abcgarden.jp", MAX = 80, te = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const un = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o };
const EC = { name: "ECDSA", namedCurve: "P-256" }, DH = { name: "ECDH", namedCurve: "P-256" };

// The sender's own key pair is made once and stays in KV.
async function vapid(env) {
  let v = await env.KV.get("vapid", "json");
  if (!v) {
    const k = await crypto.subtle.generateKey(EC, true, ["sign", "verify"]);
    v = { pub: b64(await crypto.subtle.exportKey("raw", k.publicKey)), jwk: await crypto.subtle.exportKey("jwk", k.privateKey) };
    await env.KV.put("vapid", JSON.stringify(v));
  }
  return v;
}
async function hkdf(salt, ikm, info, n) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, n * 8));
}
// RFC 8291 (aes128gcm)
export async function seal(sub, text) {
  const ua = un(sub.keys.p256dh), auth = un(sub.keys.auth), salt = crypto.getRandomValues(new Uint8Array(16));
  const me = await crypto.subtle.generateKey(DH, true, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", me.publicKey));
  const them = await crypto.subtle.importKey("raw", ua, DH, false, []);
  const ss = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: them }, me.privateKey, 256));
  const ikm = await hkdf(auth, ss, cat(te.encode("WebPush: info\0"), ua, pub), 32);
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const iv = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const k = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, cat(te.encode(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), pub, c);
}
async function send(env, rec, msg) {
  const v = await vapid(env), part = o => b64(te.encode(JSON.stringify(o)));
  const head = part({ typ: "JWT", alg: "ES256" }) + "." + part({ aud: new URL(rec.sub.endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: SITE });
  const k = await crypto.subtle.importKey("jwk", v.jwk, EC, false, ["sign"]);
  const sig = b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, te.encode(head)));
  const r = await fetch(rec.sub.endpoint, { method: "POST", body: await seal(rec.sub, JSON.stringify(msg)),
    headers: { TTL: "10800", Urgency: "high", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", Authorization: `vapid t=${head}.${sig}, k=${v.pub}` } });
  return r.status;
}

const CODES = ["eagle","chick","nest","opossum","tree hollow","honeybee","hive","crab","fox","frog","pig","cat"], ALL = [...CODES, "teacher"], APPS = ["fun", "step"];
const TEST = { title: "テストのお知らせです", body: "タップして、設定を終わらせてください。" };
// The same ideas, in the same order, are in today.html.
export const IDEAS = ["まとめて30分より、10分を3日。", "声に出した言葉は、よく残ります。", "新しい言葉は、眠っている間に育ちます。", "1日休んでも、大丈夫。また明日。"];
const DAY = /^20\d\d-\d\d-\d\d$/, num = (x, max) => Number.isInteger(x) && x >= 0 && x <= max ? x : null, days = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / 864e5);
// Japan has no summer time, so a fixed 9 hours is right.
export const japan = ms => { const d = new Date(ms + 324e5).toISOString(); return { day: d.slice(0, 10), min: +d.slice(11, 13) * 60 + +d.slice(14, 16) } };
const monday = day => { const d = new Date(day); d.setUTCDate(d.getUTCDate() - (d.getUTCDay() + 6) % 7); return d.toISOString().slice(0, 10) };
export const weekNo = day => Math.floor(days("2026-12-28", monday(day)) / 7);
const phone = (env, id) => env.KV.get("p:" + id, "json"), kid = (env, k) => env.KV.get(`k:${k.app}:${k.code}`, "json");
// Time and last day sit in the key's metadata, so the timer reads only the phones that are due.
const keep = (env, id, r) => env.KV.put("p:" + id, JSON.stringify(r), { metadata: { t: r.time, l: r.last } });
const phones = async env => { const o = []; let c; do { const l = await env.KV.list({ prefix: "p:", cursor: c }); o.push(...l.keys); c = l.list_complete ? null : l.cursor } while (c); return o };
// now.json says which days are open. The last good copy is used when the site can't be reached.
async function plan(env) {
  try { const r = await fetch(SITE + "/now.json"); if (r.ok) { const t = await r.text(), n = JSON.parse(t); if (n.fun && n.step) { if (await env.KV.get("now") !== t) await env.KV.put("now", t); return n } } } catch {}
  return await env.KV.get("now", "json") || { fun: [], step: [] };
}
// Is there something to practice today that isn't done yet?
export function due(app, rec, now, day) {
  const d = rec && rec.days || [];
  if (d.includes(day)) return false;
  if (app === "fun") return now.fun.some(x => x.o <= day && !(x.to && day >= x.to) && !(rec && rec.done && rec.done[x.k]));
  return now.step.some(x => x.from <= day) && d.filter(x => monday(x) === monday(day)).length < 4;
}
async function daily(env, ms) {
  const { day, min } = japan(ms); let now;
  for (const { name, metadata: m } of await phones(env)) {
    const [h, mm] = m.t.split(":").map(Number), late = min - (h * 60 + mm);
    if (late < 0 || late > 30 || m.l === day) continue;
    const id = name.slice(2), r = await phone(env, id); if (!r || r.last === day) continue;
    now = now || await plan(env);
    const recs = await Promise.all(r.kids.map(k => kid(env, k)));
    if (!r.kids.some((k, i) => k.code === "teacher" ? !(recs[i] && recs[i].days.includes(day)) : due(k.app, recs[i], now, day))) continue;
    // 3 reminders in a row with no answer: from then on only one a week.
    const answered = !r.last || r.open >= r.last || recs.some(x => x && x.days.some(d => d >= r.last)), miss = answered ? 0 : (r.miss || 0) + 1;
    if (miss >= 3 && days(r.last, day) < 7) continue;
    const st = await send(env, r, { title: "10分だけ、スマホを貸してください", body: "今週のヒント：" + IDEAS[((weekNo(day) % IDEAS.length) + IDEAS.length) % IDEAS.length], url: "/today/" }).catch(() => 0);
    if (st === 404 || st === 410) await env.KV.delete(name);
    else if (st >= 200 && st < 300) { r.last = day; r.miss = miss; await keep(env, id, r) }
  }
}
const cors = { "Access-Control-Allow-Origin": SITE, "Cache-Control": "no-store" }, json = (o, status = 200) => Response.json(o, { status, headers: cors });
const kidOf = b => APPS.includes(b.app) && ALL.includes(b.code) ? { app: b.app, code: b.code } : null;
// Only numbers, dates and plain words are kept, so nothing odd can reach a kid's page.
export function clean(b, old) {
  const g = num(b.g, 400), o = old || { g: 0, days: [] };
  if (g === null || g > o.g + 40 || !DAY.test(b.day || "")) return null;
  const r = { g: Math.max(g, o.g), days: [...new Set([...o.days, b.day])].sort().slice(-40), vis: (Array.isArray(b.vis) ? b.vis : []).filter(x => /^[a-z ]{1,20}$/.test(x)).slice(0, 60) };
  // Special garden things: g<Monday or week start> = every day of a week, u<unit>, c<class goal>, each with its place 0-5.
  r.sp = { ...o.sp, ...Object.fromEntries(Object.entries(b.sp && typeof b.sp === "object" ? b.sp : {}).filter(([k, v]) => /^(g20\d\d-\d\d-\d\d|[uce]\d\d)$/.test(k) && num(v, 5) !== null).slice(0, 120)) };
  // When and for what each sticker was earned (the sticker book). The first note stays.
  r.log = { ...Object.fromEntries(Object.entries(b.log && typeof b.log === "object" ? b.log : {}).filter(([k, v]) => /^(i\d{1,3}|v[a-z ]{1,20}|g20\d\d-\d\d-\d\d|[uce]\d\d)$/.test(k) && /^20\d\d-\d\d-\d\d(u\d{1,2}(w\d{1,2})?d\d{1,2})?$/.test(v)).slice(0, 600)), ...o.log };
  // The upgrade machine: stickers it made shiny, and its bars (n = garden stickers, m = event stickers, c = all games, d = last day, k = the sticker in it).
  r.sh = [...new Set([...(o.sh || []), ...(Array.isArray(b.sh) ? b.sh : []).filter(k => /^(i\d{1,3}|e\d\d)$/.test(k))])].slice(0, 200);
  const p = b.up || {}; if (num(p.n, 5) !== null && num(p.c, 400) !== null && p.c >= (o.up ? o.up.c : 0)) r.up = { n: p.n, m: num(p.m, 5) || 0, c: p.c, d: DAY.test(p.d) ? p.d : "", k: /^(i\d{1,3}|e\d\d)$/.test(p.k) ? p.k : "" }; else if (o.up) r.up = o.up;
  // Where the stickers sit in the garden: i0 = a sticker, vcat = an animal, each [x, y]. pt = when they were last moved (seconds); the newer device wins.
  const at = Object.fromEntries(Object.entries(b.pos && typeof b.pos === "object" ? b.pos : {}).filter(([k, v]) => /^(i\d{1,3}|v[a-z ]{1,20}|g20\d\d-\d\d-\d\d|[uce]\d\d)$/.test(k) && Array.isArray(v) && v.length === 2 && v.every(x => num(x, 400) !== null)).slice(0, 600)), pt = num(b.pt, Math.floor(Date.now() / 1000) + 86400) || 0;
  r.pos = pt >= (o.pt || 0) ? { ...o.pos, ...at } : { ...at, ...o.pos }; r.pt = Math.max(pt, o.pt || 0);
  if (b.app === "step") {
    r.u = { ...o.u }; const s = b.st || {}, n = num(s.n, 40);
    if (g >= o.g && /^u\d{1,2}$/.test(b.unit || "") && n !== null) r.u[b.unit] = { n, last: DAY.test(s.last) ? s.last : "", pick: /^[a-z]{1,8}$/.test(s.pick) ? s.pick : "", pickDay: DAY.test(s.pickDay) ? s.pickDay : "", ...(s.fin ? { fin: 1 } : {}) };
  } else r.done = { ...o.done, ...Object.fromEntries(Object.entries(b.done || {}).filter(([k, v]) => /^u\d{1,2}w\d{1,2}d\d$/.test(k) && DAY.test(v)).slice(0, 200)) };
  return r;
}
async function list(env, key) {
  const P = await Promise.all((await phones(env)).map(k => env.KV.get(k.name, "json"))), today = japan(Date.now()).day;
  const rows = await Promise.all(ALL.map(async c => {
    const [f, s] = await Promise.all(APPS.map(app => kid(env, { app, code: c }))), mine = P.filter(p => p && p.kids.some(k => k.code === c));
    const cell = r => r && r.days.length ? `${r.days.at(-1).slice(5).replace("-", "/")} (${r.days.filter(x => monday(x) === monday(today)).length} this week)` : "";
    return { c, on: mine.length, ok: mine.some(p => p.ok), html: `<tr><th>${c === "teacher" ? "teacher (Brian's test)" : c}</th><td>${mine.length ? mine.some(p => p.ok) ? "Finished" : "<b>Test not confirmed</b>" : "<b>Not yet</b>"}</td><td>${mine.map(p => p.time).join(", ")}</td><td>${cell(f)}</td><td>${cell(s)}</td><td>${mine.some(p => (p.miss || 0) >= 2) ? "<b>Not opening them</b>" : ""}</td></tr>` };
  }));
  const fam = rows.filter(r => r.c !== "teacher"), left = fam.filter(r => !r.ok);
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Reminder setup list</title><style>body{margin:0;padding:20px 16px;font:17px/1.5 system-ui,sans-serif;color:#1e272e;background:#f4f0e6}main{max-width:980px;margin:auto}h1{font-size:26px;margin:0 0 4px}p{margin:0 0 16px}div{overflow-x:auto;background:#fff;border-radius:14px}table{border-collapse:collapse;width:100%;white-space:nowrap}th,td{text-align:left;padding:10px 14px;border-bottom:1px solid #e6e1d5}thead th{font-size:15px}b{color:#2b5f9c}</style></head><body><main><h1>${fam.length - left.length} of ${fam.length} codes have finished setup</h1><p>Codes that still need help are at the top.</p><p><a href="${SITE}/event/#k=${encodeURIComponent(key)}">Send an event sticker</a></p><div><table><thead><tr><th>Code</th><th>Setup</th><th>Reminder</th><th>Last Fun day</th><th>Last Step day</th><th>Reminders</th></tr></thead><tbody>${[...left, ...fam.filter(r => r.ok), ...rows.filter(r => r.c === "teacher")].map(r => r.html).join("")}</tbody></table></div></main></body></html>`;
}
// The class garden: only totals, never who. n = finished days of the whole class, g[0] = how many kids have their 1st golden animal, g[1] their 2nd ..., u = the same for whole units.
export async function klass(env, app) {
  const o = { n: 0, g: [], u: [] };
  for (const r of await Promise.all(CODES.map(code => kid(env, { app, code })))) if (r) {
    o.n += r.g || 0;
    for (const t of ["g", "u"]) Object.keys(r.sp || {}).filter(k => k[0] === t).forEach((_, i) => { o[t][i] = (o[t][i] || 0) + 1 });
  }
  return o;
}
export default {
  async scheduled(e, env) { await daily(env, e.scheduledTime) },
  async fetch(req, env, ctx) {
    const u = new URL(req.url), p = u.pathname;
    if (p === "/" && req.method === "GET") {
      if (b64(await crypto.subtle.digest("SHA-256", te.encode(u.searchParams.get("k") || ""))) !== LOCK) return new Response("Not found", { status: 404 });
      return new Response(await list(env, u.searchParams.get("k")), { headers: { "Content-Type": "text/html;charset=utf-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer" } });
    }
    if (!p.startsWith("/app/")) return new Response("Not found", { status: 404 });
    if (req.headers.get("Origin") !== SITE) return json({ error: "origin" }, 403);
    if (req.method === "GET") {
      if (p === "/app/key") return json({ pub: (await vapid(env)).pub });
      if (p === "/app/class") { const app = u.searchParams.get("app"); return APPS.includes(app) ? json(await klass(env, app)) : json({ error: "bad" }, 400) }
      const k = kidOf({ app: u.searchParams.get("app"), code: u.searchParams.get("code") });
      return p === "/app/state" && k ? json({ ...await kid(env, k), ev: await env.KV.get("e:" + k.code, "json") || {} }) : json({ error: "bad" }, 400);
    }
    let b; try { const t = await req.text(); if (t.length > 60000) throw 0; b = JSON.parse(t) || {} } catch { return json({ error: "bad" }, 400) }
    // Event stickers (Brian sends them from his phone). Only with his key. No codes = just the list of who has what. codes = who came, shiny = the ones who get the shiny sticker. Saved as {e01: day} or {e01: day + "s"}.
    if (p === "/app/event") {
      if (b64(await crypto.subtle.digest("SHA-256", te.encode(String(b.k || "")))) !== LOCK) return json({ error: "key" }, 403);
      const ev = Object.fromEntries(await Promise.all(ALL.map(async c => [c, await env.KV.get("e:" + c, "json") || {}])));
      if (b.e === undefined) return json({ ev });
      if (!/^e\d\d$/.test(b.e) || !Array.isArray(b.codes) || b.codes.some(c => !ALL.includes(c)) || !Array.isArray(b.shiny || [])) return json({ error: "bad" }, 400);
      const day = japan(Date.now()).day;
      for (const c of ALL) { const was = ev[c][b.e], to = b.codes.includes(c) ? (was || day).slice(0, 10) + ((b.shiny || []).includes(c) ? "s" : "") : undefined; if (was === to) continue; if (to) ev[c][b.e] = to; else delete ev[c][b.e]; await env.KV.put("e:" + c, JSON.stringify(ev[c])) }
      return json({ ev });
    }
    if (p === "/app/done") {
      const k = kidOf(b); if (!k) return json({ error: "bad" }, 400);
      const r = clean(b, await kid(env, k)); if (!r) return json({ error: "bad" }, 400);
      await env.KV.put(`k:${k.app}:${k.code}`, JSON.stringify(r)); return json({ ok: 1 });
    }
    const id = String(b.id || ""); if (!/^[a-f0-9]{32}$/.test(id)) return json({ error: "id" }, 400);
    const old = await phone(env, id);
    if (p === "/app/on") {
      const e = b.sub && b.sub.endpoint, k = b.sub && b.sub.keys, kids = (Array.isArray(b.kids) ? b.kids : []).slice(0, 6).map(kidOf);
      if (!PUSH.test(e || "") || e.length > 1000 || !k || !/^[\w-]{80,100}$/.test(k.p256dh) || !/^[\w-]{20,30}$/.test(k.auth) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.time || "") || !kids.length || kids.includes(null)) return json({ error: "bad" }, 400);
      if (!old && (await phones(env)).length >= MAX) return json({ error: "full" }, 429);
      const o = old || {};
      // A new time starts fresh, so it can still arrive today.
      await keep(env, id, { ...o, kids, sub: { endpoint: e, keys: { p256dh: k.p256dh, auth: k.auth } }, time: b.time, last: o.time === b.time ? o.last : undefined, miss: o.time === b.time ? o.miss : 0 }); return json({ ok: 1 });
    }
    if (!old) return json({ error: "unknown" }, 404);
    if (p === "/app/off") { await env.KV.delete("p:" + id); return json({ ok: 1 }) }
    if (p === "/app/ok") { if (!old.ok) await keep(env, id, { ...old, ok: 1 }); return json({ ok: 1 }) }
    if (p === "/app/open") { const d = japan(Date.now()).day; if (old.open !== d) await keep(env, id, { ...old, open: d, miss: 0 }); return json({ ok: 1 }) }
    if (p === "/app/test") {
      // wait = seconds until it goes out, so the family can lock the phone first. The answer comes back at once.
      const s = num(b.wait, 20), nap = n => new Promise(r => setTimeout(r, env.WAIT ?? n));
      if (s && ctx) { ctx.waitUntil(nap(s * 1000).then(() => send(env, old, { ...TEST, url: "/start/" })).catch(() => 0)); return json({ ok: 1 }) }
      await nap(3000);
      const st = await send(env, old, { ...TEST, url: "/start/" }).catch(() => 0);
      return json({ status: st }, st >= 200 && st < 300 ? 200 : 502);
    }
    return json({ error: "bad" }, 404);
  }
};
