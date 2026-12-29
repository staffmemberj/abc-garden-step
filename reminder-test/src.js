// ABC Garden reminder test. One Worker: test page + reminder sender.
// Needs a KV binding named KV and a cron trigger every 5 minutes.
const LOCK = "{{LOCK}}"; // SHA-256 of the key; the page only opens with ?k=key
const PUSH = /^https:\/\/(fcm\.googleapis\.com|web\.push\.apple\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+\.notify\.windows\.com)\//;
const MAX = 10, te = new TextEncoder();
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
  const head = part({ typ: "JWT", alg: "ES256" }) + "." + part({ aud: new URL(rec.sub.endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: rec.origin });
  const k = await crypto.subtle.importKey("jwk", v.jwk, EC, false, ["sign"]);
  const sig = b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, te.encode(head)));
  const r = await fetch(rec.sub.endpoint, { method: "POST", body: await seal(rec.sub, JSON.stringify(msg)),
    headers: { TTL: "10800", Urgency: "high", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", Authorization: `vapid t=${head}.${sig}, k=${v.pub}` } });
  return r.status;
}
const subs = async env => (await env.KV.get("subs", "json")) || {};
const save = (env, s) => env.KV.put("subs", JSON.stringify(s));
const TEST = { title: "テストのお知らせです", body: "届きました！これで準備ができました。" };
const DAILY = { title: "10分だけ、スマホを貸してください", body: "今日の英語の練習ができます。終わると、お庭に新しいものが1つ増えます。" };
// Japan has no summer time, so a fixed 9 hours is right.
export const japan = ms => { const d = new Date(ms + 324e5).toISOString(); return { day: d.slice(0, 10), min: +d.slice(11, 13) * 60 + +d.slice(14, 16) } };

async function daily(env, now) {
  const s = await subs(env), { day, min } = japan(now); let dirty = false;
  for (const id in s) {
    const r = s[id], [h, m] = r.time.split(":").map(Number), late = min - (h * 60 + m);
    if (late < 0 || late > 30 || r.last === day || r.done === day) continue;
    const st = await send(env, r, DAILY).catch(() => 0);
    if (st === 404 || st === 410) { delete s[id]; dirty = true }
    else if (st >= 200 && st < 300) { r.last = day; dirty = true }
    r.status = st;
  }
  if (dirty) await save(env, s);
}

const json = (o, status = 200) => Response.json(o, { status, headers: { "Cache-Control": "no-store" } });
const file = (b, type) => new Response(b, { headers: { "Content-Type": type, "Cache-Control": "no-cache", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer" } });
export default {
  async scheduled(e, env) { await daily(env, e.scheduledTime) },
  async fetch(req, env, ctx) {
    const u = new URL(req.url), p = u.pathname;
    if (p === "/icon-192.png") return file(un(I192), "image/png");
    if (p === "/icon-512.png") return file(un(I512), "image/png");
    const key = u.searchParams.get("k") || "";
    if (b64(await crypto.subtle.digest("SHA-256", te.encode(key))) !== LOCK) return new Response("Not found", { status: 404 });
    if (p === "/sw.js") return file(SW.replaceAll("%K%", key), "text/javascript");
    if (p === "/app.webmanifest") return file(JSON.stringify({ name: "ABC Garden", short_name: "ABC Garden", id: "/", start_url: "/?k=" + key, scope: "/", display: "standalone", background_color: "#ffbe00", theme_color: "#ffbe00",
      icons: [192, 512].map(n => ({ src: `/icon-${n}.png`, sizes: `${n}x${n}`, type: "image/png", purpose: "any" })) }), "application/manifest+json");
    if (p === "/" && req.method === "GET") return file(PAGE.replaceAll("%K%", key).replace("%PUB%", (await vapid(env)).pub), "text/html;charset=utf-8");
    if (req.method !== "POST" || !p.startsWith("/api/")) return new Response("Not found", { status: 404 });
    let b; try { b = await req.json() } catch { return json({ error: "bad" }, 400) }
    const s = await subs(env), id = String(b.id || "");
    if (!/^[a-f0-9]{32}$/.test(id)) return json({ error: "id" }, 400);
    if (p === "/api/on") {
      const e = b.sub && b.sub.endpoint, k = b.sub && b.sub.keys;
      if (!PUSH.test(e || "") || !k || !k.p256dh || !k.auth || !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.time || "")) return json({ error: "bad" }, 400);
      if (!s[id] && Object.keys(s).length >= MAX) return json({ error: "full" }, 429);
      const old = s[id] || {};
      // A new time starts fresh, so it can still arrive today.
      s[id] = { sub: { endpoint: e, keys: { p256dh: k.p256dh, auth: k.auth } }, time: b.time, origin: u.origin, last: old.time === b.time ? old.last : undefined, done: old.done };
      await save(env, s); return json({ ok: 1 });
    }
    if (!s[id]) return json({ error: "unknown" }, 404);
    if (p === "/api/off") { delete s[id]; await save(env, s); return json({ ok: 1 }) }
    if (p === "/api/done") { s[id].done = b.undo ? undefined : japan(Date.now()).day; await save(env, s); return json({ ok: 1 }) }
    if (p === "/api/test") {
      // The wait gives time to lock the phone.
      await new Promise(r => setTimeout(r, env.WAIT ?? 10000));
      const st = await send(env, s[id], TEST).catch(() => 0);
      return json({ status: st }, st >= 200 && st < 300 ? 200 : 502);
    }
    return new Response("Not found", { status: 404 });
  }
};
const SW = `self.addEventListener("install",()=>self.skipWaiting());self.addEventListener("activate",e=>e.waitUntil(clients.claim()));
self.addEventListener("push",e=>{let m={};try{m=e.data.json()}catch{}e.waitUntil(self.registration.showNotification(m.title||"ABC Garden",{body:m.body||"",icon:"/icon-192.png",tag:"abc",renotify:true,lang:"ja"}))});
self.addEventListener("notificationclick",e=>{e.notification.close();const u="/?k=%K%&from=reminder";e.waitUntil(clients.matchAll({type:"window",includeUncontrolled:true}).then(async c=>{if(c[0]){try{const w=await c[0].navigate(u);return (w||c[0]).focus()}catch{}}return clients.openWindow(u)}))});
self.addEventListener("fetch",()=>{});`;
const PAGE = {{PAGE}};
const I192 = "{{I192}}", I512 = "{{I512}}";
