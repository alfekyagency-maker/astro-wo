interface Env { DB: D1Database; ASSETS: Fetcher; MAIL_MODE: string; MAIL_FROM: string; APP_URL: string; ADMIN_EMAIL: string; SHOP_WEBHOOK_SECRET: string; SENDGRID_API_KEY?: string; SENDGRID_WEBHOOK_KEY?: string }
const enc = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const sha = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const json = (d: unknown, status = 200, headers: HeadersInit = {}) => Response.json(d, { status, headers });
const esc = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const cleanEmail = (v: unknown) => { const e = String(v ?? "").trim().toLowerCase(); return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) ? e : ""; };
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function newSecret() { return [...crypto.getRandomValues(new Uint8Array(32))].map(x => B32[x & 31]).join(""); }
async function totp(secret: string, step: number) {
  const bits = [...secret].map(c => B32.indexOf(c).toString(2).padStart(5, "0")).join("");
  const raw = new Uint8Array(bits.match(/.{8}/g)!.map(b => parseInt(b, 2)));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new DataView(new ArrayBuffer(8)); msg.setUint32(4, step);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg.buffer));
  const o = h[19] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, "0");
}

async function mail(env: Env, to: string, subject: string, html: string, unsub?: string) {
  if (env.MAIL_MODE === "log") { console.log("MAIL", to, subject, html); return true; }
  if (env.MAIL_MODE !== "sendgrid") return false;
  const res = await fetch("https://api.sendgrid.com/v3/mail/send", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.SENDGRID_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      personalizations: [{ to: [{ email: to }] }], from: { email: env.MAIL_FROM }, subject,
      content: [{ type: "text/html", value: html }],
      ...(unsub && { headers: { "List-Unsubscribe": `<${unsub}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" } }),
    }),
  });
  return res.ok;
}

const upsert = (env: Env, email: string, name: string) => env.DB.prepare(
  "INSERT INTO contacts(email,name,unsub_key) VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET name=CASE WHEN excluded.name='' THEN name ELSE excluded.name END"
).bind(email, name.slice(0, 120), random());

async function webhook(req: Request, env: Env) {
  const body = await req.text();
  const ts = req.headers.get("x-timestamp") ?? "";
  const sig = req.headers.get("x-signature") ?? "";
  if (!env.SHOP_WEBHOOK_SECRET || !/^[0-9a-f]{64}$/.test(sig) || !(Math.abs(now() - Number(ts)) < 300)) return json({ error: "unauthorized" }, 401);
  const key = await crypto.subtle.importKey("raw", enc.encode(env.SHOP_WEBHOOK_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const bytes = new Uint8Array(sig.match(/../g)!.map(b => parseInt(b, 16)));
  if (!await crypto.subtle.verify("HMAC", key, bytes, enc.encode(`${ts}.${body}`))) return json({ error: "unauthorized" }, 401);
  let d: any; try { d = JSON.parse(body); } catch { return json({ error: "bad json" }, 400); }
  const email = cleanEmail(d?.email);
  if (!email || typeof d.id !== "string" || !Number.isInteger(d.amount_cents) || d.amount_cents < 0) return json({ error: "bad payload" }, 400);
  if (await env.DB.prepare("SELECT 1 FROM events WHERE id=?").bind(d.id).first()) return json({ duplicate: true });
  // batch is one transaction: a replayed id rolls back the totals too
  await env.DB.batch([
    env.DB.prepare("INSERT INTO events VALUES(?,?,?,?)").bind(d.id, email, d.amount_cents, now()),
    upsert(env, email, String(d.name ?? "")),
    env.DB.prepare("UPDATE contacts SET orders=orders+1, spent_cents=spent_cents+? WHERE email=?").bind(d.amount_cents, email),
  ]);
  return json({ ok: true });
}

async function api(req: Request, env: Env, path: string) {
  const post = req.method === "POST";
  if (post && !req.headers.get("content-type")?.startsWith("application/json")) return json({ error: "json only" }, 415);
  const b: any = post ? await req.json().catch(() => ({})) : {};
  const db = env.DB;

  if (path === "/api/login" && post) {
    const email = cleanEmail(b.email);
    if (email && email === cleanEmail(env.ADMIN_EMAIL)) {
      // one link per minute
      const recent = await db.prepare("SELECT 1 FROM logins WHERE email=? AND expires>?").bind(email, now() + 840).first();
      if (!recent) {
        const token = random();
        await db.prepare("INSERT INTO logins VALUES(?,?,?)").bind(await sha(token), email, now() + 900).run();
        await mail(env, email, "Your sign-in link", `<a href="${env.APP_URL}/#login=${token}">Sign in</a>`);
      }
    }
    return json({ ok: true });
  }
  if (path === "/api/verify" && post) {
    const row = await db.prepare("DELETE FROM logins WHERE hash=? AND expires>? RETURNING email").bind(await sha(String(b.token)), now()).first<{ email: string }>();
    if (!row) return json({ error: "Link expired. Request a new one." }, 401);
    await db.prepare("INSERT OR IGNORE INTO users(email,totp) VALUES(?,?)").bind(row.email, newSecret()).run();
    const sid = random();
    await db.prepare("INSERT INTO sessions(hash,email,expires) VALUES(?,?,?)").bind(await sha(sid), row.email, now() + 43200).run();
    const secure = env.APP_URL.startsWith("https:") ? "; Secure" : "";
    return json({ ok: true }, 200, { "Set-Cookie": `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secure}` });
  }

  const sid = req.headers.get("cookie")?.match(/(?:^|; )sid=([0-9a-f]+)/)?.[1] ?? "";
  const hash = await sha(sid);
  const s = await db.prepare("SELECT s.mfa,s.tries,u.email,u.totp,u.totp_on,u.last_step FROM sessions s JOIN users u USING(email) WHERE s.hash=? AND s.expires>?").bind(hash, now()).first<any>();
  if (!s || s.email !== cleanEmail(env.ADMIN_EMAIL)) return json({ error: "signed out" }, 401);

  if (path === "/api/2fa" && post) {
    if (s.tries >= 5) return json({ error: "Too many tries. Sign in again." }, 429);
    await db.prepare("UPDATE sessions SET tries=tries+1 WHERE hash=?").bind(hash).run();
    const t = Math.floor(now() / 30);
    for (const step of [t - 1, t, t + 1]) {
      if (step > s.last_step && await totp(s.totp, step) === String(b.code)) {
        await db.batch([
          db.prepare("UPDATE users SET totp_on=1,last_step=? WHERE email=?").bind(step, s.email),
          db.prepare("UPDATE sessions SET mfa=1 WHERE hash=?").bind(hash),
        ]);
        return json({ ok: true });
      }
    }
    return json({ error: "Wrong code." }, 401);
  }
  if (!s.mfa) return json({ need2fa: true, secret: s.totp_on ? undefined : s.totp }, 403);

  if (path === "/api/contacts" && !post) {
    const tag = new URL(req.url).searchParams.get("tag") ?? "";
    const r = await db.prepare("SELECT c.email,c.name,c.orders,c.spent_cents,c.unsubscribed,(SELECT group_concat(tag,', ') FROM tags WHERE contact_id=c.id) tags FROM contacts c WHERE ?1='' OR EXISTS(SELECT 1 FROM tags WHERE contact_id=c.id AND tag=?1) ORDER BY c.id DESC LIMIT 200").bind(tag).all();
    return json(r.results);
  }
  if (path === "/api/contacts" && post) {
    const email = cleanEmail(b.email);
    if (!email) return json({ error: "Enter a valid email." }, 400);
    await upsert(env, email, String(b.name ?? "")).run();
    const tags = String(b.tags ?? "").split(",").map(t => t.trim()).filter(Boolean).slice(0, 10);
    for (const t of tags) await db.prepare("INSERT OR IGNORE INTO tags SELECT id,? FROM contacts WHERE email=?").bind(t, email).run();
    return json({ ok: true });
  }
  if (path === "/api/count") {
    const tag = new URL(req.url).searchParams.get("tag") ?? "";
    return json(await db.prepare("SELECT count(*) n FROM contacts c WHERE unsubscribed=0 AND (?1='' OR EXISTS(SELECT 1 FROM tags WHERE contact_id=c.id AND tag=?1))").bind(tag).first());
  }
  if (path === "/api/broadcasts" && post) {
    if (!b.subject || !b.html) return json({ error: "Subject and message are required." }, 400);
    const at = b.send_at ? Math.floor(Date.parse(b.send_at) / 1000) : now();
    if (!Number.isFinite(at)) return json({ error: "Invalid date." }, 400);
    await db.prepare("INSERT INTO broadcasts(subject,html,tag,send_at) VALUES(?,?,?,?)").bind(String(b.subject), String(b.html), String(b.tag ?? "").trim(), at).run();
    return json({ ok: true });
  }
  return json({ error: "not found" }, 404);
}

async function unsubscribe(req: Request, env: Env, key: string) {
  const headers = { "Content-Type": "text/html; charset=utf-8" };
  if (req.method === "POST") {
    await env.DB.prepare("UPDATE contacts SET unsubscribed=1 WHERE unsub_key=?").bind(key).run();
    return new Response("تم إلغاء اشتراكك. You are unsubscribed.", { headers });
  }
  return new Response('<meta name="viewport" content="width=device-width"><form method="post"><button>إلغاء الاشتراك / Unsubscribe</button></form>', { headers });
}

async function sendDue(env: Env) {
  const bc = await env.DB.prepare("SELECT * FROM broadcasts WHERE done=0 AND send_at<=? ORDER BY send_at LIMIT 1").bind(now()).first<any>();
  if (!bc) return;
  const { results } = await env.DB.prepare("SELECT id,email,name,unsub_key FROM contacts c WHERE unsubscribed=0 AND (?1='' OR EXISTS(SELECT 1 FROM tags WHERE contact_id=c.id AND tag=?1)) AND NOT EXISTS(SELECT 1 FROM sends WHERE broadcast_id=?2 AND contact_id=c.id) LIMIT 15").bind(bc.tag, bc.id).all<any>();
  if (!results.length) { await env.DB.prepare("UPDATE broadcasts SET done=1 WHERE id=?").bind(bc.id).run(); return; }
  for (const c of results) {
    const claim = await env.DB.prepare("INSERT OR IGNORE INTO sends VALUES(?,?,'sending')").bind(bc.id, c.id).run();
    if (!claim.meta.changes) continue;
    const link = `${env.APP_URL}/u/${c.unsub_key}`;
    const html = bc.html.replaceAll("{{name}}", () => esc(c.name)) + `<p><a href="${link}">Unsubscribe / إلغاء الاشتراك</a></p>`;
    const ok = await mail(env, c.email, bc.subject, html, link).catch(() => false);
    await env.DB.prepare("UPDATE sends SET status=? WHERE broadcast_id=? AND contact_id=?").bind(ok ? "sent" : "failed", bc.id, c.id).run();
  }
}

// SendGrid signs timestamp+body with ECDSA P-256; the signature is DER, WebCrypto wants r||s
const b64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
function derToRaw(d: Uint8Array) {
  const out = new Uint8Array(64);
  let i = 2;
  for (const end of [32, 64]) {
    const len = d[i + 1];
    let v = d.slice(i + 2, i + 2 + len);
    if (v.length > 32) v = v.slice(v.length - 32);
    out.set(v, end - v.length);
    i += 2 + len;
  }
  return out;
}
async function sendgridEvents(req: Request, env: Env) {
  const body = await req.text();
  const ts = req.headers.get("x-twilio-email-event-webhook-timestamp") ?? "";
  const sig = req.headers.get("x-twilio-email-event-webhook-signature") ?? "";
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("spki", b64(env.SENDGRID_WEBHOOK_KEY ?? ""), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(b64(sig)), enc.encode(ts + body));
  } catch { /* missing or malformed key or signature */ }
  if (!ok) return json({ error: "unauthorized" }, 401);
  const events: any[] = JSON.parse(body);
  const bad = events.filter(e => ["bounce", "dropped", "spamreport", "unsubscribe", "group_unsubscribe"].includes(e.event))
    .map(e => cleanEmail(e.email)).filter(Boolean);
  if (bad.length) await env.DB.batch(bad.map(e => env.DB.prepare("UPDATE contacts SET unsubscribed=1 WHERE email=?").bind(e)));
  return json({ ok: true });
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (path === "/hooks/shop" && req.method === "POST") return webhook(req, env);
    if (path === "/hooks/sendgrid" && req.method === "POST") return sendgridEvents(req, env);
    if (path.startsWith("/u/")) return unsubscribe(req, env, path.slice(3));
    if (path.startsWith("/api/")) return api(req, env, path);
    return env.ASSETS.fetch(req);
  },
  async scheduled(_e, env) { await sendDue(env); },
} satisfies ExportedHandler<Env>;
