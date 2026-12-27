/* Chillarakudukka — optional login + sync API (Cloudflare Pages Functions)
 *
 * DEPLOY (free tier is enough):
 *   1. Copy this file into the website repo as:  functions/api/[[path]].js
 *   2. Cloudflare dashboard -> Workers & Pages -> your Pages project
 *      -> Settings -> Bindings -> Add -> D1 database.
 *      Create a database (e.g. "chillarakudukka") and bind it with
 *      the variable name:  DB
 *   3. Redeploy. Tables are created automatically on first request.
 *
 * Endpoints (same-origin, cookie session):
 *   POST   /api/auth/register  { email, password }  -> { user }
 *   POST   /api/auth/login     { email, password }  -> { user }
 *   POST   /api/auth/logout                          -> { ok }
 *   GET    /api/auth/me                              -> { user | null }
 *   DELETE /api/auth/account                         -> { ok }
 *   GET    /api/sync                                 -> { data, version, updatedAt }
 *   PUT    /api/sync  { data, baseVersion }          -> { version, updatedAt }
 *        409 when baseVersion is stale, with the current server copy.
 *
 * Passwords are stored only as PBKDF2-SHA256 hashes with a random
 * salt. Session tokens are random; only their SHA-256 hash is kept.
 * No password reset yet (no email sending) — the app says so.
 */

const SESSION_DAYS = 180;
const PBKDF2_ITERATIONS = 100000;

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function b64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64url(bytes) {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(password, saltBytes) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes,
      iterations: PBKDF2_ITERATIONS },
    key, 256);
  return new Uint8Array(bits);
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function ensureTables(db) {
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
      salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sync_data (
      user_id TEXT PRIMARY KEY, data TEXT NOT NULL,
      version INTEGER NOT NULL, updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT NOT NULL, at INTEGER NOT NULL)`),
  ]);
}

function sessionCookie(request, token, maxAge) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `ck_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
}
async function createSession(db, request, userId) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const expires = Date.now() + SESSION_DAYS * 24 * 3600 * 1000;
  await db.prepare(
    "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256Hex(token), userId, expires).run();
  return sessionCookie(request, token, SESSION_DAYS * 24 * 3600);
}
async function currentUser(db, request) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)ck_session=([^;]+)/);
  if (!match) return null;
  const row = await db.prepare(
    `SELECT u.id, u.email, s.expires_at FROM sessions s
     JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`)
    .bind(await sha256Hex(match[1])).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { id: row.id, email: row.email, token: match[1] };
}

/* Simple brute-force brake: 10 failed/any auth tries per email+IP
   per 15 minutes. */
async function rateLimited(db, request, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const key = `${email}|${ip}`;
  const since = Date.now() - 15 * 60 * 1000;
  const row = await db.prepare(
    "SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND at > ?")
    .bind(key, since).first();
  if (row && row.n >= 10) return true;
  await db.prepare("INSERT INTO attempts (key, at) VALUES (?, ?)")
    .bind(key, Date.now()).run();
  await db.prepare("DELETE FROM attempts WHERE at <= ?").bind(since).run();
  return false;
}

function validEmail(email) {
  return typeof email === "string" && email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const path = (Array.isArray(params.path) ? params.path : [params.path])
    .filter(Boolean).join("/");
  const method = request.method.toUpperCase();

  if (!env.DB) {
    return json({ error: "Sync storage is not set up yet." }, 503);
  }
  const db = env.DB;
  try {
    await ensureTables(db);
  } catch (e) {
    return json({ error: "Sync storage is not set up yet." }, 503);
  }

  let body = {};
  if (method === "POST" || method === "PUT") {
    const text = await request.text();
    if (text.length > 65536) return json({ error: "Data too large." }, 413);
    try { body = text ? JSON.parse(text) : {}; }
    catch (e) { return json({ error: "Invalid request." }, 400); }
  }

  /* ---------- auth ---------- */
  if (path === "auth/register" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!validEmail(email) || password.length < 8 || password.length > 128) {
      return json({ error: "Enter a valid email and a password of at least 8 characters." }, 400);
    }
    if (await rateLimited(db, request, email)) {
      return json({ error: "Too many tries — wait a few minutes and try again." }, 429);
    }
    const existing = await db.prepare("SELECT id FROM users WHERE email = ?")
      .bind(email).first();
    if (existing) {
      return json({ error: "An account with this email already exists — log in instead." }, 409);
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPassword(password, salt);
    const id = crypto.randomUUID();
    await db.prepare(
      "INSERT INTO users (id, email, salt, hash, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(id, email, b64(salt), b64(hash), new Date().toISOString()).run();
    const cookie = await createSession(db, request, id);
    return json({ user: { email } }, 200, { "Set-Cookie": cookie });
  }

  if (path === "auth/login" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!validEmail(email) || !password) {
      return json({ error: "Enter your email and password." }, 400);
    }
    if (await rateLimited(db, request, email)) {
      return json({ error: "Too many tries — wait a few minutes and try again." }, 429);
    }
    const user = await db.prepare(
      "SELECT id, email, salt, hash FROM users WHERE email = ?")
      .bind(email).first();
    /* Hash either way so timing does not reveal registered emails. */
    const salt = user ? unb64(user.salt) : new Uint8Array(16);
    const hash = await hashPassword(password, salt);
    if (!user || !timingSafeEqual(hash, unb64(user.hash))) {
      return json({ error: "Email or password is wrong." }, 401);
    }
    const cookie = await createSession(db, request, user.id);
    return json({ user: { email: user.email } }, 200, { "Set-Cookie": cookie });
  }

  if (path === "auth/logout" && method === "POST") {
    const user = await currentUser(db, request);
    if (user) {
      await db.prepare("DELETE FROM sessions WHERE token_hash = ?")
        .bind(await sha256Hex(user.token)).run();
    }
    return json({ ok: true }, 200,
      { "Set-Cookie": sessionCookie(request, "", 0) });
  }

  if (path === "auth/me" && method === "GET") {
    const user = await currentUser(db, request);
    return json({ user: user ? { email: user.email } : null });
  }

  if (path === "auth/account" && method === "DELETE") {
    const user = await currentUser(db, request);
    if (!user) return json({ error: "Not logged in." }, 401);
    await db.batch([
      db.prepare("DELETE FROM sync_data WHERE user_id = ?").bind(user.id),
      db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
      db.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
    ]);
    return json({ ok: true }, 200,
      { "Set-Cookie": sessionCookie(request, "", 0) });
  }

  /* ---------- sync ---------- */
  if (path === "sync" && (method === "GET" || method === "PUT")) {
    const user = await currentUser(db, request);
    if (!user) return json({ error: "Not logged in." }, 401);

    if (method === "GET") {
      const row = await db.prepare(
        "SELECT data, version, updated_at FROM sync_data WHERE user_id = ?")
        .bind(user.id).first();
      if (!row) return json({ data: null, version: 0, updatedAt: null });
      let data = null;
      try { data = JSON.parse(row.data); } catch (e) {}
      return json({ data, version: row.version, updatedAt: row.updated_at });
    }

    const data = body.data;
    if (!data || typeof data !== "object" ||
        data.app !== "Chillarakudukka" ||
        !data.marked || typeof data.marked !== "object") {
      return json({ error: "Invalid sync data." }, 400);
    }
    const baseVersion = Number(body.baseVersion) || 0;
    const row = await db.prepare(
      "SELECT data, version, updated_at FROM sync_data WHERE user_id = ?")
      .bind(user.id).first();
    if (row && row.version !== baseVersion) {
      let serverData = null;
      try { serverData = JSON.parse(row.data); } catch (e) {}
      return json({
        error: "Your account has newer data from another device.",
        data: serverData, version: row.version, updatedAt: row.updated_at,
      }, 409);
    }
    const version = (row ? row.version : 0) + 1;
    const updatedAt = new Date().toISOString();
    await db.prepare(
      `INSERT INTO sync_data (user_id, data, version, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         data = excluded.data, version = excluded.version,
         updated_at = excluded.updated_at`)
      .bind(user.id, JSON.stringify(data), version, updatedAt).run();
    return json({ version, updatedAt });
  }

  return json({ error: "Not found." }, 404);
}
