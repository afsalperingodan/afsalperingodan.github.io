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
 * WELCOME + FORGOT-PASSWORD MAIL (free, pick ONE provider):
 *   The app sends a welcome mail when an account is created and a
 *   password-reset link (valid 1 hour, single use) on request.
 *   Mail only sends once a provider key + sender are set as
 *   environment variables / secrets on the Pages project
 *   (Settings -> Variables and Secrets), then redeploy:
 *
 *   Option A — Resend (domain sender, nicest):
 *     RESEND_API_KEY = re_...            (free account at resend.com)
 *     MAIL_FROM      = Chillarakudukka <hello@chillarakkudukka.online>
 *     First verify the domain in Resend and add the DNS records it
 *     shows (DKIM/SPF) in Cloudflare DNS for chillarakkudukka.online.
 *
 *   Option B — Brevo (quick start, verified sender):
 *     BREVO_API_KEY  = xkeysib-...       (free account at brevo.com)
 *     MAIL_FROM      = Chillarakudukka <chillarakudukka@gmail.com>
 *     First verify that sender address in Brevo (it emails a code).
 *     Verifying the domain in Brevo later lets MAIL_FROM use
 *     hello@chillarakkudukka.online instead.
 *
 *   Optional:
 *     APP_URL        = https://chillarakkudukka.online
 *       (base for links in mail; defaults to the request origin —
 *        set it so reset links always point at the real site)
 *     MAIL_REPLY_TO  = chillarakudukka@gmail.com
 *
 *   Both mails show the kuduka icon in the header, loaded from
 *   <APP_URL>/assets/kuduka-icon.png — keep that file on the site.
 *
 *   Until a provider is configured, registration still works (the
 *   response says welcomeEmail: "not_configured") and the forgot
 *   endpoint answers 503 mail_not_configured, so the app can say so
 *   plainly instead of promising a mail that never arrives.
 *
 * Endpoints (same-origin, cookie session):
 *   POST   /api/auth/register  { email, password }
 *          -> { user, welcomeEmail, mailConfigured }
 *   POST   /api/auth/login     { email, password }  -> { user, mailConfigured }
 *   POST   /api/auth/forgot    { email }            -> { ok }  (always
 *          generic when mail is on, so it never reveals whether an
 *          account exists)
 *   POST   /api/auth/reset     { token, password }  -> { user }
 *          (logs this device in; other sessions are signed out)
 *   POST   /api/auth/logout                          -> { ok }
 *   POST   /api/auth/verify    { password }          -> { ok }
 *        (step-up: marks this session password-verified for
 *        5 minutes; account deletion and sensitive sync changes
 *        — a changed/removed UPI ID, or wiping all marked boxes —
 *        require it server-side, the session cookie alone is
 *        not enough)
 *   GET    /api/auth/me                              -> { user | null, mailConfigured }
 *   DELETE /api/auth/account   { password }          -> { ok }
 *        (password in the body, or a recent auth/verify)
 *   GET    /api/admin/users                          -> { count, users: [{ name }] }
 *        (admin only — afsalperingodan@gmail.com; names only,
 *        never emails, UPI IDs or synced data)
 *   GET    /api/sync                                 -> { data, version, updatedAt }
 *   PUT    /api/sync  { data, baseVersion }          -> { version, updatedAt }
 *        409 when baseVersion is stale, with the current server copy.
 *
 * Passwords are stored only as PBKDF2-SHA256 hashes with a random
 * salt. Session and reset tokens are random; only their SHA-256
 * hashes are kept.
 *
 * ADMIN ANALYTICS (owner only):
 *   The sole admin is afsalperingodan@gmail.com (ADMIN_EMAIL
 *   below) — no Cloudflare variable to set. Only a session logged
 *   in with that exact email gets isAdmin: true and can call
 *   GET /api/admin/users; everyone else (guests and normal
 *   logged-in users) never sees the Admin section in Settings and
 *   gets 403 from the endpoint. The endpoint returns only the
 *   account count and each account's saved name (from its synced
 *   "Name on the account", or null when none was saved) — no
 *   emails or other data.
 */

const SESSION_DAYS = 180;
const PBKDF2_ITERATIONS = 100000;
const RESET_MINUTES = 60;
const SUPPORT_EMAIL = "chillarakudukka@gmail.com";

/* The one and only admin account. A session logged in with
   exactly this email sees Settings -> Admin; nobody else does,
   and no environment variable can add another admin. */
const ADMIN_EMAIL = "afsalperingodan@gmail.com";
function isAdminEmail(env, email) {
  return !!email &&
    String(email).trim().toLowerCase() === ADMIN_EMAIL;
}
function publicUser(env, email) {
  return { email, isAdmin: isAdminEmail(env, email) };
}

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
      expires_at INTEGER NOT NULL, verified_at INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sync_data (
      user_id TEXT PRIMARY KEY, data TEXT NOT NULL,
      version INTEGER NOT NULL, updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT NOT NULL, at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS password_resets (
      token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL, used_at INTEGER,
      created_at INTEGER NOT NULL)`),
  ]);
  /* Older databases: add the step-up column if it is missing. */
  try {
    await db.prepare(
      "ALTER TABLE sessions ADD COLUMN verified_at INTEGER").run();
  } catch (e) { /* column already there */ }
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
    `SELECT u.id, u.email, s.expires_at, s.verified_at FROM sessions s
     JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`)
    .bind(await sha256Hex(match[1])).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { id: row.id, email: row.email, token: match[1],
           verifiedAt: row.verified_at || 0 };
}

const STEP_UP_MS = 5 * 60 * 1000;
function recentlyVerified(user) {
  return !!user && Date.now() - (user.verifiedAt || 0) < STEP_UP_MS;
}
async function passwordMatches(db, userId, password) {
  if (!password || password.length > 128) return false;
  const row = await db.prepare(
    "SELECT salt, hash FROM users WHERE id = ?").bind(userId).first();
  if (!row) return false;
  const hash = await hashPassword(password, unb64(row.salt));
  return timingSafeEqual(hash, unb64(row.hash));
}
/* Sensitive actions need the account password, verified here on
   the server: either sent with this request, or entered moments
   ago via auth/verify on this same session. */
async function stepUpOk(db, request, user, body) {
  if (recentlyVerified(user)) return true;
  const password = String((body && body.password) || "");
  if (!password) return false;
  if (await rateLimited(db, request, user.email, "verify")) return false;
  return passwordMatches(db, user.id, password);
}

/* Simple brute-force brake, keyed per scope so forgot-password tries
   never lock normal logins (and vice versa). */
async function rateLimitedKey(db, key, limit) {
  const since = Date.now() - 15 * 60 * 1000;
  const row = await db.prepare(
    "SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND at > ?")
    .bind(key, since).first();
  if (row && row.n >= limit) return true;
  await db.prepare("INSERT INTO attempts (key, at) VALUES (?, ?)")
    .bind(key, Date.now()).run();
  await db.prepare("DELETE FROM attempts WHERE at <= ?").bind(since).run();
  return false;
}
async function rateLimited(db, request, email, scope = "auth", limit = 10) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return rateLimitedKey(db, `${scope}|${email}|${ip}`, limit);
}

function validEmail(email) {
  return typeof email === "string" && email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

/* ---------- mail (welcome + password reset) ---------- */

function parseMailFrom(raw) {
  const value = String(raw || "").trim();
  const match = value.match(/^(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>$/);
  if (match) return { name: match[1].trim() || "Chillarakudukka", email: match[2] };
  if (validEmail(value)) return { name: "Chillarakudukka", email: value };
  return null;
}
function mailConfigured(env) {
  return Boolean(
    (env.RESEND_API_KEY || env.BREVO_API_KEY) && parseMailFrom(env.MAIL_FROM));
}
function appBaseUrl(env, request) {
  const configured = String(env.APP_URL || "").trim().replace(/\/+$/, "");
  if (/^https:\/\/[^\s/]+$/.test(configured)) return configured;
  return new URL(request.url).origin;
}
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

/* Sends one mail through whichever free provider is configured.
   Never throws: returns "sent" | "not_configured" | "failed" so a
   mail hiccup can never break registration or leak account info. */
async function sendMail(env, { to, subject, text, html }) {
  const from = parseMailFrom(env.MAIL_FROM);
  if (!from || (!env.RESEND_API_KEY && !env.BREVO_API_KEY)) {
    return "not_configured";
  }
  const replyTo = validEmail(String(env.MAIL_REPLY_TO || "").trim())
    ? String(env.MAIL_REPLY_TO).trim() : SUPPORT_EMAIL;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    let res;
    if (env.RESEND_API_KEY) {
      res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        signal: ctrl.signal,
        headers: {
          "Authorization": `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: `${from.name} <${from.email}>`,
          to: [to],
          reply_to: replyTo,
          subject, text, html,
        }),
      });
    } else {
      res = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        signal: ctrl.signal,
        headers: {
          "api-key": env.BREVO_API_KEY,
          "Content-Type": "application/json",
          "Accept": "application/json",
        },
        body: JSON.stringify({
          sender: { name: from.name, email: from.email },
          to: [{ email: to }],
          replyTo: { email: replyTo },
          subject,
          textContent: text,
          htmlContent: html,
        }),
      });
    }
    if (!res.ok) {
      /* Status only — never log the address, token or provider body. */
      console.error("mail send failed", res.status);
      return "failed";
    }
    return "sent";
  } catch (e) {
    console.error("mail send failed", "network");
    return "failed";
  } finally {
    clearTimeout(timer);
  }
}

function mailHtml(heading, paragraphs, buttonLabel, buttonUrl, base) {
  const body = paragraphs
    .map((p) => `<p style="margin:0 0 14px;line-height:1.55">${p}</p>`)
    .join("");
  const button = buttonLabel && buttonUrl
    ? `<p style="margin:22px 0"><a href="${escapeHtml(buttonUrl)}" ` +
      `style="display:inline-block;background:#111110;color:#ffffff;` +
      `text-decoration:none;font-weight:700;padding:13px 22px;` +
      `border-radius:999px">${escapeHtml(buttonLabel)}</a></p>`
    : "";
  /* Kuduka icon in the header, beside the name. Hosted on the site
     itself (mail apps block embedded/data-URI images); if images are
     off, the alt text and the name beside it still read fine. */
  const header = base
    ? `<table role="presentation" cellpadding="0" cellspacing="0" ` +
      `style="border-collapse:collapse;margin:0 0 14px"><tr>` +
      `<td style="padding:0 12px 0 0;vertical-align:middle">` +
      `<a href="${escapeHtml(base)}/" style="text-decoration:none">` +
      `<img src="${escapeHtml(base)}/assets/kuduka-icon.png" ` +
      `width="56" height="56" alt="Chillarakudukka" ` +
      `style="display:block;width:56px;height:56px;border:0" /></a></td>` +
      `<td style="padding:0;vertical-align:middle;font-weight:800;` +
      `font-size:18px">Chillarakudukka</td></tr></table>`
    : `<p style="margin:0 0 6px;font-weight:800;font-size:18px">Chillarakudukka</p>`;
  return `<!doctype html><html><body style="margin:0;background:#e9e9e7;` +
    `font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;color:#111110">` +
    `<div style="max-width:520px;margin:0 auto;padding:28px 18px">` +
    `<div style="background:#ffffff;border-radius:24px;padding:30px 28px">` +
    header +
    `<h1 style="margin:0 0 16px;font-size:24px;line-height:1.25">${escapeHtml(heading)}</h1>` +
    body + button +
    `<p style="margin:20px 0 0;color:#7a7a76;font-size:13px;line-height:1.55">` +
    `Chillarakudukka never asks for your UPI PIN, OTP or bank password. ` +
    `Questions? Write to <a href="mailto:${SUPPORT_EMAIL}" style="color:#111110">${SUPPORT_EMAIL}</a>.</p>` +
    `</div></div></body></html>`;
}

async function sendWelcomeMail(env, request, email) {
  const base = appBaseUrl(env, request);
  const text = [
    "Welcome to Chillarakudukka!",
    "",
    `Your account is ready for ${email}. Your boxes, streak and UPI ID`,
    "now sync between your phone and computer when you log in from",
    "Settings -> Login & sync.",
    "",
    `Open Chillarakudukka: ${base}/#settings`,
    "",
    "Forgot your password later? Tap Forgot password on the login",
    "form and we will email you a reset link.",
    "",
    "Chillarakudukka never asks for your UPI PIN, OTP or bank password.",
    `Questions? Write to ${SUPPORT_EMAIL}.`,
  ].join("\n");
  const html = mailHtml("Welcome to Chillarakudukka!", [
    `Your account is ready for <b>${escapeHtml(email)}</b>. Your boxes, ` +
      `streak and UPI ID now sync between your phone and computer when ` +
      `you log in from <b>Settings &rarr; Login &amp; sync</b>.`,
    `Forgot your password later? Tap <b>Forgot password</b> on the ` +
      `login form and we will email you a reset link.`,
  ], "Open Chillarakudukka", `${base}/#settings`, base);
  return sendMail(env, {
    to: email,
    subject: "Welcome to Chillarakudukka",
    text, html,
  });
}

async function sendResetMail(env, request, email, token) {
  const base = appBaseUrl(env, request);
  const link = `${base}/?reset=${encodeURIComponent(token)}#settings`;
  const text = [
    "Reset your Chillarakudukka password",
    "",
    `We got a request to reset the password for ${email}.`,
    `Choose a new password here (link works once, for ${RESET_MINUTES} minutes):`,
    "",
    link,
    "",
    "If you did not ask for this, ignore this mail — your password",
    "stays the same.",
    "",
    "Chillarakudukka never asks for your UPI PIN, OTP or bank password.",
    `Questions? Write to ${SUPPORT_EMAIL}.`,
  ].join("\n");
  const html = mailHtml("Reset your password", [
    `We got a request to reset the password for <b>${escapeHtml(email)}</b>.`,
    `This link works <b>once</b>, for <b>${RESET_MINUTES} minutes</b>. ` +
      `After you set a new password, other devices are signed out.`,
    `If you did not ask for this, ignore this mail — your password stays the same.`,
  ], "Choose a new password", link, base);
  return sendMail(env, {
    to: email,
    subject: "Reset your Chillarakudukka password",
    text, html,
  });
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
  if (method === "POST" || method === "PUT" || method === "DELETE") {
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
    /* Welcome mail is best-effort: the account exists either way. */
    const welcomeEmail = await sendWelcomeMail(env, request, email);
    return json(
      { user: publicUser(env, email), welcomeEmail, mailConfigured: mailConfigured(env) },
      200, { "Set-Cookie": cookie });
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
    return json(
      { user: publicUser(env, user.email), mailConfigured: mailConfigured(env) },
      200, { "Set-Cookie": cookie });
  }

  /* Forgot password: email a single-use reset link. The answer is
     the same whether or not the account exists. */
  if (path === "auth/forgot" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    if (!validEmail(email)) {
      return json({ error: "Enter your account email." }, 400);
    }
    if (!mailConfigured(env)) {
      return json({
        error: "Password reset email is not switched on yet.",
        code: "mail_not_configured",
      }, 503);
    }
    if (await rateLimited(db, request, email, "forgot", 5)) {
      return json({ error: "Too many tries — wait a few minutes and try again." }, 429);
    }
    const user = await db.prepare("SELECT id, email FROM users WHERE email = ?")
      .bind(email).first();
    /* Generate + hash a token either way, so the work (and timing)
       looks the same for unknown emails. */
    const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash = await sha256Hex(token);
    if (user) {
      const now = Date.now();
      await db.batch([
        /* A new link replaces any older unused one. */
        db.prepare("DELETE FROM password_resets WHERE user_id = ? AND used_at IS NULL")
          .bind(user.id),
        db.prepare("DELETE FROM password_resets WHERE expires_at <= ?")
          .bind(now),
        db.prepare(
          `INSERT INTO password_resets
             (token_hash, user_id, expires_at, used_at, created_at)
           VALUES (?, ?, ?, NULL, ?)`)
          .bind(tokenHash, user.id, now + RESET_MINUTES * 60 * 1000, now),
      ]);
      await sendResetMail(env, request, user.email, token);
    }
    return json({ ok: true });
  }

  /* Reset password from the emailed link: single use, then this
     device is logged in and every other session is signed out. */
  if (path === "auth/reset" && method === "POST") {
    const token = String(body.token || "");
    const password = String(body.password || "");
    if (password.length < 8 || password.length > 128) {
      return json({ error: "Enter a new password of at least 8 characters." }, 400);
    }
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (await rateLimitedKey(db, `reset|${ip}`, 10)) {
      return json({ error: "Too many tries — wait a few minutes and try again." }, 429);
    }
    const invalid = () => json({
      error: "This reset link is invalid or has expired. Request a new one.",
      code: "invalid_reset_link",
    }, 400);
    if (!/^[A-Za-z0-9_-]{20,128}$/.test(token)) return invalid();
    const tokenHash = await sha256Hex(token);
    const row = await db.prepare(
      `SELECT r.user_id, r.expires_at, r.used_at, u.email
       FROM password_resets r JOIN users u ON u.id = r.user_id
       WHERE r.token_hash = ?`)
      .bind(tokenHash).first();
    if (!row || row.used_at || row.expires_at < Date.now()) return invalid();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPassword(password, salt);
    await db.batch([
      db.prepare("UPDATE users SET salt = ?, hash = ? WHERE id = ?")
        .bind(b64(salt), b64(hash), row.user_id),
      db.prepare("UPDATE password_resets SET used_at = ? WHERE token_hash = ?")
        .bind(Date.now(), tokenHash),
      db.prepare("DELETE FROM password_resets WHERE user_id = ? AND token_hash != ?")
        .bind(row.user_id, tokenHash),
      /* Sign out every other device after a password change. */
      db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(row.user_id),
    ]);
    const cookie = await createSession(db, request, row.user_id);
    return json(
      { user: publicUser(env, row.email), mailConfigured: mailConfigured(env) },
      200, { "Set-Cookie": cookie });
  }

  if (path === "auth/verify" && method === "POST") {
    const user = await currentUser(db, request);
    if (!user) return json({ error: "Not logged in." }, 401);
    if (await rateLimited(db, request, user.email, "verify")) {
      return json({ error: "Too many tries — wait a few minutes and try again." }, 429);
    }
    const password = String(body.password || "");
    if (!(await passwordMatches(db, user.id, password))) {
      return json({ error: "Email or password is wrong." }, 401);
    }
    await db.prepare(
      "UPDATE sessions SET verified_at = ? WHERE token_hash = ?")
      .bind(Date.now(), await sha256Hex(user.token)).run();
    return json({ ok: true });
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
    return json({
      user: user ? publicUser(env, user.email) : null,
      mailConfigured: mailConfigured(env),
    });
  }

  if (path === "auth/account" && method === "DELETE") {
    const user = await currentUser(db, request);
    if (!user) return json({ error: "Not logged in." }, 401);
    if (!(await stepUpOk(db, request, user, body))) {
      return json({
        error: "Enter your account password to delete your account.",
        code: "password_required",
      }, 403);
    }
    await db.batch([
      db.prepare("DELETE FROM sync_data WHERE user_id = ?").bind(user.id),
      db.prepare("DELETE FROM password_resets WHERE user_id = ?").bind(user.id),
      db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
      db.prepare("DELETE FROM users WHERE id = ?").bind(user.id),
    ]);
    return json({ ok: true }, 200,
      { "Set-Cookie": sessionCookie(request, "", 0) });
  }

  /* ---------- admin analytics (owner only) ----------
     Count + names only. The check is server-side on the session's
     email against ADMIN_EMAIL, so hiding the section in the app
     is never the only guard. */
  if (path === "admin/users" && method === "GET") {
    const user = await currentUser(db, request);
    if (!user) return json({ error: "Not logged in." }, 401);
    if (!isAdminEmail(env, user.email)) {
      return json({ error: "Not available." }, 403);
    }
    const rows = await db.prepare(
      `SELECT s.data AS data FROM users u
       LEFT JOIN sync_data s ON s.user_id = u.id
       ORDER BY u.created_at ASC LIMIT 1000`).all();
    const users = (rows.results || []).map((row) => {
      let name = null;
      try {
        const data = row.data ? JSON.parse(row.data) : null;
        if (data && typeof data.name === "string" && data.name.trim()) {
          name = data.name.trim().slice(0, 80);
        }
      } catch (e) { /* unreadable sync copy: count it, no name */ }
      return { name };
    });
    return json({ count: users.length, users });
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
    /* Sensitive replace: changing/removing the saved UPI ID, or
       wiping every marked box, needs the account password
       (recent auth/verify, or password in this body) — a stolen
       session cookie alone cannot redirect or erase savings.
       Ordinary box saves sync as before. */
    if (row) {
      let existing = null;
      try { existing = JSON.parse(row.data); } catch (e) {}
      const oldUpi = existing && typeof existing.upi === "string"
        ? existing.upi.trim() : "";
      const newUpi = typeof data.upi === "string" ? data.upi.trim() : "";
      const oldBoxes = existing && existing.marked &&
        typeof existing.marked === "object"
        ? Object.keys(existing.marked).length : 0;
      const newBoxes = Object.keys(data.marked).length;
      const sensitive =
        (oldUpi && newUpi !== oldUpi) || (oldBoxes > 0 && newBoxes === 0);
      if (sensitive && !(await stepUpOk(db, request, user, body))) {
        return json({
          error: "Enter your account password to update your " +
            "synced UPI ID or replace your synced data.",
          code: "password_required",
        }, 403);
      }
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
