// Pulse API — Cloudflare Pages Functions + D1 (binding: DB)
// Tables auto-create on first request; no manual migration needed.

const enc = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function b64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function randBytes(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return a;
}
function randToken() {
  return b64(randBytes(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function recoveryCode() {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const a = randBytes(12);
  let out = "";
  for (let i = 0; i < 12; i++) {
    out += chars[a[i] % chars.length];
    if (i % 4 === 3 && i < 11) out += "-";
  }
  return out;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashSecret(secret, saltB64) {
  const salt = saltB64 ? unb64(saltB64) : randBytes(16);
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return { salt: b64(salt), hash: b64(new Uint8Array(bits)) };
}

async function verifySecret(secret, saltB64, expectedHashB64) {
  const { hash } = await hashSecret(secret, saltB64);
  if (hash.length !== expectedHashB64.length) return false;
  let diff = 0;
  for (let i = 0; i < hash.length; i++) diff |= hash.charCodeAt(i) ^ expectedHashB64.charCodeAt(i);
  return diff === 0;
}

async function ensureSchema(db) {
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      pw_salt TEXT NOT NULL,
      pw_hash TEXT NOT NULL,
      rec_salt TEXT,
      rec_hash TEXT,
      state TEXT,
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS attempts (
      email TEXT NOT NULL,
      ts INTEGER NOT NULL
    )`),
  ]);
}

async function createSession(db, accountId) {
  const token = randToken();
  const tokenHash = await sha256Hex(token);
  await db
    .prepare("INSERT INTO sessions (token_hash, account_id, created_at) VALUES (?, ?, ?)")
    .bind(tokenHash, accountId, Date.now())
    .run();
  return token;
}

async function accountFromRequest(db, request) {
  const auth = request.headers.get("authorization") || "";
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const tokenHash = await sha256Hex(m[1].trim());
  const row = await db
    .prepare(
      "SELECT a.* FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?"
    )
    .bind(tokenHash)
    .first();
  return row || null;
}

function parseState(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

// Merge guest state into account state: account wins on conflicts,
// guest-only items are kept. Arrays of objects merge by id when present.
function mergeState(accountState, guestState) {
  if (!guestState || typeof guestState !== "object") return accountState;
  if (!accountState || typeof accountState !== "object") return guestState;
  const out = { ...guestState, ...accountState };
  for (const key of Object.keys(guestState)) {
    const g = guestState[key];
    const a = accountState[key];
    if (Array.isArray(g) && Array.isArray(a)) {
      const ids = new Set(a.map((x) => x && x.id).filter(Boolean));
      out[key] = [...a, ...g.filter((x) => !(x && x.id && ids.has(x.id)))];
    } else if (
      g && a && typeof g === "object" && typeof a === "object" && !Array.isArray(g) && !Array.isArray(a)
    ) {
      out[key] = { ...g, ...a };
    }
  }
  return out;
}

async function tooManyAttempts(db, email) {
  const since = Date.now() - 15 * 60 * 1000;
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM attempts WHERE email = ? AND ts > ?")
    .bind(email, since)
    .first();
  return row && row.n >= 10;
}
async function recordAttempt(db, email) {
  await db.prepare("INSERT INTO attempts (email, ts) VALUES (?, ?)").bind(email, Date.now()).run();
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const db = env.DB;
  if (!db) return json({ error: "Database binding DB is not configured" }, 500);

  const path = "/" + (Array.isArray(params.path) ? params.path.join("/") : params.path || "");
  const method = request.method.toUpperCase();

  try {
    await ensureSchema(db);

    let body = {};
    if (method === "POST" || method === "PUT") {
      try {
        body = await request.json();
      } catch {
        body = {};
      }
    }

    if (path === "/auth/signup" && method === "POST") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Enter a valid email" }, 400);
      if (password.length < 6) return json({ error: "Password needs at least 6 characters" }, 400);
      const existing = await db.prepare("SELECT id FROM accounts WHERE email = ?").bind(email).first();
      if (existing) return json({ error: "Account already exists. Sign in instead." }, 409);
      const pw = await hashSecret(password);
      const code = recoveryCode();
      const rec = await hashSecret(code.replace(/-/g, ""));
      const id = crypto.randomUUID();
      const state = body.guestState && typeof body.guestState === "object" ? body.guestState : null;
      await db
        .prepare(
          "INSERT INTO accounts (id, email, pw_salt, pw_hash, rec_salt, rec_hash, state, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(id, email, pw.salt, pw.hash, rec.salt, rec.hash, state ? JSON.stringify(state) : null, Date.now())
        .run();
      const token = await createSession(db, id);
      return json({ token, email, recoveryCode: code, state });
    }

    if (path === "/auth/signin" && method === "POST") {
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (await tooManyAttempts(db, email))
        return json({ error: "Too many tries. Wait 15 minutes." }, 429);
      const acct = await db.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first();
      if (!acct || !(await verifySecret(password, acct.pw_salt, acct.pw_hash))) {
        await recordAttempt(db, email);
        return json({ error: "Wrong email or password" }, 401);
      }
      let state = parseState(acct.state);
      if (body.guestState && typeof body.guestState === "object") {
        state = mergeState(state, body.guestState);
        await db.prepare("UPDATE accounts SET state = ? WHERE id = ?").bind(JSON.stringify(state), acct.id).run();
      }
      const token = await createSession(db, acct.id);
      return json({ token, email, state });
    }

    if (path === "/auth/reset" && method === "POST") {
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.recoveryCode || "").replace(/[-\s]/g, "").toUpperCase();
      const newPassword = String(body.newPassword || "");
      if (newPassword.length < 6) return json({ error: "Password needs at least 6 characters" }, 400);
      if (await tooManyAttempts(db, email))
        return json({ error: "Too many tries. Wait 15 minutes." }, 429);
      const acct = await db.prepare("SELECT * FROM accounts WHERE email = ?").bind(email).first();
      if (!acct || !acct.rec_hash || !(await verifySecret(code, acct.rec_salt, acct.rec_hash))) {
        await recordAttempt(db, email);
        return json({ error: "Wrong email or recovery code" }, 401);
      }
      const pw = await hashSecret(newPassword);
      const newCode = recoveryCode();
      const rec = await hashSecret(newCode.replace(/-/g, ""));
      await db
        .prepare("UPDATE accounts SET pw_salt = ?, pw_hash = ?, rec_salt = ?, rec_hash = ? WHERE id = ?")
        .bind(pw.salt, pw.hash, rec.salt, rec.hash, acct.id)
        .run();
      await db.prepare("DELETE FROM sessions WHERE account_id = ?").bind(acct.id).run();
      const token = await createSession(db, acct.id);
      return json({ token, email, state: parseState(acct.state), recoveryCode: newCode });
    }

    if (path === "/auth/signout" && method === "POST") {
      const auth = request.headers.get("authorization") || "";
      const m = auth.match(/^Bearer\s+(.+)$/i);
      if (m) {
        const tokenHash = await sha256Hex(m[1].trim());
        await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
      }
      return json({ ok: true });
    }

    if (path === "/state" && method === "GET") {
      const acct = await accountFromRequest(db, request);
      if (!acct) return json({ error: "Not signed in" }, 401);
      return json({ email: acct.email, state: parseState(acct.state) });
    }

    if (path === "/state" && method === "PUT") {
      const acct = await accountFromRequest(db, request);
      if (!acct) return json({ error: "Not signed in" }, 401);
      if (!body.state || typeof body.state !== "object")
        return json({ error: "Missing state" }, 400);
      const raw = JSON.stringify(body.state);
      if (raw.length > 900000) return json({ error: "State too large" }, 413);
      await db.prepare("UPDATE accounts SET state = ? WHERE id = ?").bind(raw, acct.id).run();
      return json({ ok: true });
    }

    if (path === "/health") return json({ ok: true, app: "pulse" });

    return json({ error: "Not found" }, 404);
  } catch (err) {
    return json({ error: "Server error", detail: String(err && err.message ? err.message : err) }, 500);
  }
}
