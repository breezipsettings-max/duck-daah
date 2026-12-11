import express from "express";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const {
  ADMIN_PASSWORD, DDG_TOKEN,
  GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, GMAIL_REFRESH_TOKEN,
  GMAIL_QUERY = "to:duck.com", PORT = 3000,
} = process.env;

if (!ADMIN_PASSWORD) {
  console.error("Set ADMIN_PASSWORD.");
  process.exit(1);
}

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));

// ---------- helpers ----------
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const SESSION_MS = 7 * 24 * 3600 * 1000;

// Every login gets its own random session ID (32 bytes from the OS's secure random generator),
// kept only in server memory. IDs are never reused, and a new one is made on every login.
const sessions = new Map(); // id -> expiry time
function makeSession() {
  let id;
  do { id = crypto.randomBytes(32).toString("hex"); } while (sessions.has(id));
  sessions.set(id, Date.now() + SESSION_MS);
  while (sessions.size > 50) sessions.delete(sessions.keys().next().value); // keep only the newest 50
  return id;
}
function sessionId(req) {
  const raw = (req.headers.cookie || "").split(";").map((c) => c.trim())
    .find((c) => c.startsWith("session="));
  const id = raw ? raw.slice(8) : "";
  return /^[a-f0-9]{64}$/.test(id) ? id : null;
}
function validSession(req) {
  const id = sessionId(req);
  const exp = id && sessions.get(id);
  if (!exp) return false;
  if (exp < Date.now()) { sessions.delete(id); return false; }
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [id, exp] of sessions) if (exp < now) sessions.delete(id);
}, 3600 * 1000).unref();
const requireLogin = (req, res, next) =>
  validSession(req) ? next() : res.status(401).json({ error: "login required" });

const hits = new Map();
function limit(name, max, windowMs) {
  return (req, res, next) => {
    const key = `${name}:${req.ip}`;
    const now = Date.now();
    const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (recent.length >= max) return res.status(429).json({ error: "too many requests" });
    recent.push(now);
    hits.set(key, recent);
    next();
  };
}

// ---------- public ----------
app.get("/ping", (_req, res) => res.type("text").send("ok")); // for cron-job.org

app.post("/api/login", limit("login", 8, 15 * 60 * 1000), (req, res) => {
  const pw = req.body?.password;
  if (typeof pw !== "string" || !safeEqual(pw, ADMIN_PASSWORD))
    return res.status(401).json({ error: "wrong password" });
  res.setHeader("Set-Cookie",
    `session=${makeSession()}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`);
  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => {
  const id = sessionId(req);
  if (id) sessions.delete(id);
  res.setHeader("Set-Cookie", "session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
  res.json({ ok: true });
});

app.get("/api/me", (req, res) => res.json({ loggedIn: validSession(req) }));

// ---------- DuckDuckGo alias generation (unofficial endpoint) ----------
app.post("/api/generate", requireLogin, limit("gen", 10, 60 * 60 * 1000), async (_req, res) => {
  if (!DDG_TOKEN) return res.status(500).json({ error: "DDG_TOKEN not set" });
  try {
    const r = await fetch("https://quack.duckduckgo.com/api/email/addresses", {
      method: "POST",
      headers: { Authorization: `Bearer ${DDG_TOKEN}` },
    });
    if (!r.ok) return res.status(502).json({ error: `DuckDuckGo returned ${r.status}` });
    const { address } = await r.json();
    if (!/^[a-z0-9-]+$/.test(address || "")) return res.status(502).json({ error: "unexpected response" });
    res.json({ alias: `${address}@duck.com` });
  } catch {
    res.status(500).json({ error: "request failed" });
  }
});

// ---------- Gmail inbox (read-only, via HTTPS API) ----------
let access = { token: null, exp: 0 };
async function gmailToken() {
  if (access.token && Date.now() < access.exp) return access.token;
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: GMAIL_CLIENT_ID, client_secret: GMAIL_CLIENT_SECRET,
      refresh_token: GMAIL_REFRESH_TOKEN, grant_type: "refresh_token",
    }),
  });
  if (!r.ok) throw new Error(`token refresh failed (${r.status})`);
  const j = await r.json();
  access = { token: j.access_token, exp: Date.now() + (j.expires_in - 60) * 1000 };
  return access.token;
}

let inboxCache = { at: 0, items: [] };
app.get("/api/inbox", requireLogin, async (_req, res) => {
  if (!GMAIL_CLIENT_ID || !GMAIL_CLIENT_SECRET || !GMAIL_REFRESH_TOKEN)
    return res.status(500).json({ error: "Gmail not configured" });
  if (Date.now() - inboxCache.at < 30000) return res.json({ items: inboxCache.items });
  try {
    const token = await gmailToken();
    const auth = { Authorization: `Bearer ${token}` };
    const list = await fetch(
      `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=20&q=${encodeURIComponent(GMAIL_QUERY)}`,
      { headers: auth });
    if (!list.ok) throw new Error(`list failed (${list.status})`);
    const ids = ((await list.json()).messages || []).map((m) => m.id);
    const items = await Promise.all(ids.map(async (id) => {
      const r = await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${id}?format=metadata` +
        `&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject&metadataHeaders=Date`,
        { headers: auth });
      const m = await r.json();
      const h = Object.fromEntries((m.payload?.headers || []).map((x) => [x.name.toLowerCase(), x.value]));
      return { id, from: h.from, to: h.to, subject: h.subject, date: h.date, snippet: m.snippet };
    }));
    inboxCache = { at: Date.now(), items };
    res.json({ items });
  } catch (e) {
    res.status(502).json({ error: String(e.message || e) });
  }
});

app.use(express.static(path.join(__dirname, "public")));
app.listen(PORT, () => console.log(`duck-dash on :${PORT}`));
