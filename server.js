import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3020);
const BASE_URL = process.env.VATARVERSE_URL || "https://vatarverse.com";
const SESSION_SECRET = process.env.SESSION_SECRET || "wedding-dm-bot-secret-2026-v1";
const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

app.use(express.json({ limit: "15mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.get("/campaign", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const sessions = new Map(); // token -> { cookie, user, jobs: [] }
const activeWorkers = new Map(); // jobId -> { paused, cancelled }
const resolvedIdCache = new Map(); // lowercase username -> 20-char hex userId

const SENT_HISTORY_FILE = path.join(__dirname, "data", "sent_history.json");
let sentHistoryCache = null;

function loadSentHistory() {
  if (sentHistoryCache) return sentHistoryCache;
  try {
    sentHistoryCache = JSON.parse(fs.readFileSync(SENT_HISTORY_FILE, "utf8")) || {};
  } catch {
    sentHistoryCache = {};
  }
  return sentHistoryCache;
}

function saveSentHistory() {
  if (!sentHistoryCache) return;
  try {
    fs.mkdirSync(path.dirname(SENT_HISTORY_FILE), { recursive: true });
    fs.writeFileSync(SENT_HISTORY_FILE, JSON.stringify(sentHistoryCache));
  } catch {}
}

function getSentSetForUser(senderUser) {
  const key = String(senderUser || "default").trim().toLowerCase().replace(/^@/, "");
  const all = loadSentHistory();
  if (!Array.isArray(all[key])) all[key] = [];
  return new Set(all[key].map((x) => String(x).toLowerCase()));
}

function markSentForUser(senderUser, keys = [], flush = false) {
  const key = String(senderUser || "default").trim().toLowerCase().replace(/^@/, "");
  const all = loadSentHistory();
  if (!Array.isArray(all[key])) all[key] = [];
  const existing = new Set(all[key].map((x) => String(x).toLowerCase()));
  let changed = false;
  for (const k of keys) {
    const clean = String(k || "").trim().toLowerCase().replace(/^@/, "");
    if (clean && !existing.has(clean)) {
      existing.add(clean);
      all[key].push(clean);
      changed = true;
    }
  }
  if (flush && changed) saveSentHistory();
}

async function resolvePlayerId(cookie, usernameOrId) {
  const raw = String(usernameOrId || "").trim().replace(/^@/, "");
  if (!raw) return null;
  if (/^[a-f0-9]{16,24}$/i.test(raw)) return raw;
  const key = raw.toLowerCase();
  if (resolvedIdCache.has(key)) return resolvedIdCache.get(key);

  const r = await fetchGame(cookie, `/api/players?q=${encodeURIComponent(raw)}`);
  if (!r.ok || !Array.isArray(r.data?.players)) return null;
  const exact = r.data.players.find((p) => String(p.username || "").toLowerCase() === key) || r.data.players[0];
  if (exact?.id) {
    resolvedIdCache.set(key, exact.id);
    return exact.id;
  }
  return null;
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data?.cookie || !data?.user || (data.exp && data.exp < Date.now())) return null;
    return data;
  } catch {
    return null;
  }
}

function getSession(req) {
  const token = String(req.headers["x-bot-token"] || "").trim();
  if (!token) return null;
  if (sessions.has(token)) return { token, ...sessions.get(token) };
  const decoded = verifyToken(token);
  if (!decoded) return null;
  const sess = { cookie: decoded.cookie, user: decoded.user, jobs: [] };
  sessions.set(token, sess);
  return { token, ...sess };
}

function requireAuth(req, res, next) {
  const sess = getSession(req);
  if (!sess) return res.status(401).json({ error: "Please log in first." });
  req.sess = sess;
  next();
}

function mergeSetCookies(baseCookie, setCookieHeaders) {
  const jar = {};
  for (const part of String(baseCookie || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) jar[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  for (const sc of setCookieHeaders || []) {
    const kv = sc.split(";")[0];
    const eq = kv.indexOf("=");
    if (eq > 0) jar[kv.slice(0, eq).trim()] = kv.slice(eq + 1).trim();
  }
  return Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

async function fetchGame(cookie, urlPath, opts = {}) {
  const res = await fetch(`${BASE_URL}${urlPath}`, {
    ...opts,
    headers: {
      cookie: cookie || "",
      accept: "application/json",
      "user-agent": USER_AGENT,
      origin: BASE_URL,
      referer: `${BASE_URL}/`,
      ...(opts.body ? { "content-type": "application/json" } : {}),
      ...(opts.headers || {})
    }
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

// =========================================================================
// AUTH ROUTES
// =========================================================================
app.post("/api/auth/login", async (req, res) => {
  const username = String(req.body?.username || "").trim().replace(/^@/, "");
  const password = String(req.body?.password || "");
  if (!username || !password) return res.status(400).json({ error: "Username and password required." });
  try {
    const loginRes = await fetch(`${BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        origin: BASE_URL,
        referer: `${BASE_URL}/`,
        "user-agent": USER_AGENT
      },
      body: JSON.stringify({ username, password })
    });
    const d = await loginRes.json().catch(() => ({}));
    if (d.code === "two_factor" || d.challenge) {
      return res.json({ twoFactor: true, challenge: d.challenge, method: d.method || "email", to: d.to || "" });
    }
    if (!loginRes.ok) return res.status(loginRes.status).json({ error: d.error || "Login failed." });
    const setCookies = typeof loginRes.headers.getSetCookie === "function" ? loginRes.headers.getSetCookie() : [];
    const cookie = mergeSetCookies("", setCookies);
    if (!cookie) return res.status(401).json({ error: "No session cookie received." });

    const me = await fetchGame(cookie, "/api/auth/me");
    const user = me.data?.user || { username };
    const token = signToken({ cookie, user, exp: Date.now() + 7 * 24 * 3600 * 1000 });
    sessions.set(token, { cookie, user, jobs: [] });
    res.json({ success: true, token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/2fa", async (req, res) => {
  const challenge = String(req.body?.challenge || "").trim();
  const code = String(req.body?.code || "").trim();
  if (!challenge || !code) return res.status(400).json({ error: "Challenge and 2FA code required." });
  try {
    const r = await fetch(`${BASE_URL}/api/auth/2fa`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        origin: BASE_URL,
        referer: `${BASE_URL}/`,
        "user-agent": USER_AGENT
      },
      body: JSON.stringify({ action: "login", challenge, code })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.ok) return res.status(r.status || 400).json({ error: d.error || "Invalid 2FA code." });
    const setCookies = typeof r.headers.getSetCookie === "function" ? r.headers.getSetCookie() : [];
    const cookie = mergeSetCookies("", setCookies);
    const me = await fetchGame(cookie, "/api/auth/me");
    const user = me.data?.user || { username: "player" };
    const token = signToken({ cookie, user, exp: Date.now() + 7 * 24 * 3600 * 1000 });
    sessions.set(token, { cookie, user, jobs: [] });
    res.json({ success: true, token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/cookie", async (req, res) => {
  const cookie = String(req.body?.cookie || "").trim();
  if (!cookie) return res.status(400).json({ error: "Session cookie is required." });
  try {
    const me = await fetchGame(cookie, "/api/auth/me");
    if (!me.ok || !me.data?.user) return res.status(401).json({ error: "Invalid or expired session cookie." });
    const user = me.data.user;
    const token = signToken({ cookie, user, exp: Date.now() + 7 * 24 * 3600 * 1000 });
    sessions.set(token, { cookie, user, jobs: [] });
    res.json({ success: true, token, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/logout", (req, res) => {
  const token = String(req.headers["x-bot-token"] || "").trim();
  if (token) sessions.delete(token);
  res.json({ success: true });
});

// =========================================================================
// CONTACT SCANNER (Chats + Unread + Archived + Friends/Bonds + Family)
// =========================================================================
app.get("/api/contacts", requireAuth, async (req, res) => {
  try {
    const selfId = String(req.sess.user?.id || "").toLowerCase();
    const selfUser = String(req.sess.user?.username || "").toLowerCase();

    const [msgRes, famRes, saveRes] = await Promise.all([
      fetchGame(req.sess.cookie, "/api/messages"),
      fetchGame(req.sess.cookie, "/api/family"),
      fetchGame(req.sess.cookie, "/api/save")
    ]);

    if (msgRes.status === 401) {
      return res.status(401).json({ error: "Session expired. Please sign in again." });
    }

    const byKey = new Map();
    function upsertContact({ id, username, name, unread = 0, online = false, lastBody = "", lastAt = 0, source }) {
      const cleanUser = String(username || "").trim().replace(/^@/, "");
      const cleanId = String(id || "").trim();
      if (!cleanUser && !cleanId) return;
      if ((cleanId && cleanId.toLowerCase() === selfId) || (cleanUser && cleanUser.toLowerCase() === selfUser)) return;

      const key = cleanId ? `id:${cleanId.toLowerCase()}` : `u:${cleanUser.toLowerCase()}`;
      const existing = byKey.get(key) || {
        id: cleanId || null,
        username: cleanUser || cleanId,
        name: name || cleanUser || cleanId,
        unread: 0,
        online: false,
        lastBody: "",
        lastAt: 0,
        sources: []
      };
      if (cleanId && !existing.id) existing.id = cleanId;
      if (cleanUser && (!existing.username || existing.username === existing.id)) existing.username = cleanUser;
      if (name && existing.name === existing.username) existing.name = name;
      existing.unread = Math.max(existing.unread, Number(unread || 0));
      existing.online = existing.online || Boolean(online);
      if (lastAt >= existing.lastAt && lastBody) {
        existing.lastBody = lastBody;
        existing.lastAt = lastAt;
      }
      if (source && !existing.sources.includes(source)) existing.sources.push(source);
      byKey.set(key, existing);
    }

    // 1. All DM threads & archived threads
    for (const [listName, list] of [
      ["chat", msgRes.data?.threads || []],
      ["archived", msgRes.data?.archived || []]
    ]) {
      for (const t of Array.isArray(list) ? list : []) {
        upsertContact({
          id: t.id || t.userId || t.other?.id,
          username: t.username || t.other?.username,
          name: t.name || t.other?.name,
          unread: t.unread || 0,
          online: t.online,
          lastBody: t.last?.body || "",
          lastAt: Number(t.at || 0),
          source: Number(t.unread || 0) > 0 ? "unread" : listName
        });
      }
    }

    // 2. Family / Partners
    for (const k of famRes.data?.kin || []) {
      upsertContact({ id: k.id, username: k.username, name: k.name || k.username, source: "family" });
    }
    for (const p of famRes.data?.partners || []) {
      upsertContact({ id: p.id, username: p.username, name: p.name || p.username, source: "family" });
    }

    // 3. Friends / Local Care Bonds
    const g = saveRes.data?.game || {};
    for (const [uname, info] of Object.entries(g.care?.local?.bonds || {})) {
      upsertContact({ id: info?.id || null, username: uname, name: uname, source: "friend" });
    }

    const contacts = [...byKey.values()].sort((a, b) => {
      if (b.unread !== a.unread) return b.unread - a.unread;
      if (b.online !== a.online) return (b.online ? 1 : 0) - (a.online ? 1 : 0);
      return (b.lastAt || 0) - (a.lastAt || 0);
    });

    res.json({
      user: req.sess.user,
      summary: {
        total: contacts.length,
        unread: contacts.filter((c) => c.unread > 0).length,
        online: contacts.filter((c) => c.online).length,
        chatted: contacts.filter((c) => c.sources.includes("chat") || c.sources.includes("unread") || c.sources.includes("archived")).length
      },
      contacts
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// =========================================================================
// MASS DM BROADCASTER
// =========================================================================
app.post("/api/dm/start", requireAuth, async (req, res) => {
  const messageTemplate = String(req.body?.message || "").trim();
  const rawTargets = Array.isArray(req.body?.targets) ? req.body.targets : [];
  const skipDuplicates = req.body?.skipDuplicates !== false;
  const delayMs = Math.min(10000, Math.max(500, Math.floor(Number(req.body?.delayMs) || 1200)));

  if (!messageTemplate) return res.status(400).json({ error: "Message text is required." });
  if (!rawTargets.length) return res.status(400).json({ error: "Select at least 1 contact." });

  const senderUser = req.sess.user?.username || "player";
  const alreadySent = skipDuplicates ? getSentSetForUser(senderUser) : new Set();
  const seenBatch = new Set();
  const targets = [];
  let skippedDupes = 0;

  for (const t of rawTargets) {
    const idKey = String(t?.id || "").trim().toLowerCase();
    const uKey = String(t?.username || "").trim().toLowerCase().replace(/^@/, "");
    const primary = uKey || idKey;
    if (!primary) continue;
    if ((uKey && seenBatch.has(uKey)) || (idKey && seenBatch.has(idKey))) {
      skippedDupes++;
      continue;
    }
    if (skipDuplicates && ((uKey && alreadySent.has(uKey)) || (idKey && alreadySent.has(idKey)))) {
      skippedDupes++;
      continue;
    }
    if (uKey) seenBatch.add(uKey);
    if (idKey) seenBatch.add(idKey);
    targets.push(t);
  }

  if (!targets.length) {
    return res.status(400).json({ error: `All ${rawTargets.length} selected player(s) were already messaged! Reset sent history or load new players.` });
  }

  const jobId = "dm_" + crypto.randomBytes(5).toString("hex");
  const job = {
    id: jobId,
    total: targets.length,
    sent: 0,
    failed: 0,
    skippedDupes,
    status: "RUNNING",
    logs: [
      `Started broadcast to ${targets.length} contact(s)${skippedDupes ? ` (skipped ${skippedDupes} already messaged)` : ""}...`
    ],
    createdAt: Date.now()
  };

  req.sess.jobs.unshift(job);
  if (req.sess.jobs.length > 15) req.sess.jobs.length = 15;
  const worker = { paused: false, cancelled: false };
  activeWorkers.set(jobId, worker);

  (async () => {
    try {
      for (let i = 0; i < targets.length; i++) {
        if (worker.cancelled) break;
        while (worker.paused && !worker.cancelled) await sleep(300);
        if (worker.cancelled) break;

        const target = targets[i];
        const rawTo = target.id || target.username;
        const uname = target.username || rawTo;
        const to = await resolvePlayerId(req.sess.cookie, rawTo);
        if (!to) {
          job.failed += 1;
          job.logs.push(`Skipped @${uname} (user ID not found)`);
          continue;
        }
        const personalized = messageTemplate
          .replace(/\{username\}/gi, `@${uname}`)
          .replace(/\{name\}/gi, target.name || uname);

        let done = false;
        for (let attempt = 1; attempt <= 3 && !done && !worker.cancelled; attempt++) {
          const r = await fetchGame(req.sess.cookie, "/api/messages", {
            method: "POST",
            body: JSON.stringify({ to, body: personalized })
          });
          if (r.ok) {
            job.sent += 1;
            done = true;
            markSentForUser(senderUser, [uname, to], job.sent % 10 === 0);
            if (job.sent === 1 || job.sent % 10 === 0 || i === targets.length - 1) {
              job.logs.push(`[${job.sent}/${targets.length}] Sent to @${uname} ✅`);
            }
          } else if (r.status === 429) {
            const wait = attempt * 3500;
            job.logs.push(`Rate limited at @${uname}, waiting ${wait / 1000}s...`);
            await sleep(wait);
          } else {
            job.failed += 1;
            job.logs.push(`Failed @${uname} (${r.status}): ${r.data?.error || "error"}`);
            done = true;
          }
        }
        if (job.logs.length > 50) job.logs = job.logs.slice(-50);
        await sleep(delayMs);
      }

      saveSentHistory();
      job.status = worker.cancelled ? "CANCELLED" : "COMPLETED";
      job.logs.push(`Finished! Sent: ${job.sent}, Failed: ${job.failed}.`);
    } catch (err) {
      saveSentHistory();
      job.status = "FAILED";
      job.logs.push(`Error: ${err.message}`);
    } finally {
      activeWorkers.delete(jobId);
    }
  })();

  res.json({ success: true, job });
});

app.get("/api/dm/status", requireAuth, (req, res) => {
  res.json({ user: req.sess.user, jobs: req.sess.jobs.slice(0, 10) });
});

app.post("/api/dm/control", requireAuth, (req, res) => {
  const jobId = String(req.body?.jobId || "");
  const action = String(req.body?.action || "");
  const w = activeWorkers.get(jobId);
  const job = req.sess.jobs.find((j) => j.id === jobId);
  if (!w || !job) return res.status(404).json({ error: "Active job not found." });

  if (action === "pause") { w.paused = true; job.status = "PAUSED"; }
  else if (action === "resume") { w.paused = false; job.status = "RUNNING"; }
  else if (action === "stop") { w.cancelled = true; job.status = "CANCELLED"; }
  res.json({ success: true, job });
});

app.get("/api/health", (req, res) => res.json({ ok: true }));

const cachedLists = { active: null, all: null };
function loadDirectoryList(listKind = "all") {
  const kind = listKind === "active" ? "active" : "all";
  if (cachedLists[kind]) return cachedLists[kind];
  const fileName = kind === "active" ? "players_active.txt" : "players_12k.txt";
  try {
    const raw = fs.readFileSync(path.join(__dirname, "data", fileName), "utf8");
    cachedLists[kind] = [...new Set(raw.split(/\r?\n/).map((s) => s.trim().replace(/^@/, "")).filter(Boolean))];
  } catch {
    cachedLists[kind] = [];
  }
  return cachedLists[kind];
}

app.get("/api/directory", requireAuth, (req, res) => {
  const listKind = req.query.list === "active" ? "active" : "all";
  const all = loadDirectoryList(listKind);
  const offset = Math.max(0, Math.floor(Number(req.query.offset) || 0));
  const rawLimit = Number(req.query.limit);
  const limit = Math.min(250000, Math.max(1, Math.floor(Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : all.length || 25000)));
  const skipSent = req.query.skipSent !== "0" && req.query.skipSent !== "false";
  const selfUser = String(req.sess.user?.username || "").toLowerCase();
  const sentSet = getSentSetForUser(selfUser);

  const EXCLUDED_USERS = new Set(["milespete", "valoflaylay"]);
  const pool = all.filter((u) => {
    const low = u.toLowerCase();
    if (low === selfUser || EXCLUDED_USERS.has(low)) return false;
    if (skipSent && sentSet.has(low)) return false;
    return true;
  });

  const slice = pool
    .slice(offset, offset + limit)
    .map((u) => ({ id: u, username: u, name: u }));

  res.json({
    total: all.length,
    unsentTotal: pool.length,
    alreadySentCount: sentSet.size,
    offset,
    limit,
    players: slice
  });
});

app.post("/api/directory/reset-sent", requireAuth, (req, res) => {
  const key = String(req.sess.user?.username || "default").trim().toLowerCase().replace(/^@/, "");
  const all = loadSentHistory();
  all[key] = [];
  saveSentHistory();
  res.json({ success: true });
});

app.listen(PORT, () => {
  console.log(`LagosLife Contact & Wedding DM Bot running on http://localhost:${PORT}`);
});
