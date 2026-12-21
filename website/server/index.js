import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import cors from "cors";
import dotenv from "dotenv";
import express from "express";
import helmet from "helmet";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const DIST_DIR = path.join(ROOT_DIR, "client", "dist");

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 3001);
const LICENSING_API_URL = (process.env.LICENSING_API_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const API_HMAC_SECRET = process.env.API_HMAC_SECRET || "";
const ADMIN_API_KEY = process.env.ADMIN_API_KEY || "";
const WEB_SESSION_SECRET = process.env.WEB_SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGIN || "http://localhost:5173")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || "").trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || "").trim();
const GOOGLE_REDIRECT_URI = (process.env.GOOGLE_REDIRECT_URI || `http://127.0.0.1:${PORT}/api/google/callback`).trim();
const ADMIN_GOOGLE_EMAILS = new Set(
  (process.env.ADMIN_GOOGLE_EMAILS || "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean)
);

const app = express();
app.set("trust proxy", 1);

app.disable("x-powered-by");

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:", "https://lh3.googleusercontent.com", "https://cdn.discordapp.com"],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'", "https://accounts.google.com"],
      },
    },
    frameguard: { action: "deny" },
    referrerPolicy: { policy: "no-referrer" },
    crossOriginEmbedderPolicy: false,
  })
);
app.use((_req, res, next) => {
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  next();
});

const BLOCKED_UA_RE = /(wget|curl|python-requests|python-urllib|httpx|aiohttp|scrapy|go-http-client|java\/|libwww-perl|httrack|sqlmap|nikto|nuclei|nmap|masscan|powershell|invoke-webrequest|axios|node-fetch|undici)/i;
const FORBIDDEN_PATH_RE = /(\.map$|\.env|\.git|package(-lock)?\.json|\/server\/|\/src\/|\.jsx$|\.tsx?$)/i;

app.use((req, res, next) => {
  if (FORBIDDEN_PATH_RE.test(req.path)) {
    return res.status(403).send("Forbidden");
  }
  // Allow OAuth callback from browser redirects without strict UA/Accept blocking
  if (req.path.startsWith("/api/google/callback")) {
    return next();
  }
  const ua = String(req.headers["user-agent"] || "");
  if (!ua || ua.length < 12 || BLOCKED_UA_RE.test(ua)) {
    return res.status(403).send("Forbidden");
  }
  if (req.method === "GET" && !req.path.startsWith("/api/") && !req.headers["accept-language"]) {
    return res.status(403).send("Forbidden");
  }
  return next();
});

const rateHits = new Map();
function rateLimit(maxHits, windowMs) {
  return (req, res, next) => {
    const key = `${req.ip}:${req.baseUrl || req.path}`;
    const now = Date.now();
    const arr = (rateHits.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= maxHits) {
      return res.status(429).json({ authorized: false, code: "RATE_LIMITED", detail: "Too many requests. Try again shortly." });
    }
    arr.push(now);
    rateHits.set(key, arr);
    return next();
  };
}

const SAFE_ID_RE = /^[A-Za-z0-9_.\-@]{1,64}$/;
const SAFE_DURATION_RE = /^(\d+[mhd]|perm|permanent|lifetime)$/i;
const SQLI_RE = /('|--|;|\/\*|\*\/|\bunion\b|\bselect\b|\bdrop\b|\binsert\b|\bdelete\b|\bupdate\b)/i;

function isSafeText(val, maxLen = 128) {
  return typeof val === "string" && val.length > 0 && val.length <= maxLen && !SQLI_RE.test(val);
}

// Brute-force lockout tracker for failed logins
const failedLogins = new Map();
function checkBruteForceLockout(ip) {
  const rec = failedLogins.get(ip);
  if (!rec) return false;
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) return true;
  if (rec.lockedUntil && Date.now() >= rec.lockedUntil) failedLogins.delete(ip);
  return false;
}
function recordFailedLogin(ip) {
  const now = Date.now();
  const rec = failedLogins.get(ip) || { count: 0, firstAt: now, lockedUntil: 0 };
  if (now - rec.firstAt > 5 * 60_000) {
    rec.count = 1;
    rec.firstAt = now;
    rec.lockedUntil = 0;
  } else {
    rec.count += 1;
    if (rec.count >= 10) rec.lockedUntil = now + 15 * 60_000;
  }
  failedLogins.set(ip, rec);
}

// CSRF Origin check for mutating requests
const TRUSTED_ORIGINS = new Set([...ALLOWED_ORIGINS, `http://localhost:${PORT}`, `http://127.0.0.1:${PORT}`]);
app.use((req, res, next) => {
  if (req.method === "POST" || req.method === "DELETE") {
    const origin = req.headers.origin;
    if (origin && !TRUSTED_ORIGINS.has(origin)) {
      return res.status(403).json({ detail: "Untrusted request origin." });
    }
  }
  return next();
});
app.use(
  cors({
    origin: [...ALLOWED_ORIGINS, `http://localhost:${PORT}`, `http://127.0.0.1:${PORT}`],
    credentials: true,
    methods: ["GET", "POST", "DELETE"],
  })
);
app.use(express.json({ limit: "32kb" }));

function b64uEncode(bufOrStr) {
  return Buffer.from(bufOrStr).toString("base64url");
}

function b64uDecode(str) {
  return Buffer.from(str, "base64url").toString("utf8");
}

function signToken(payload) {
  const body = b64uEncode(JSON.stringify(payload));
  const sig = crypto.createHmac("sha256", WEB_SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".", 2);
  const expected = crypto.createHmac("sha256", WEB_SESSION_SECRET).update(body).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(b64uDecode(body));
    if (!parsed.exp || Date.now() / 1000 >= parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function requireAdminSession(req, res, next) {
  const cookies = parseCookies(req.headers.cookie);
  const claims = verifyToken(cookies.estrano_admin);
  if (!claims || !claims.email) {
    return res.status(401).json({ detail: "Google admin sign-in required." });
  }
  req.adminUser = claims;
  return next();
}

function buildSignedHeaders(rawBody) {
  const headers = { "Content-Type": "application/json" };
  if (API_HMAC_SECRET) {
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = crypto.randomBytes(12).toString("hex");
    const msg = `${timestamp}.${nonce}.${rawBody}`;
    const signature = crypto.createHmac("sha256", API_HMAC_SECRET).update(msg, "utf8").digest("hex");
    headers["X-Timestamp"] = timestamp;
    headers["X-Nonce"] = nonce;
    headers["X-Signature"] = signature;
  }
  return headers;
}

async function forwardSignedPost(endpoint, payload, clientIp) {
  const rawBody = JSON.stringify(payload);
  const headers = buildSignedHeaders(rawBody);
  if (clientIp) headers["X-Forwarded-For"] = clientIp;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const upstream = await fetch(`${LICENSING_API_URL}${endpoint}`, {
      method: "POST",
      headers,
      body: rawBody,
      signal: controller.signal,
    });
    const text = await upstream.text();
    try {
      return { status: upstream.status, data: JSON.parse(text) };
    } catch {
      return { status: upstream.status, data: { authorized: false, code: "UPSTREAM_ERROR", detail: "Invalid upstream response." } };
    }
  } finally {
    clearTimeout(timeout);
  }
}

async function forwardAdmin(method, endpoint, body = null) {
  if (!ADMIN_API_KEY) {
    return { status: 500, data: { detail: "ADMIN_API_KEY is not configured in EstranoPortal .env." } };
  }
  const headers = { "X-Admin-Key": ADMIN_API_KEY };
  if (body !== null) headers["Content-Type"] = "application/json";

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const upstream = await fetch(`${LICENSING_API_URL}${endpoint}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    const text = await upstream.text();
    try {
      return { status: upstream.status, data: JSON.parse(text) };
    } catch {
      return { status: upstream.status, data: { detail: text || "Upstream error" } };
    }
  } finally {
    clearTimeout(timeout);
  }
}

// --- Google OAuth2 Sign-In ---
app.get("/api/google/login", (_req, res) => {
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
    return res.redirect("/?auth_error=" + encodeURIComponent("Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in EstranoPortal/.env."));
  }
  const state = signToken({ nonce: crypto.randomBytes(8).toString("hex"), exp: Math.floor(Date.now() / 1000) + 300 });
  const params = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: GOOGLE_REDIRECT_URI,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  });
  return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get("/api/google/callback", async (req, res) => {
  const { code, state } = req.query;
  if (!code || !state || !verifyToken(String(state))) {
    return res.redirect("/?auth_error=" + encodeURIComponent("Invalid or expired Google OAuth state."));
  }
  try {
    const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code: String(code),
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: GOOGLE_REDIRECT_URI,
        grant_type: "authorization_code",
      }),
    });
    const tokenData = await tokenResp.json();
    if (!tokenResp.ok || !tokenData.access_token) {
      return res.redirect("/?auth_error=" + encodeURIComponent("Google token exchange failed."));
    }

    const userResp = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const profile = await userResp.json();
    const email = String(profile.email || "").toLowerCase();
    if (!profile.email_verified || !email) {
      return res.redirect("/?auth_error=" + encodeURIComponent("Google account email is not verified."));
    }
    if (ADMIN_GOOGLE_EMAILS.size === 0 || !ADMIN_GOOGLE_EMAILS.has(email)) {
      return res.redirect("/?auth_error=" + encodeURIComponent("Access Denied Contact Admin"));
    }

    const sessionJwt = signToken({
      email,
      name: profile.name || email,
      picture: profile.picture || "",
      exp: Math.floor(Date.now() / 1000) + 8 * 3600,
    });
    const isHttps = req.secure || req.headers["x-forwarded-proto"] === "https";
    res.setHeader(
      "Set-Cookie",
      `estrano_admin=${encodeURIComponent(sessionJwt)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=28800${isHttps ? "; Secure" : ""}`
    );
    return res.redirect("/");
  } catch {
    return res.redirect("/?auth_error=" + encodeURIComponent("Google authentication error."));
  }
});

app.get("/api/google/me", (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const claims = verifyToken(cookies.estrano_admin);
  if (!claims || !claims.email) {
    return res.json({ authenticated: false, google_configured: Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET) });
  }
  return res.json({
    authenticated: true,
    user: { email: claims.email, name: claims.name, picture: claims.picture },
  });
});

app.post("/api/google/logout", (_req, res) => {
  res.setHeader("Set-Cookie", "estrano_admin=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0");
  return res.json({ ok: true });
});

// --- Admin Licensing Proxy Routes (Protected by Google Sign-In Session) ---
app.use("/api/admin", rateLimit(60, 60_000));
app.use("/api/auth", rateLimit(30, 60_000));
app.use("/api/google", rateLimit(20, 60_000));

app.get("/api/admin/licenses", requireAdminSession, async (_req, res) => {
  try {
    const { status, data } = await forwardAdmin("GET", "/api/v1/admin/licenses");
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses", requireAdminSession, async (req, res) => {
  try {
    const { user_id, duration, hwid_enabled } = req.body || {};
    if (typeof user_id !== "string" || !SAFE_ID_RE.test(user_id.trim())) {
      return res.status(400).json({ detail: "Invalid User ID format." });
    }
    if (typeof duration !== "string" || !SAFE_DURATION_RE.test(duration.trim())) {
      return res.status(400).json({ detail: "Invalid duration format." });
    }
    const { status, data } = await forwardAdmin("POST", "/api/v1/admin/licenses", {
      user_id: user_id.trim(),
      duration: duration.trim(),
      hwid_enabled: Boolean(hwid_enabled),
      actor_id: req.adminUser.email,
    });
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/ban", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/ban`,
      { reason: req.body?.reason || "Banned by web admin", actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/unban", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/unban`,
      { actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/pause", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/pause`,
      { actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/unpause", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/unpause`,
      { actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/extend", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/extend`,
      { duration: req.body?.duration, actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.post("/api/admin/licenses/:userId/reset-hwid", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "POST",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}/reset-hwid`,
      { actor_id: req.adminUser.email }
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.delete("/api/admin/licenses/:userId", requireAdminSession, async (req, res) => {
  try {
    const { status, data } = await forwardAdmin(
      "DELETE",
      `/api/v1/admin/licenses/${encodeURIComponent(req.params.userId)}?actor_id=${encodeURIComponent(req.adminUser.email)}`
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

app.get("/api/admin/activity-logs", requireAdminSession, async (_req, res) => {
  try {
    const { status, data } = await forwardAdmin("GET", "/api/v1/admin/activity-logs?limit=50");
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ detail: "Licensing server unreachable." });
  }
});

// --- Client License Auth Proxy ---
app.get("/api/auth/health", async (_req, res) => {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const upstream = await fetch(`${LICENSING_API_URL}/api/v1/health`, { signal: controller.signal });
    const data = await upstream.json();
    res.status(upstream.status).json(data);
  } catch {
    res.status(503).json({ status: "offline" });
  } finally {
    clearTimeout(timeout);
  }
});

app.post("/api/auth/login", async (req, res) => {
  if (checkBruteForceLockout(req.ip)) {
    return res.status(429).json({ authorized: false, code: "LOCKED_OUT", detail: "Too many failed attempts. Try again in 15 minutes." });
  }
  const { license_key, user_id, hwid } = req.body || {};
  if (!isSafeText(license_key?.trim(), 128)) {
    return res.status(400).json({ authorized: false, code: "INVALID_INPUT", detail: "Invalid license key format." });
  }
  if (user_id && !SAFE_ID_RE.test(String(user_id).trim())) {
    return res.status(400).json({ authorized: false, code: "INVALID_INPUT", detail: "Invalid User ID format." });
  }
  try {
    const { status, data } = await forwardSignedPost(
      "/api/v1/auth/login",
      {
        license_key: license_key.trim(),
        user_id: typeof user_id === "string" && user_id.trim() ? user_id.trim() : null,
        hwid: typeof hwid === "string" && hwid.trim() ? hwid.trim() : null,
      },
      req.ip
    );
    if (status !== 200 || !data?.authorized) {
      recordFailedLogin(req.ip);
    } else {
      failedLogins.delete(req.ip);
    }
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ authorized: false, code: "UPSTREAM_UNREACHABLE", detail: "Auth server unreachable." });
  }
});

app.post("/api/auth/revalidate", async (req, res) => {
  const { session_token, hwid } = req.body || {};
  if (typeof session_token !== "string" || !session_token.trim()) {
    return res.status(400).json({ authorized: false, code: "MISSING_TOKEN", detail: "Session token is required." });
  }
  try {
    const { status, data } = await forwardSignedPost(
      "/api/v1/auth/revalidate",
      {
        session_token: session_token.trim(),
        hwid: typeof hwid === "string" && hwid.trim() ? hwid.trim() : null,
      },
      req.ip
    );
    return res.status(status).json(data);
  } catch {
    return res.status(502).json({ authorized: false, code: "UPSTREAM_UNREACHABLE", detail: "Auth server unreachable." });
  }
});

if (fs.existsSync(path.join(DIST_DIR, "index.html"))) {
  app.use(express.static(DIST_DIR));
  app.get("*", (_req, res) => {
    res.sendFile(path.join(DIST_DIR, "index.html"));
  });
}

app.listen(PORT, () => {
  console.log(`EstranoPortal server listening on http://127.0.0.1:${PORT} -> ${LICENSING_API_URL}`);
});
