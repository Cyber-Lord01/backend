/* ---------- TREND Backend Security Utilities ---------- */

const enc = new TextEncoder();

const PROD_ALLOWED_ORIGINS = new Set([
  "https://trend.org.ng",
  "https://www.trend.org.ng",
  "https://admin.trend.org.ng",
  "https://trend-admin-console.trend-api.workers.dev",
]);

const PUSH_HOST_EXACT = new Set([
  "fcm.googleapis.com",
  "updates.push.services.mozilla.com",
  "web.push.apple.com",
  "android.googleapis.com",
]);

const PUSH_HOST_SUFFIXES = [
  ".push.apple.com",
  ".notify.windows.com",
  ".push.services.mozilla.com",
  ".push.services.mozilla.org",
];

export const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cache-control": "no-store",
};

export function isDevEnv(env) {
  return String(env?.ENVIRONMENT || "").toLowerCase() === "dev";
}

export function getAllowedOrigins(env) {
  const allowed = new Set(PROD_ALLOWED_ORIGINS);
  const extra = String(env?.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  for (const o of extra) allowed.add(o);
  return allowed;
}

export function buildCorsHeaders(req, env) {
  const origin = req?.headers?.get("origin") || "";
  const base = {
    "access-control-allow-headers": "authorization,content-type",
    "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
    vary: "Origin",
  };
  if (!origin) return base;

  const allowed = getAllowedOrigins(env);
  if (allowed.has(origin)) {
    return { ...base, "access-control-allow-origin": origin };
  }
  if (isDevEnv(env) && /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) {
    return { ...base, "access-control-allow-origin": origin };
  }
  // Origin not allowed: omit Access-Control-Allow-Origin so browser blocks cross-origin reads
  return base;
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function validatePushEndpoint(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim() || rawUrl.length > 2048) {
    return { ok: false, reason: "Invalid push subscription endpoint" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: "Push endpoint must be a valid URL" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Push endpoint must use HTTPS" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Push endpoint must not contain credentials" };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(":")
  ) {
    return { ok: false, reason: "Push endpoint cannot target private or IP hosts" };
  }
  const allowed =
    PUSH_HOST_EXACT.has(host) ||
    PUSH_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix) && host.length > suffix.length);
  if (!allowed) {
    return { ok: false, reason: "Push endpoint host is not a supported browser push provider" };
  }
  return { ok: true, url: parsed.toString(), origin: parsed.origin };
}

export function validateSafeMediaUrl(rawUrl) {
  if (rawUrl === null || rawUrl === undefined || rawUrl === "") return { ok: true, url: null };
  if (typeof rawUrl !== "string" || rawUrl.length > 2048) {
    return { ok: false, reason: "Invalid media URL" };
  }
  const trimmed = rawUrl.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Media URL must be a valid HTTPS URL" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "Media URL must use HTTPS" };
  }
  return { ok: true, url: parsed.toString() };
}

const ALLOWED_IMAGE_MIMES = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif"]);

export async function validateImageFile(file) {
  if (!file || typeof file.arrayBuffer !== "function") {
    return { ok: false, reason: "Invalid file upload" };
  }
  const mime = String(file.type || "").toLowerCase().trim();
  if (!ALLOWED_IMAGE_MIMES.has(mime)) {
    return { ok: false, reason: "Only JPEG, PNG, WebP, and GIF images are allowed" };
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length < 12) {
    return { ok: false, reason: "Image file is too small or corrupted" };
  }
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isPng =
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a;
  const isGif =
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61;
  const isWebp =
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50;

  if (!(isJpeg || isPng || isGif || isWebp)) {
    return { ok: false, reason: "File signature does not match a valid image format" };
  }
  return { ok: true, bytes };
}

export async function sha256Hex(input) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(String(input || "")));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function getClientIp(req) {
  return (
    req?.headers?.get("cf-connecting-ip") ||
    (req?.headers?.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "unknown"
  );
}

let auxTablesReady = false;
export async function ensureSecurityTables(c) {
  if (auxTablesReady) return;
  await c.run(
    "CREATE TABLE IF NOT EXISTS rate_limits(key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0, reset_at INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0)"
  );
  await c.run(
    "CREATE TABLE IF NOT EXISTS revoked_tokens(jti TEXT PRIMARY KEY, exp INTEGER NOT NULL, revoked_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  );
  await c.run(
    "CREATE TABLE IF NOT EXISTS security_audit_logs(id TEXT PRIMARY KEY, event_type TEXT NOT NULL, actor_id TEXT, ip TEXT, details TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  );
  auxTablesReady = true;
}

export function resetSecurityTableCache() {
  auxTablesReady = false;
}

/**
 * Persistent D1-backed sliding/fixed window rate limiter with temporary lockout.
 */
export async function checkRateLimit(c, bucket, identifier, maxAttempts, windowMs, lockoutMs = windowMs) {
  await ensureSecurityTables(c);
  const nowMs = Date.now();
  const key = `${bucket}:${String(identifier || "anon").toLowerCase().slice(0, 128)}`;
  const row = await c.one("SELECT count, reset_at, locked_until FROM rate_limits WHERE key=?", key);

  if (row && row.locked_until > nowMs) {
    const retryAfterSec = Math.max(1, Math.ceil((row.locked_until - nowMs) / 1000));
    return { allowed: false, retryAfterSec };
  }

  if (!row || row.reset_at <= nowMs) {
    await c.run(
      "INSERT INTO rate_limits(key, count, reset_at, locked_until) VALUES(?, 1, ?, 0) ON CONFLICT(key) DO UPDATE SET count=1, reset_at=?2, locked_until=0",
      key,
      nowMs + windowMs
    );
    return { allowed: true, remaining: maxAttempts - 1 };
  }

  const nextCount = row.count + 1;
  if (nextCount > maxAttempts) {
    const lockedUntil = nowMs + lockoutMs;
    await c.run("UPDATE rate_limits SET count=?, locked_until=? WHERE key=?", nextCount, lockedUntil, key);
    const retryAfterSec = Math.max(1, Math.ceil(lockoutMs / 1000));
    return { allowed: false, retryAfterSec };
  }

  await c.run("UPDATE rate_limits SET count=? WHERE key=?", nextCount, key);
  return { allowed: true, remaining: maxAttempts - nextCount };
}

export async function logSecurityEvent(c, eventType, actorId, details = {}) {
  try {
    await ensureSecurityTables(c);
    await c.run(
      "INSERT INTO security_audit_logs(id, event_type, actor_id, ip, details) VALUES(?, ?, ?, ?, ?)",
      crypto.randomUUID(),
      eventType,
      actorId || null,
      getClientIp(c.req),
      JSON.stringify(details)
    );
  } catch {
    // Never break business flow if audit log write fails
  }
}
