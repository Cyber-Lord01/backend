import { DOCS_HTML } from "./docs.js";
import { sendWebPush, sendWebPushDetailed } from "./webpush.js";
import {
  SECURITY_HEADERS,
  buildCorsHeaders,
  checkRateLimit,
  ensureSecurityTables,
  getClientIp,
  isDevEnv,
  logSecurityEvent,
  timingSafeEqualStr,
  validateImageFile,
  validatePushEndpoint,
  validateSafeMediaUrl,
} from "./security.js";

/* ---------- helpers ---------- */
const enc = new TextEncoder();
const makeJson = (req, env, d, s = 200, extra = {}) =>
  new Response(JSON.stringify(d), {
    status: s,
    headers: { "content-type": "application/json", ...SECURITY_HEADERS, ...buildCorsHeaders(req, env), ...extra },
  });
const S = (data, status) => ({ __status: status, data });
class E extends Error { constructor(s, m, extra = {}) { super(m); this.s = s; this.extra = extra; } }
const bad = (m, s = 400, extra = {}) => { throw new E(s, m, extra); };
async function enforceRate(c, bucket, identifier, maxAttempts, windowMs, lockoutMs = windowMs) {
  const res = await checkRateLimit(c, bucket, identifier, maxAttempts, windowMs, lockoutMs);
  if (!res.allowed) {
    await logSecurityEvent(c, "rate_limit_exceeded", c.user?.sub || null, { bucket, identifier });
    bad("Too many requests. Please try again later.", 429, { "retry-after": String(res.retryAfterSec) });
  }
}
const need = (b, ...k) => {
  if (!b || typeof b !== "object" || Array.isArray(b)) bad("Body must be a JSON object");
  const m = k.filter((x) => b[x] === undefined || b[x] === null || b[x] === "");
  if (m.length) bad("Missing field(s): " + m.join(", "));
};
const escHtml = (s) => String(s || "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[ch]));
const phoneVariants = (raw) => {
  const p = normPhone(raw);
  if (!p) return [];
  const digits = p.replace(/^\+/, "");
  const out = new Set([p]);
  if (!/^\+?\d{7,15}$/.test(p)) return [...out];

  // Handle Nigerian numbers in ALL common user formats:
  // 09110400644, 9110400644, +2349110400644, 2349110400644, +23409110400644, 23409110400644
  if (p.startsWith("+2340") && p.length >= 14) {
    const core = p.slice(5);
    out.add("+234" + core);
    out.add("234" + core);
    out.add("0" + core);
    out.add(core);
  } else if (p.startsWith("2340") && p.length >= 13) {
    const core = p.slice(4);
    out.add("+234" + core);
    out.add("234" + core);
    out.add("0" + core);
    out.add(core);
  } else if (p.startsWith("+234") && p.length >= 12) {
    const core = p.slice(4);
    out.add("0" + core);
    out.add("234" + core);
    out.add(core);
  } else if (p.startsWith("234") && p.length >= 11) {
    const core = p.slice(3);
    out.add("+" + p);
    out.add("0" + core);
    out.add(core);
  } else if (p.startsWith("0") && p.length >= 10 && p.length <= 11) {
    const core = p.slice(1);
    out.add("+234" + core);
    out.add("234" + core);
    out.add(core);
  } else if (/^[789]\d{8,9}$/.test(digits)) {
    // 9- or 10-digit Nigerian local number typed without leading 0 or +234
    out.add("+234" + digits);
    out.add("234" + digits);
    out.add("0" + digits);
  } else if (p.startsWith("+")) {
    out.add(digits);
  } else {
    out.add("+" + digits);
  }
  return [...out];
};
const termiiPhone = (raw) => {
  const p = normPhone(raw);
  if (p.startsWith("+")) return p.slice(1);
  if (p.startsWith("0") && p.length >= 10) return "234" + p.slice(1);
  return p;
};
const isOwnCldUrl = (env, url) => Boolean(env.CLOUDINARY_CLOUD_NAME && typeof url === "string" && url.startsWith("https://res.cloudinary.com/" + env.CLOUDINARY_CLOUD_NAME + "/"));
const pj = (s, d) => { try { return s ? JSON.parse(s) : d; } catch { return d; } };
const uid = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const mins = (t) => +t.slice(0, 2) * 60 + +t.slice(3, 5);
const hm = (m) => String(Math.floor(m / 60)).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0");
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const normPhone = (p) => {
  let s = String(p || "").replace(/[\s().-]+/g, "").trim();
  if (s.startsWith("+2340") && s.length >= 14) s = "+234" + s.slice(5);
  else if (s.startsWith("2340") && s.length >= 13) s = "+234" + s.slice(4);
  return s;
};
const normEmail = (e) => String(e || "").trim().toLowerCase();
const normTarget = (t) => { const s = String(t || "").trim(); return s.includes("@") ? s.toLowerCase() : normPhone(s); };
const hkey = (s) => {
  if (!s || !String(s).trim()) bad("Server JWT_SECRET is not configured", 500);
  return crypto.subtle.importKey("raw", enc.encode(String(s)), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
};

const MAIN_ADMIN_EMAIL = "gchigozie335@gmail.com";

const upgradedDbs = new WeakSet();
async function ensureSchemaUpgrades(db) {
  if (!db || upgradedDbs.has(db)) return;
  upgradedDbs.add(db);
  const alters = [
    "ALTER TABLE businesses ADD COLUMN photos TEXT DEFAULT '[]'",
    "ALTER TABLE businesses ADD COLUMN amenities TEXT DEFAULT ''",
    "ALTER TABLE businesses ADD COLUMN gender TEXT DEFAULT 'Unisex'",
    "ALTER TABLE businesses ADD COLUMN is_open INTEGER DEFAULT 1",
    "ALTER TABLE businesses ADD COLUMN suspended INTEGER DEFAULT 0",
    "ALTER TABLE businesses ADD COLUMN verified_badge INTEGER DEFAULT 0",
    "ALTER TABLE businesses ADD COLUMN featured INTEGER DEFAULT 0",
    "ALTER TABLE reviews ADD COLUMN reply TEXT DEFAULT ''",
    "ALTER TABLE reviews ADD COLUMN reply_at TEXT",
    "CREATE TABLE IF NOT EXISTS admin_accounts(id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, salt TEXT NOT NULL, is_main_admin INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_by TEXT DEFAULT '', last_login_at TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS analytics_events(id TEXT PRIMARY KEY, session_id TEXT, user_id TEXT, role TEXT DEFAULT 'guest', event_name TEXT NOT NULL, screen TEXT DEFAULT '', properties TEXT DEFAULT '{}', platform TEXT DEFAULT 'web', city TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_ae_event_date ON analytics_events(event_name, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_ae_session ON analytics_events(session_id)",
    "CREATE TABLE IF NOT EXISTS analytics_sessions(id TEXT PRIMARY KEY, user_id TEXT, role TEXT DEFAULT 'guest', platform TEXT DEFAULT 'web', started_at TEXT DEFAULT CURRENT_TIMESTAMP, last_seen_at TEXT DEFAULT CURRENT_TIMESTAMP, duration_sec INTEGER DEFAULT 0, screen_count INTEGER DEFAULT 1)",
    "CREATE INDEX IF NOT EXISTS idx_as_started ON analytics_sessions(started_at)",
    "CREATE TABLE IF NOT EXISTS payout_settlements(id TEXT PRIMARY KEY, business_id TEXT NOT NULL, amount REAL NOT NULL, bank_name TEXT DEFAULT '', account_number TEXT DEFAULT '', account_name TEXT DEFAULT '', reference TEXT DEFAULT '', proof_url TEXT, status TEXT DEFAULT 'settled', settled_by TEXT, notes TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_ps_biz ON payout_settlements(business_id, created_at)",
    "CREATE TABLE IF NOT EXISTS review_reports(id TEXT PRIMARY KEY, review_id TEXT NOT NULL, reporter_id TEXT, reason TEXT DEFAULT '', details TEXT DEFAULT '', status TEXT DEFAULT 'pending', resolved_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS account_deletions(id TEXT PRIMARY KEY, user_id TEXT, role TEXT DEFAULT 'client', reason TEXT DEFAULT 'Other', details TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS api_telemetry(id TEXT PRIMARY KEY, method TEXT, path TEXT, status INTEGER DEFAULT 200, latency_ms INTEGER DEFAULT 0, service TEXT DEFAULT 'api', error_msg TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_at_created ON api_telemetry(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_at_svc ON api_telemetry(service, created_at)",
    "CREATE TABLE IF NOT EXISTS admin_audit_logs(id TEXT PRIMARY KEY, admin_id TEXT, admin_email TEXT, action TEXT NOT NULL, target_type TEXT DEFAULT '', target_id TEXT DEFAULT '', details TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_aal_created ON admin_audit_logs(created_at)",
    "CREATE TABLE IF NOT EXISTS admin_message_meta(message_id TEXT PRIMARY KEY, admin_id TEXT, admin_name TEXT DEFAULT 'TREND Admin', admin_email TEXT DEFAULT '', broadcast_id TEXT DEFAULT '', channels TEXT DEFAULT 'in_app', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS admin_broadcasts(id TEXT PRIMARY KEY, admin_id TEXT, admin_name TEXT DEFAULT 'TREND Admin', admin_email TEXT DEFAULT '', segment TEXT NOT NULL, city TEXT DEFAULT 'all', body TEXT NOT NULL, media_url TEXT, channels TEXT DEFAULT 'in_app', recipient_count INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_ab_created ON admin_broadcasts(created_at)",
    "CREATE TABLE IF NOT EXISTS support_reports(id TEXT PRIMARY KEY, reporter_id TEXT NOT NULL, reporter_role TEXT DEFAULT 'client', category TEXT DEFAULT 'general', target_type TEXT DEFAULT '', target_id TEXT DEFAULT '', target_name TEXT DEFAULT '', reason TEXT NOT NULL, details TEXT DEFAULT '', media_url TEXT, status TEXT DEFAULT 'pending', resolved_by TEXT, resolution_note TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_sr_status ON support_reports(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_sr_reporter ON support_reports(reporter_id, created_at)",
    "CREATE TABLE IF NOT EXISTS admin_team_messages(id TEXT PRIMARY KEY, sender_admin_id TEXT NOT NULL, recipient_admin_id TEXT NOT NULL, body TEXT NOT NULL, media_url TEXT, is_read INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_atm_pair ON admin_team_messages(sender_admin_id, recipient_admin_id, created_at)",
    "CREATE TABLE IF NOT EXISTS platform_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "INSERT OR IGNORE INTO platform_settings(key,value) VALUES('commission_pct','5')",
    "INSERT OR IGNORE INTO platform_settings(key,value) VALUES('free_trial_days','30')",
    "INSERT OR IGNORE INTO platform_settings(key,value) VALUES('launch_free_mode','0')",
    "CREATE TABLE IF NOT EXISTS signup_leads(id TEXT PRIMARY KEY, role TEXT DEFAULT 'client', phone TEXT DEFAULT '', email TEXT DEFAULT '', name TEXT DEFAULT '', last_step TEXT DEFAULT 'account_credentials', status TEXT DEFAULT 'dropped', notes TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_sl_status ON signup_leads(status, updated_at)",
    "ALTER TABLE users ADD COLUMN gender TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN country TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN state TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN address TEXT DEFAULT ''",
    "ALTER TABLE payouts ADD COLUMN bank_type TEXT DEFAULT ''",
    "ALTER TABLE businesses ADD COLUMN ai_strikes INTEGER DEFAULT 0",
    "CREATE TABLE IF NOT EXISTS media_uploads(id TEXT PRIMARY KEY, uploader_id TEXT, business_id TEXT, context TEXT DEFAULT 'general', url TEXT DEFAULT '', public_id TEXT DEFAULT '', sha256 TEXT DEFAULT '', width INTEGER DEFAULT 0, height INTEGER DEFAULT 0, ai_score REAL DEFAULT 0, verdict TEXT DEFAULT 'approved', flags TEXT DEFAULT '[]', engine TEXT DEFAULT 'forensics', status TEXT DEFAULT 'approved', reviewed_by TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_mu_status ON media_uploads(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_mu_url ON media_uploads(url)",
    "CREATE TABLE IF NOT EXISTS blocked_media_hashes(sha256 TEXT PRIMARY KEY, reason TEXT DEFAULT 'AI-generated content', blocked_by TEXT DEFAULT 'system', original_business_id TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "ALTER TABLE businesses ADD COLUMN field_locks TEXT DEFAULT '{}'",
    "ALTER TABLE users ADD COLUMN field_locks TEXT DEFAULT '{}'",
    "CREATE TABLE IF NOT EXISTS push_subscriptions(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, role TEXT DEFAULT 'client', endpoint TEXT NOT NULL UNIQUE, p256dh TEXT DEFAULT '', auth TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(user_id)",
    "ALTER TABLE addons ADD COLUMN image TEXT DEFAULT ''",
    "ALTER TABLE media_uploads ADD COLUMN agent_decision TEXT DEFAULT ''",
    "ALTER TABLE media_uploads ADD COLUMN agent_confidence INTEGER DEFAULT 0",
    "ALTER TABLE media_uploads ADD COLUMN agent_reason TEXT DEFAULT ''",
    "ALTER TABLE services ADD COLUMN service_time_details TEXT DEFAULT ''",
    "ALTER TABLE services ADD COLUMN maintenance TEXT DEFAULT ''",
    "ALTER TABLE services ADD COLUMN audience TEXT DEFAULT ''",
    "ALTER TABLE services ADD COLUMN style_types TEXT DEFAULT ''",
    "ALTER TABLE services ADD COLUMN service_type TEXT DEFAULT 'In-Person'",
    "ALTER TABLE services ADD COLUMN home_service_price INTEGER DEFAULT 0",
    "ALTER TABLE services ADD COLUMN in_person_price INTEGER DEFAULT 0",
    "ALTER TABLE bookings ADD COLUMN reminder_sent INTEGER DEFAULT 0",
    "ALTER TABLE bookings ADD COLUMN reschedule_request TEXT DEFAULT NULL",
    "INSERT OR IGNORE INTO platform_settings(key,value) VALUES('ai_agent_enabled','1')",
    "CREATE TABLE IF NOT EXISTS alert_rules(key TEXT PRIMARY KEY, label TEXT NOT NULL, description TEXT DEFAULT '', enabled INTEGER DEFAULT 1, recipient_email TEXT DEFAULT '', updated_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    `INSERT OR IGNORE INTO alert_rules(key,label,description,enabled,recipient_email) VALUES('payment_failure_rate','Payment Failure Rate > 5%','Notify via Brevo Email immediately when failed checkouts spike',1,'${MAIN_ADMIN_EMAIL}')`,
    `INSERT OR IGNORE INTO alert_rules(key,label,description,enabled,recipient_email) VALUES('termii_otp_delivery','Termii OTP Delivery < 95%','Alert when Termii SMS OTP delivery drops below SLA',1,'${MAIN_ADMIN_EMAIL}')`,
    `INSERT OR IGNORE INTO alert_rules(key,label,description,enabled,recipient_email) VALUES('worker_5xx_spike','Worker 5xx Error Spike > 10/hr','Immediate alert on server 5xx error spikes',1,'${MAIN_ADMIN_EMAIL}')`,
    `INSERT OR IGNORE INTO alert_rules(key,label,description,enabled,recipient_email) VALUES('daily_summary_9pm','Daily Executive Summary at 9:00 PM WAT','GMV, signups & SLA digest via Brevo Email',1,'${MAIN_ADMIN_EMAIL}')`,
    "ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 1",
    "ALTER TABLE staff ADD COLUMN token_version INTEGER DEFAULT 1",
    "ALTER TABLE staff ADD COLUMN login_code_expires INTEGER",
    "CREATE TABLE IF NOT EXISTS rate_limits(key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0, reset_at INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS revoked_tokens(jti TEXT PRIMARY KEY, exp INTEGER NOT NULL, revoked_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS security_audit_logs(id TEXT PRIMARY KEY, event_type TEXT NOT NULL, actor_id TEXT, ip TEXT, details TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_payments_booking_confirmed ON payments(booking_id) WHERE booking_id IS NOT NULL AND status = 'confirmed'",
  ];
  for (const sql of alters) {
    try { await db.prepare(sql).run(); } catch { /* column already exists */ }
  }
}

async function signJWT(env, payload) {
  if (!env.JWT_SECRET) bad("Server authentication is not configured", 500);
  const ttl = Math.min(86400 * 30, Math.max(300, parseInt(env.JWT_TTL_SECONDS || String(86400 * 30), 10) || 86400 * 30));
  const iat = Math.floor(Date.now() / 1000);
  const h = b64u(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const p = b64u(enc.encode(JSON.stringify({ ...payload, ver: payload.ver || 1, jti: uid(), iss: "trend-api", iat, exp: iat + ttl })));
  return h + "." + p + "." + b64u(await crypto.subtle.sign("HMAC", await hkey(env.JWT_SECRET), enc.encode(h + "." + p)));
}
async function verifyJWT(env, t) {
  const [h, p, s] = (t || "").split(".");
  if (!s) return null;
  try {
    if (!(await crypto.subtle.verify("HMAC", await hkey(env.JWT_SECRET), unb64u(s), enc.encode(h + "." + p)))) return null;
    const d = JSON.parse(new TextDecoder().decode(unb64u(p)));
    return d.exp > Date.now() / 1000 ? d : null;
  } catch (err) {
    if (err instanceof E) throw err;
    return null;
  }
}
async function verifyFirebase(env, token) {
  const [h, p, s] = (token || "").split(".");
  if (!s) bad("Invalid Google token", 401);
  let head, d, sigBytes;
  try {
    head = JSON.parse(new TextDecoder().decode(unb64u(h)));
    d = JSON.parse(new TextDecoder().decode(unb64u(p)));
    sigBytes = unb64u(s);
  } catch {
    bad("Invalid Google token", 401);
  }
  const jwksRes = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com", { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!jwksRes.ok) bad("Unable to verify Google token right now", 503);
  const jwks = await jwksRes.json().catch(() => null);
  const jwk = Array.isArray(jwks?.keys) ? jwks.keys.find((k) => k.kid === head.kid) : null;
  if (!jwk || head.alg !== "RS256") bad("Invalid Google token", 401);
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  if (!(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBytes, enc.encode(h + "." + p)))) bad("Invalid Google token", 401);
  const pid = env.FIREBASE_PROJECT_ID;
  if (!pid || d.aud !== pid || d.iss !== "https://securetoken.google.com/" + pid || typeof d.exp !== "number" || d.exp < Date.now() / 1000 || !d.sub) bad("Invalid Google token", 401);
  return d;
}
async function cldSign(env, params) {
  const str = Object.keys(params).sort().map((k) => k + "=" + params[k]).join("&") + env.CLOUDINARY_API_SECRET;
  return [...new Uint8Array(await crypto.subtle.digest("SHA-1", enc.encode(str)))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const cldReady = (env) => (env.CLOUDINARY_CLOUD_NAME && env.CLOUDINARY_API_KEY && env.CLOUDINARY_API_SECRET) || bad("Cloudinary is not configured on the server", 500);
async function cldDelete(env, url) {
  if (!isOwnCldUrl(env, url)) return;
  const m = /\/(image|video|raw)\/upload\/(?:v\d+\/)?(.+?)(?:\.[a-z0-9]+)?$/i.exec(url || "");
  if (!m || !env.CLOUDINARY_CLOUD_NAME || !env.CLOUDINARY_API_KEY || !env.CLOUDINARY_API_SECRET) return;
  const ts = Math.floor(Date.now() / 1000), public_id = decodeURIComponent(m[2]);
  const fd = new FormData(); fd.append("public_id", public_id); fd.append("invalidate", "true"); fd.append("timestamp", ts); fd.append("api_key", env.CLOUDINARY_API_KEY); fd.append("signature", await cldSign(env, { invalidate: "true", public_id, timestamp: ts }));
  await fetch("https://api.cloudinary.com/v1_1/" + env.CLOUDINARY_CLOUD_NAME + "/" + m[1] + "/destroy", { method: "POST", body: fd });
}
async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64u(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, k, 256));
}
async function genStaffCode(c) {
  for (let i = 0; i < 25; i++) {
    const code = String(1000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 9000));
    if (!(await c.one("SELECT id FROM staff WHERE login_code=?", code))) return code;
  }
  return String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
}
async function findUsersByIdentifier(c, rawIdentifier, role = null) {
  const raw = String(rawIdentifier || "").trim();
  if (!raw) return [];
  const email = raw.toLowerCase();
  const collapsed = raw.replace(/\s+/g, " ").toLowerCase();
  const altPhones = phoneVariants(raw);
  const phPlaceholders = altPhones.length ? altPhones.map(() => "?").join(",") : "'__none__'";
  const validRole = role === "client" || role === "business" ? role : null;
  const seen = new Set();
  const results = [];
  const addRows = (rows) => {
    for (const row of rows || []) {
      if (row && row.id && !seen.has(row.id)) {
        seen.add(row.id);
        results.push(row);
      }
    }
  };

  if (validRole) {
    if (altPhones.length) {
      addRows(await c.all(
        "SELECT * FROM users WHERE role=? AND (LOWER(TRIM(COALESCE(email,'')))=? OR REPLACE(REPLACE(REPLACE(COALESCE(phone,''),' ',''),'-',''),'(','') IN (" + phPlaceholders + ")) ORDER BY created_at DESC",
        validRole, email, ...altPhones
      ));
    } else {
      addRows(await c.all(
        "SELECT * FROM users WHERE role=? AND LOWER(TRIM(COALESCE(email,'')))=? ORDER BY created_at DESC",
        validRole, email
      ));
    }
    addRows(await c.all(
      "SELECT * FROM users WHERE role=? AND LOWER(TRIM(COALESCE(name,'')))=? ORDER BY created_at DESC",
      validRole, collapsed
    ));
    if (validRole === "business") {
      addRows(await c.all(
        "SELECT u.* FROM users u JOIN businesses b ON b.owner_id=u.id WHERE u.role='business' AND LOWER(TRIM(COALESCE(b.name,'')))=? ORDER BY u.created_at DESC",
        collapsed
      ));
    }
    return results;
  }

  if (altPhones.length) {
    addRows(await c.all(
      "SELECT * FROM users WHERE LOWER(TRIM(COALESCE(email,'')))=? OR REPLACE(REPLACE(REPLACE(COALESCE(phone,''),' ',''),'-',''),'(','') IN (" + phPlaceholders + ") ORDER BY created_at DESC",
      email, ...altPhones
    ));
  } else {
    addRows(await c.all(
      "SELECT * FROM users WHERE LOWER(TRIM(COALESCE(email,'')))=? ORDER BY created_at DESC",
      email
    ));
  }
  addRows(await c.all("SELECT * FROM users WHERE LOWER(TRIM(COALESCE(name,'')))=? ORDER BY created_at DESC", collapsed));
  addRows(await c.all("SELECT u.* FROM users u JOIN businesses b ON b.owner_id=u.id WHERE LOWER(TRIM(COALESCE(b.name,'')))=? ORDER BY u.created_at DESC", collapsed));
  return results;
}
async function findUserByIdentifier(c, rawIdentifier, role = null) {
  const list = await findUsersByIdentifier(c, rawIdentifier, role);
  return list[0] || null;
}

/* ---------- messaging: Termii (SMS/OTP) + Brevo (email) ---------- */
async function sendSMS(env, to, text) {
  if (!env.TERMII_API_KEY) return "skipped:no_termii_key";
  const dest = termiiPhone(to);
  if (!dest) return "failed:invalid_phone";

  const senderId = String(env.TERMII_SENDER_ID || "Trend").trim();
  const preferredChannel = String(env.TERMII_CHANNEL || "dnd").trim();
  let lastErr = "termii_error";

  const trySend = async (url, payload, label) => {
    try {
      const r = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await r.json().catch(() => ({}));
      if (r.ok && (body.message_id || body.code === "ok" || body.message === "Successfully Sent")) {
        return `sent:${label}`;
      }
      if (r.ok && !body.error && body.status !== "error") {
        return `sent:${label}`;
      }
      lastErr = String(body?.message || body?.error || `http_${r.status}`).slice(0, 80);
      return null;
    } catch (e) {
      lastErr = String(e?.message || "network_error").slice(0, 80);
      return null;
    }
  };

  // 1. Try approved custom Sender ID ("Trend") first — automatically activates as soon as Termii approves it
  const primary = await trySend(
    "https://v3.api.termii.com/api/sms/send",
    { to: dest, from: senderId, sms: text, type: "plain", channel: preferredChannel, api_key: env.TERMII_API_KEY },
    senderId
  );
  if (primary) return primary;

  // 2. Fallback to Termii shared DND sender ("N-Alert") for Nigerian OTPs while custom Sender ID is pending approval
  if (senderId.toLowerCase() !== "n-alert") {
    const dndFallback = await trySend(
      "https://v3.api.termii.com/api/sms/send",
      { to: dest, from: "N-Alert", sms: text, type: "plain", channel: "dnd", api_key: env.TERMII_API_KEY },
      "N-Alert"
    );
    if (dndFallback) return dndFallback;
  }

  // 3. Final fallback to Termii auto-generated number endpoint (requires zero Sender ID approval)
  const numberFallback = await trySend(
    "https://v3.api.termii.com/api/sms/number/send",
    { to: dest, sms: text, api_key: env.TERMII_API_KEY },
    "number"
  );
  if (numberFallback) return numberFallback;

  return `failed:${lastErr}`;
}
async function sendEmail(env, to, subject, html) {
  if (!env.BREVO_API_KEY) return "skipped:no_brevo_key";
  try {
    const r = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: { "content-type": "application/json", "api-key": env.BREVO_API_KEY },
      body: JSON.stringify({
        sender: { name: "Trend", email: env.BREVO_SENDER },
        to: [{ email: to }],
        subject,
        htmlContent: html,
      }),
    });
    return r.ok ? "sent" : "failed";
  } catch {
    return "failed";
  }
}
function renderTrendEmailHtml({ title, badge = "Booking Update", intro = "", rows = [], ctaLabel = "Open TREND", ctaUrl = "https://trend.org.ng/bookings" }) {
  const rowsHtml = rows
    .filter((r) => r && r.value)
    .map(
      (r) =>
        `<tr><td style="padding:8px 0;color:#606066;font-size:13px;width:38%;vertical-align:top;">${escHtml(r.label)}</td><td style="padding:8px 0;color:#000814;font-size:14px;font-weight:600;text-align:right;vertical-align:top;">${escHtml(r.value)}</td></tr>`
    )
    .join("");
  return `<!DOCTYPE html><html><body style="margin:0;padding:0;background:#F4F5F7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:24px 12px;">
    <tr><td align="center">
      <table role="presentation" width="100%" style="max-width:520px;background:#FFFFFF;border-radius:20px;overflow:hidden;border:1px solid #E8E9F0;">
        <tr><td style="background:#000814;padding:22px 24px;">
          <div style="color:#FFFFFF;font-size:20px;font-weight:700;letter-spacing:2px;">TREND</div>
          <div style="margin-top:6px;display:inline-block;padding:3px 10px;border-radius:999px;background:rgba(255,255,255,0.14);color:#FFFFFF;font-size:11px;font-weight:600;">${escHtml(badge)}</div>
        </td></tr>
        <tr><td style="padding:24px;">
          <h2 style="margin:0 0 10px 0;color:#000814;font-size:20px;line-height:26px;">${escHtml(title)}</h2>
          <p style="margin:0 0 18px 0;color:#4A4A52;font-size:14px;line-height:22px;">${escHtml(intro)}</p>
          ${rowsHtml ? `<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#F8F9FB;border-radius:14px;padding:12px 16px;border:1px solid #ECEEF5;margin-bottom:20px;">${rowsHtml}</table>` : ""}
          <a href="${escHtml(ctaUrl)}" style="display:inline-block;background:#000814;color:#FFFFFF;text-decoration:none;font-size:14px;font-weight:600;padding:12px 24px;border-radius:999px;">${escHtml(ctaLabel)}</a>
        </td></tr>
        <tr><td style="padding:14px 24px;background:#FAFAFC;border-top:1px solid #EFEFF5;color:#8A8A96;font-size:12px;">
          TREND Beauty &amp; Grooming Marketplace • https://trend.org.ng
        </td></tr>
      </table>
    </td></tr>
  </table></body></html>`;
}

function resolveNotificationUrl(type, role) {
  const t = String(type || "").toLowerCase();
  const r = String(role || "client").toLowerCase();
  if (r === "staff") {
    if (t === "message" || t === "admin_message") return "/partner/staff-messages";
    return "/partner/staff";
  }
  if (r === "business") {
    if (t === "message" || t === "admin_message") return "/partner/messages";
    if (t.includes("booking") || t.includes("reschedule") || t.includes("notice")) return "/partner/appointments";
    return "/partner/dashboard";
  }
  if (t === "message" || t === "admin_message") return "/home/messages";
  if (t.includes("booking") || t.includes("reschedule") || t.includes("notice")) return "/home/bookings";
  return "/home";
}

async function deliverUserWebPush(c, userId, type, title, body, { enforcePref = true } = {}) {
  const summary = { sent: 0, gone: 0, failed: 0, total: 0, skipped: false, reason: null };
  try {
    if (enforcePref) {
      const u = await c.one("SELECT settings FROM users WHERE id=?", userId);
      const s = pj(u?.settings, {});
      if (s.push === false) {
        summary.skipped = true;
        summary.reason = "disabled_by_user";
        return summary;
      }
    }
    const subs = await c.all("SELECT endpoint,p256dh,auth,role FROM push_subscriptions WHERE user_id=?", userId);
    summary.total = subs.length;
    if (!subs.length) return summary;

    const t0 = Date.now();
    const results = await Promise.all(
      subs.map(async (sub) => {
        const url = resolveNotificationUrl(type, sub.role);
        const payload = { title, body, url, tag: String(type || "trend-update") };
        const res = await sendWebPushDetailed(c.env, sub, payload);
        if (res.status === "gone") {
          await c.run("DELETE FROM push_subscriptions WHERE endpoint=?", sub.endpoint);
        }
        return res;
      })
    );
    for (const r of results) {
      if (r.status === "sent") summary.sent++;
      else if (r.status === "gone") summary.gone++;
      else summary.failed++;
    }
    const firstErr = results.find((r) => r.status === "failed");
    if (firstErr) summary.reason = firstErr.reason || String(firstErr.httpStatus || "failed");
    try {
      await c.run(
        "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,'webpush',?)",
        uid(),
        "PUSH",
        String(type || "update"),
        summary.sent > 0 ? 200 : summary.failed > 0 ? 502 : 410,
        Date.now() - t0,
        `sent=${summary.sent},gone=${summary.gone},failed=${summary.failed}${summary.reason ? ",err=" + summary.reason : ""}`
      );
    } catch { /* non-fatal */ }
  } catch (e) {
    summary.failed++;
    summary.reason = String(e?.message || e).slice(0, 80);
  }
  return summary;
}

async function notify(c, userId, type, title, body, emailHtml = null) {
  const u = await c.one("SELECT email,phone,settings FROM users WHERE id=?", userId) || await c.one("SELECT email,phone,'{}' settings FROM staff WHERE id=?", userId);
  if (!u) return;
  const s = pj(u.settings, {});
  const notifId = uid();
  // Insert in-app notification immediately so swipeable banners & notification feeds see it without waiting for SMS/Email
  await c.run(
    "INSERT INTO notifications(id,user_id,type,title,body,delivery) VALUES(?,?,?,?,?,?)",
    notifId, userId, type, title, body, "in_app"
  ).catch(() => {});

  const d = [];
  const tasks = [];

  // Fire Web Push immediately in parallel (never blocked by SMS or Email)
  tasks.push(
    (async () => {
      const pushSummary = await deliverUserWebPush(c, userId, type, "TREND - " + title, body, { enforcePref: true });
      if (pushSummary.sent > 0) d.push("push:sent");
      else if (pushSummary.skipped) d.push("push:disabled");
      else if (pushSummary.failed > 0) d.push("push:failed:" + (pushSummary.reason || "error"));
    })()
  );

  if (u.phone && s.sms !== false) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        const smsRes = await sendSMS(c.env, u.phone, "TREND - " + title + ": " + body);
        d.push("sms:" + smsRes);
        try {
          await c.run(
            "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,'termii',?)",
            uid(), "NOTIFY", type, smsRes.startsWith("failed") ? 502 : 200, Date.now() - t0, smsRes
          );
        } catch { /* non-fatal */ }
      })()
    );
  }

  if (u.email && s.email !== false) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        const html = emailHtml || renderTrendEmailHtml({ title, badge: type.replace(/_/g, " ").toUpperCase(), intro: body });
        const mailRes = await sendEmail(c.env, u.email, "TREND: " + title, html);
        d.push("email:" + mailRes);
        try {
          await c.run(
            "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,'brevo',?)",
            uid(), "NOTIFY", type, mailRes.startsWith("failed") ? 502 : 200, Date.now() - t0, mailRes
          );
        } catch { /* non-fatal */ }
      })()
    );
  }

  await Promise.allSettled(tasks);
  if (d.length > 0) {
    await c.run("UPDATE notifications SET delivery=? WHERE id=?", d.join(","), notifId).catch(() => {});
  }
}
async function otp(c, rawTarget, purpose) {
  const target = normTarget(rawTarget);
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 10000).padStart(4, "0");
  await c.run("UPDATE otps SET used=1 WHERE target=? AND purpose=? AND used=0", target, purpose);
  await c.run("INSERT INTO otps(id,target,purpose,code,expires) VALUES(?,?,?,?,?)", uid(), target, purpose, code, Date.now() + 600000);
  const msg = "Your Trend code is " + code + ". It expires in 10 minutes.";
  const isEmail = target.includes("@");
  const t0 = Date.now();
  const delivery = isEmail ? await sendEmail(c.env, target, "Your Trend code", "<p>" + escHtml(msg) + "</p>") : await sendSMS(c.env, target, msg);
  try {
    await c.run(
      "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,?,?)",
      uid(), "OTP", purpose, delivery.startsWith("failed") ? 502 : 200, Date.now() - t0, isEmail ? "brevo" : "termii", delivery
    );
  } catch { /* non-fatal */ }
  const allowEcho = isDevEnv(c.env) && String(c.env.ALLOW_DEV_OTP_ECHO || "").toLowerCase() === "true";
  return allowEcho ? { dev_code: code, delivery } : {};
}
async function checkOtp(c, rawTarget, purpose, code, consume = true) {
  const target = normTarget(rawTarget);
  const targets = target.includes("@") ? [target] : phoneVariants(target);
  const ph = targets.map(() => "?").join(",");
  const o = await c.one("SELECT * FROM otps WHERE target IN (" + ph + ") AND purpose=? AND code=? AND used=0 AND expires>? ORDER BY expires DESC LIMIT 1", ...targets, purpose, String(code).trim(), Date.now());
  if (!o) bad("Invalid or expired code", 401);
  if (consume) {
    const res = await c.run("UPDATE otps SET used=1 WHERE id=? AND used=0", o.id);
    if (!res?.meta || res.meta.changes !== 1) bad("Invalid or expired code", 401);
  }
}

const NIGERIA_CITY_COORDS = {
  abuja: [9.0765, 7.3986],
  "federal capital territory": [9.0765, 7.3986],
  fct: [9.0765, 7.3986],
  jabi: [9.0637, 7.4253],
  wuse: [9.0765, 7.475],
  maitama: [9.0882, 7.4934],
  asokoro: [9.0479, 7.5155],
  gwarinpa: [9.1099, 7.4042],
  garki: [9.0319, 7.486],
  lagos: [6.5244, 3.3792],
  lekki: [6.4698, 3.5852],
  ikeja: [6.6018, 3.3515],
  "victoria island": [6.4281, 3.4219],
  ikoyi: [6.4549, 3.4346],
  surulere: [6.4969, 3.3553],
  yaba: [6.5095, 3.3711],
  "port harcourt": [4.8156, 7.0498],
  rivers: [4.8156, 7.0498],
  anambra: [6.2209, 7.067],
  awka: [6.2105, 7.0723],
  onitsha: [6.1498, 6.7857],
  nnewi: [6.0195, 6.9173],
  enugu: [6.4584, 7.5464],
  ibadan: [7.3775, 3.947],
  oyo: [7.3775, 3.947],
  kano: [12.0022, 8.592],
  kaduna: [10.5105, 7.4165],
  benin: [6.335, 5.6037],
  edo: [6.335, 5.6037],
  warri: [5.5167, 5.75],
  delta: [5.8904, 5.6806],
  asaba: [6.1982, 6.7319],
  owerri: [5.484, 7.0351],
  imo: [5.484, 7.0351],
  uyo: [5.0377, 7.9128],
  "akwa ibom": [5.0377, 7.9128],
  calabar: [4.9757, 8.3417],
  aba: [5.1066, 7.3667],
  abia: [5.532, 7.486],
  abeokuta: [7.1475, 3.3619],
  ogun: [7.1475, 3.3619],
  ilorin: [8.4799, 4.5418],
  kwara: [8.4799, 4.5418],
  jos: [9.8965, 8.8583],
  plateau: [9.8965, 8.8583],
};

function fallbackNigeriaCoords(address = "", city = "") {
  const hay = `${address} ${city}`.toLowerCase();
  for (const [key, coords] of Object.entries(NIGERIA_CITY_COORDS)) {
    if (hay.includes(key)) return { lat: coords[0], lng: coords[1] };
  }
  return null;
}

async function geocodeAddress(address = "", city = "") {
  const queries = [
    [address, city, "Nigeria"].filter(Boolean).join(", "),
    [city, "Nigeria"].filter(Boolean).join(", "),
  ].filter((q) => q.trim().length > 7);
  for (const q of queries) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 3500);
      const res = await fetch(
        "https://nominatim.openstreetmap.org/search?format=json&limit=1&q=" + encodeURIComponent(q),
        {
          headers: { "User-Agent": "TREND-Beauty-App/1.0 (https://trend.org.ng)" },
          signal: ctrl.signal,
        }
      );
      clearTimeout(timer);
      if (res.ok) {
        const arr = await res.json();
        if (Array.isArray(arr) && arr[0] && arr[0].lat && arr[0].lon) {
          const lat = Number(arr[0].lat), lng = Number(arr[0].lon);
          if (Number.isFinite(lat) && Number.isFinite(lng)) return { lat, lng };
        }
      }
    } catch { /* fall through */ }
  }
  return fallbackNigeriaCoords(address, city);
}

/* ---------- domain helpers ---------- */
async function biz(c) {
  const b = c.user.role === "staff" ? await c.one("SELECT * FROM businesses WHERE id=?", c.user.bid) : await c.one("SELECT * FROM businesses WHERE owner_id=?", c.user.sub);
  return b || bad("Register your business first", 404);
}
async function patch(c, table, id, body, fields, idcol = "id") {
  const f = fields.filter((k) => body[k] !== undefined);
  if (!f.length) bad("Nothing to update");
  await c.run("UPDATE " + table + " SET " + f.map((k) => k + "=?").join(",") + " WHERE " + idcol + "=?", ...f.map((k) => (typeof body[k] === "object" && body[k] !== null ? JSON.stringify(body[k]) : body[k])), id);
}
async function slots(c, s, date, dur, staffId, excludeId = "") {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(date || ""))) bad("Invalid date format (YYYY-MM-DD)");
  const parsedDate = new Date(date + "T00:00:00Z");
  if (Number.isNaN(parsedDate.getTime())) bad("Invalid date");
  const safeDur = Math.max(15, Number(dur) || 30);
  const bz = await c.one("SELECT hours FROM businesses WHERE id=?", s.business_id);
  const day = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"][parsedDate.getUTCDay()];
  const st = await c.all("SELECT * FROM staff WHERE business_id=? AND active=1" + (staffId ? " AND id=?" : ""), ...[s.business_id].concat(staffId ? [staffId] : []));
  const busy = await c.all("SELECT staff_id,start_time,end_time FROM bookings WHERE business_id=? AND date=? AND id!=? AND status IN ('pending','upcoming','awaiting_arrival','in_progress')", s.business_id, date, excludeId);
  const bh = pj(bz?.hours, {});
  const defaultDayHours = Object.keys(bh).length === 0 ? ["09:00", "18:00"] : null;
  const isRange = (w) => Array.isArray(w) && w.length >= 2 && typeof w[0] === "string" && typeof w[1] === "string" && /^\d{2}:\d{2}/.test(w[0]) && /^\d{2}:\d{2}/.test(w[1]);
  const out = {};
  if (st.length === 0 && !staffId) {
    const w = bh[day] || defaultDayHours;
    if (isRange(w)) {
      for (let t = mins(w[0]); t + safeDur <= mins(w[1]); t += 30) {
        const e = t + safeDur;
        const clash = busy.some((x) => (!x.staff_id || x.staff_id === "") && t < mins(x.end_time) && e > mins(x.start_time));
        if (!clash) (out[hm(t)] ||= []).push("");
      }
    }
    return Object.entries(out).sort().map(([start, staff_ids]) => ({ start, staff_ids }));
  }
  for (const m of st) {
    const w = pj(m.schedule, {})[day] || bh[day] || defaultDayHours; if (!isRange(w)) continue;
    const brk = pj(m.breaks, []).filter(isRange);
    for (let t = mins(w[0]); t + safeDur <= mins(w[1]); t += 30) {
      const e = t + safeDur;
      const clash = busy.some((x) => x.staff_id === m.id && t < mins(x.end_time) && e > mins(x.start_time)) || brk.some((x) => t < mins(x[1]) && e > mins(x[0]));
      if (!clash) (out[hm(t)] ||= []).push(m.id);
    }
  }
  return Object.entries(out).sort().map(([start, staff_ids]) => ({ start, staff_ids }));
}
async function resolveBookingAddons(c, rawAddons) {
  const arr = pj(rawAddons, []);
  if (!Array.isArray(arr) || arr.length === 0) return [];
  const out = [];
  for (const item of arr) {
    if (item && typeof item === "object" && item.name) {
      out.push(item);
    } else if (typeof item === "string" && item.trim()) {
      const row = await c.one("SELECT id,name,price,duration,image FROM addons WHERE id=?", item.trim());
      if (row) out.push(row);
    }
  }
  return out;
}
function cleanBookingNote(rawNotes) {
  return String(rawNotes || "")
    .replace(/\s*\[cancelled_by:[^\]]*\]/gi, "")
    .replace(/\s*\[cancelled:[^\]]*\]/gi, "")
    .trim();
}
async function loadBooking(c, id) {
  const b = await c.one(
    "SELECT bk.*,s.name service_name,s.duration,s.images service_images,bz.owner_id,bz.name business_name,bz.logo business_logo,bz.address business_address,bz.city business_city,ou.name owner_name,ou.image owner_image,cu.name client_name,cu.image client_image,cu.gender client_gender,COALESCE(NULLIF(TRIM(st.name),''), ou.name) staff_name,COALESCE(NULLIF(TRIM(st.title),''), 'Business Owner') staff_title,COALESCE(NULLIF(TRIM(st.image),''), NULLIF(TRIM(ou.image),''), bz.logo) staff_image,(SELECT COUNT(*) FROM bookings b2 WHERE b2.client_id=bk.client_id AND b2.business_id=bk.business_id) client_visits FROM bookings bk JOIN services s ON s.id=bk.service_id JOIN businesses bz ON bz.id=bk.business_id LEFT JOIN users ou ON ou.id=bz.owner_id LEFT JOIN users cu ON cu.id=bk.client_id LEFT JOIN staff st ON st.id=bk.staff_id WHERE bk.id=?",
    id
  );
  if (!b) bad("Booking not found", 404);
  const u = c.user;
  if (!(u.role === "admin" || b.client_id === u.sub || b.owner_id === u.sub || (u.role === "staff" && b.staff_id === u.sub))) bad("Forbidden", 403);
  const imgs = pj(b.service_images, []);
  const resolvedAddons = await resolveBookingAddons(c, b.addons);
  const parsedReschedule = pj(b.reschedule_request, null);
  const serverNow = Date.now();
  const rescheduleRemainingSeconds =
    parsedReschedule && Number(parsedReschedule.expires_at) > serverNow
      ? Math.max(0, Math.floor((Number(parsedReschedule.expires_at) - serverNow) / 1000))
      : 0;
  return {
    ...b,
    addons: resolvedAddons,
    client_note: cleanBookingNote(b.notes),
    client_visits: Number(b.client_visits || 1),
    service_images: imgs,
    service_image: imgs[0] || null,
    server_now: serverNow,
    reschedule_remaining_seconds: rescheduleRemainingSeconds,
  };
}
const FLOW = { pending: ["upcoming", "declined", "cancelled"], upcoming: ["awaiting_arrival", "in_progress", "cancelled"], awaiting_arrival: ["in_progress", "cancelled"], in_progress: ["completed"] };
const STATUS_COPY = {
  upcoming: { title: "Booking Confirmed", badge: "Confirmed", clientIntro: "Great news! Your appointment has been accepted by the salon.", bizIntro: "This appointment is now confirmed on your schedule." },
  awaiting_arrival: { title: "Salon Ready for You", badge: "Awaiting Arrival", clientIntro: "Your specialist is ready and expecting you soon.", bizIntro: "Appointment moved to awaiting client arrival." },
  in_progress: { title: "Appointment Started", badge: "In Progress", clientIntro: "Your beauty session has officially started. Enjoy!", bizIntro: "Service session is now in progress." },
  completed: { title: "Appointment Completed", badge: "Completed", clientIntro: "Thank you for booking with TREND! Open the app to approve and leave a quick review.", bizIntro: "Service completed successfully." },
  cancelled: { title: "Booking Cancelled", badge: "Cancelled", clientIntro: "This appointment has been cancelled.", bizIntro: "This appointment has been cancelled." },
  declined: { title: "Booking Declined", badge: "Declined", clientIntro: "Unfortunately the salon couldn't accept this slot. You can book another time or salon on TREND.", bizIntro: "Booking request declined." },
};
async function setStatus(c, b, status, extra = {}) {
  if (!(FLOW[b.status] || []).includes(status)) bad("Cannot move booking from " + b.status + " to " + status, 409);
  const ex = { ...extra, status, updated_at: now() };
  await patch(c, "bookings", b.id, ex, Object.keys(ex));
  const copy = STATUS_COPY[status] || { title: "Booking " + status.replace("_", " "), badge: "Update", clientIntro: "Your booking status changed.", bizIntro: "Booking status updated." };
  const addr = [b.business_address, b.business_city].filter(Boolean).join(", ");
  const priceStr = b.price ? "₦" + Math.round(Number(b.price)).toLocaleString() : "";
  const summaryRows = [
    { label: "Service", value: b.service_name },
    { label: "Salon", value: b.business_name },
    ...(addr ? [{ label: "Location", value: addr }] : []),
    ...(b.client_name ? [{ label: "Customer", value: b.client_name }] : []),
    { label: "Date & Time", value: `${b.date} at ${b.start_time}` },
    ...(priceStr ? [{ label: "Total", value: priceStr }] : []),
  ];
  const parties = [
    { id: b.client_id, isClient: true },
    { id: b.owner_id, isClient: false },
    { id: b.staff_id, isClient: false },
  ].filter((x) => x.id && x.id !== c.user.sub);
  for (const p of parties) {
    const intro = p.isClient ? copy.clientIntro : copy.bizIntro;
    const body = `${b.service_name} at ${b.business_name} on ${b.date} at ${b.start_time} is now ${status.replace("_", " ")}.`;
    const html = renderTrendEmailHtml({
      title: copy.title,
      badge: copy.badge,
      intro,
      rows: summaryRows,
      ctaLabel: p.isClient ? "View My Bookings" : "Open Partner Schedule",
      ctaUrl: p.isClient ? "https://trend.org.ng/bookings" : "https://trend.org.ng/partner/appointments",
    });
    c.ctx.waitUntil(notify(c, p.id, "booking_" + status, copy.title, body, html));
  }
  return { ...b, ...ex };
}
async function statsFor(c, where, args) {
  const f = c.q.get("from") || "0000-00-00", t = c.q.get("to") || "9999-99-99";
  const w = where + " AND date>=? AND date<=?"; const a = [...args, f, t];
  const byStatus = await c.all("SELECT status,COUNT(*) count,COALESCE(SUM(price),0) value FROM bookings WHERE " + w + " GROUP BY status", ...a);
  const monthly = await c.all("SELECT substr(date,1,7) month,COUNT(*) appointments,COALESCE(SUM(CASE WHEN status='completed' THEN price END),0) revenue FROM bookings WHERE " + w + " GROUP BY month ORDER BY month DESC LIMIT 12", ...a);
  const cl = await c.all("SELECT client_id,MIN(date) first_date FROM bookings WHERE " + where + " AND status NOT IN ('cancelled','declined') GROUP BY client_id HAVING MAX(date)>=? AND MIN(date)<=?", ...args, f, t);
  const n = cl.filter((x) => x.first_date >= f && x.first_date <= t).length;
  return { by_status: byStatus, monthly, clients: { total: cl.length, new: n, returning: cl.length - n }, revenue: byStatus.find((x) => x.status === "completed")?.value || 0 };
}

/* ---------- route registry ---------- */
const routes = [];
const r = (method, path, auth, summary, example, handler, o = {}) => routes.push({ method, path, auth, summary, example, handler, ...o });
const DAY = { mon: ["09:00", "18:00"], tue: ["09:00", "18:00"], wed: ["09:00", "18:00"], thu: ["09:00", "18:00"], fri: ["09:00", "18:00"], sat: ["10:00", "16:00"] };

// 1. Authentication
async function getCommissionPolicy(db, env) {
  const rows = await db.prepare("SELECT key, value FROM platform_settings WHERE key IN ('commission_pct','free_trial_days','launch_free_mode')").all();
  const map = {};
  for (const r of rows?.results || []) map[r.key] = r.value;
  const fallbackPct = Number.isFinite(+env?.COMMISSION_PCT) ? +env.COMMISSION_PCT : 5;
  const commission_pct = map.commission_pct !== undefined ? Math.max(0, Math.min(50, Number(map.commission_pct))) : fallbackPct;
  const free_trial_days = map.free_trial_days !== undefined ? Math.max(0, Math.min(365, Math.round(Number(map.free_trial_days)))) : 30;
  const launch_free_mode = map.launch_free_mode === "1" || map.launch_free_mode === "true";
  return { commission_pct, free_trial_days, launch_free_mode };
}

function salonCommissionState(policy, salonCreatedAt) {
  if (policy.launch_free_mode) {
    return { effective_commission_pct: 0, in_free_trial: true, free_trial_days_left: policy.free_trial_days, tier_label: "0% Launch Free" };
  }
  if (policy.free_trial_days > 0 && salonCreatedAt) {
    const iso = String(salonCreatedAt).includes("T") ? String(salonCreatedAt) : String(salonCreatedAt).replace(" ", "T") + "Z";
    const dt = new Date(iso);
    if (!Number.isNaN(dt.getTime())) {
      const elapsedDays = (Date.now() - dt.getTime()) / 86400000;
      if (elapsedDays < policy.free_trial_days) {
        const left = Math.max(1, Math.ceil(policy.free_trial_days - elapsedDays));
        return { effective_commission_pct: 0, in_free_trial: true, free_trial_days_left: left, tier_label: `0% Free (${left}d left)` };
      }
    }
  }
  return {
    effective_commission_pct: policy.commission_pct,
    in_free_trial: false,
    free_trial_days_left: 0,
    tier_label: `${policy.commission_pct}% Standard`,
  };
}

function classifyBankType(bankName, explicitType = "") {
  const clean = String(explicitType || "").trim();
  if (clean) return clean;
  const bn = String(bankName || "").toLowerCase();
  if (!bn) return "";
  const fintechKeywords = ["opay", "moniepoint", "palmpay", "kuda", "carbon", "vfd", "fairmoney", "paga", "chipper", "mint", "sparkle", "rubies", "eyowo", "alat", "wallet", "mfb", "microfinance"];
  if (fintechKeywords.some((kw) => bn.includes(kw))) return "Fintech Wallet";
  return "Commercial Bank";
}

async function upsertSignupLead(c, { role = "client", phone = "", email = "", name = "", last_step = "account_credentials" }) {
  const cleanPhone = phone ? normPhone(phone) : "";
  const cleanEmail = email ? normEmail(email) : "";
  if (!cleanPhone && !cleanEmail) return null;
  const cleanRole = role === "business" ? "business" : "client";
  let existing = null;
  if (cleanPhone) {
    const pv = phoneVariants(cleanPhone);
    if (pv.length) existing = await c.one("SELECT id, status FROM signup_leads WHERE phone IN (" + pv.map(() => "?").join(",") + ") ORDER BY updated_at DESC LIMIT 1", ...pv);
  }
  if (!existing && cleanEmail) {
    existing = await c.one("SELECT id, status FROM signup_leads WHERE LOWER(email)=? ORDER BY updated_at DESC LIMIT 1", cleanEmail);
  }
  if (existing) {
    if (existing.status === "converted") return existing.id;
    await c.run(
      "UPDATE signup_leads SET role=?, phone=COALESCE(NULLIF(?,''),phone), email=COALESCE(NULLIF(?,''),email), name=COALESCE(NULLIF(?,''),name), last_step=?, updated_at=datetime('now') WHERE id=?",
      cleanRole, cleanPhone, cleanEmail, String(name || "").slice(0, 120), String(last_step || "account_credentials").slice(0, 60), existing.id
    );
    return existing.id;
  }
  const id = uid();
  await c.run(
    "INSERT INTO signup_leads(id,role,phone,email,name,last_step,status) VALUES(?,?,?,?,?,?,'dropped')",
    id, cleanRole, cleanPhone, cleanEmail, String(name || "").slice(0, 120), String(last_step || "account_credentials").slice(0, 60)
  );
  return id;
}

async function markLeadConverted(c, phone, email) {
  try {
    if (phone) {
      const pv = phoneVariants(phone);
      if (pv.length) {
        await c.run("UPDATE signup_leads SET status='converted', updated_at=datetime('now') WHERE phone IN (" + pv.map(() => "?").join(",") + ")", ...pv);
      }
    }
    if (email) {
      await c.run("UPDATE signup_leads SET status='converted', updated_at=datetime('now') WHERE LOWER(email)=?", normEmail(email));
    }
  } catch { /* non-fatal */ }
}

r("GET", "/api/health", "-", "Check the API and database are running", null, async (c) => {
  try {
    const row = await c.one("SELECT 1 AS ok");
    if (!row || row.ok !== 1) return S({ ok: false, db: "error", time: now() }, 503);
    return { ok: true, db: "connected", time: now() };
  } catch {
    return S({ ok: false, db: "unavailable", time: now() }, 503);
  }
});
r("POST", "/api/auth/check-exists", "-", "Check whether a phone number or email already has an account for the given role", { phone: "+2348012345678", role: "client" }, async (c) => {
  const b = c.body || {};
  const role = b.role === "business" ? "business" : "client";
  const email = b.email ? normEmail(b.email) : null;
  const phone = b.phone ? normPhone(b.phone) : null;
  if (!email && !phone) bad("Provide email or phone");
  if (email && (await c.one("SELECT id FROM users WHERE role=? AND LOWER(email)=?", role, email))) {
    return { exists: true, field: "email", message: "Account already exists, please login" };
  }
  if (phone) {
    const pv = phoneVariants(phone);
    if (pv.length && (await c.one("SELECT id FROM users WHERE role=? AND phone IN (" + pv.map(() => "?").join(",") + ")", role, ...pv))) {
      return { exists: true, field: "phone", message: "Account already exists, please login" };
    }
  }
  // Capture lead after Step 1 so admins can follow up if user drops off before finishing onboarding
  try {
    await upsertSignupLead(c, {
      role,
      phone: phone || "",
      email: email || "",
      name: b.name || "",
      last_step: b.step || "phone_password",
    });
  } catch { /* never block signup */ }
  return { exists: false };
});
r("POST", "/api/auth/check-username", "-", "Check whether a username is available and return suggestions if taken", { username: "ada_obi", role: "client" }, async (c) => {
  const b = c.body || {};
  const raw = String(b.username || "").trim();
  const role = b.role === "business" ? "business" : "client";
  if (!raw) bad("Username is required");
  const clash = await c.one("SELECT id FROM users WHERE role=? AND LOWER(name)=?", role, raw.toLowerCase());
  if (!clash) return { available: true, suggestions: [] };
  const base = raw.replace(/\s+/g, "_").replace(/[^a-zA-Z0-9._-]/g, "") || "trend_user";
  const candidates = [
    `${base}_${Math.floor(10 + Math.random() * 89)}`,
    `${base}_ng`,
    `${base}.${new Date().getFullYear() % 100}`,
    `the_${base}`,
    `${base}_${Math.floor(100 + Math.random() * 899)}`,
  ];
  const suggestions = [];
  for (const cand of candidates) {
    if (suggestions.length >= 4) break;
    const exists = await c.one("SELECT id FROM users WHERE role=? AND LOWER(name)=?", role, cand.toLowerCase());
    if (!exists && !suggestions.includes(cand)) suggestions.push(cand);
  }
  return { available: false, suggestions };
});
r("POST", "/api/auth/lead", "-", "Record onboarding step progress for drop-off recovery", { role: "client", phone: "+2348012345678", step: "location" }, async (c) => {
  const b = c.body || {};
  const id = await upsertSignupLead(c, {
    role: b.role === "business" ? "business" : "client",
    phone: b.phone || "",
    email: b.email || "",
    name: b.name || "",
    last_step: b.step || "onboarding",
  });
  return { ok: true, id };
});
r("POST", "/api/auth/register", "-", "Register a client or business owner. Returns a token.", { role: "client", name: "Ada Obi", email: "ada@example.com", phone: "+2348012345678", password: "Passw0rd!" }, async (c) => {
  const b = c.body; need(b, "name", "password");
  const email = b.email ? normEmail(b.email) : null;
  const phone = b.phone ? normPhone(b.phone) : null;
  if (!email && !phone) bad("Provide email or phone");
  const role = b.role || "client";
  if (!["client", "business"].includes(role)) bad("role must be client or business");
  if (!String(b.password).length) bad("Password is required");
  if (email && (await c.one("SELECT id FROM users WHERE role=? AND LOWER(email)=?", role, email))) bad("Account already exists, please login", 409);
  if (phone) {
    const pv = phoneVariants(phone);
    if (pv.length && (await c.one("SELECT id FROM users WHERE role=? AND phone IN (" + pv.map(() => "?").join(",") + ")", role, ...pv))) bad("Account already exists, please login", 409);
  }
  const id = uid(), salt = uid(), name = String(b.name).trim();
  const gender = String(b.gender || "").trim().slice(0, 32);
  const country = String(b.country || "").trim().slice(0, 80);
  const state = String(b.state || "").trim().slice(0, 80);
  const address = String(b.address || "").trim().slice(0, 240);
  await c.run(
    "INSERT INTO users(id,role,name,email,phone,password_hash,salt,gender,country,state,address) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
    id, role, name, email, phone, await hashPw(b.password, salt), salt, gender, country, state, address
  );
  await markLeadConverted(c, phone, email);
  return S({ token: await signJWT(c.env, { sub: id, role }), user: { id, role, name, email, phone, gender, country, state, address, verified: false } }, 201);
});
r("POST", "/api/auth/login", "-", "Log in with email, phone, username, or business name and password for a specific role. Returns a token.", { identifier: "ada@example.com", password: "Passw0rd!", role: "client" }, async (c) => {
  need(c.body, "identifier", "password");
  const acctKey = String(c.body.identifier).trim().toLowerCase();
  await enforceRate(c, "login_ip", getClientIp(c.req), 60, 15 * 60 * 1000);
  await enforceRate(c, "login_acct", acctKey, 25, 15 * 60 * 1000);
  const requestedRole = c.body.role === "business" || c.body.role === "client" ? c.body.role : null;
  const rawPw = String(c.body.password);
  const candidates = await findUsersByIdentifier(c, c.body.identifier, requestedRole);

  if (candidates.length > 0) {
    for (const u of candidates) {
      if (u.salt && u.password_hash && timingSafeEqualStr(u.password_hash, await hashPw(rawPw, u.salt))) {
        try { await c.run("DELETE FROM rate_limits WHERE key=?", `login_acct:${acctKey}`); } catch {}
        return {
          token: await signJWT(c.env, { sub: u.id, role: u.role, ver: u.token_version || 1 }),
          user: { id: u.id, role: u.role, name: u.name, email: u.email, phone: u.phone, image: u.image, verified: !!u.verified },
        };
      }
    }
    const allGoogleOnly = candidates.every((u) => !u.salt || !u.password_hash);
    if (allGoogleOnly) {
      bad("This account uses Google Sign-In. Tap 'Continue with Google' or reset your password.", 401);
    }
    await logSecurityEvent(c, "login_failed", null, { identifier: String(c.body.identifier).trim().toLowerCase() });
    bad("Incorrect password. Please try again or tap 'Forgotten password?'.", 401);
  }

  if (requestedRole) {
    const otherRole = requestedRole === "business" ? "client" : "business";
    const otherCandidates = await findUsersByIdentifier(c, c.body.identifier, otherRole);
    if (otherCandidates.length > 0) {
      const msg = requestedRole === "client"
        ? "This account is registered as a Business Owner. Please sign in through the Business Owner section or sign up for a separate Customer account."
        : "This account is registered as a Customer. Please sign in through the Customer section or sign up for a Business Owner account.";
      bad(msg, 403);
    }
  }
  bad("No account found with that username, email, or phone number.", 404);
});
r("POST", "/api/auth/logout", "any", "Revoke the current access token immediately", null, async (c) => {
  if (c.user?.jti) {
    await ensureSecurityTables(c);
    await c.run("INSERT OR IGNORE INTO revoked_tokens(jti, exp) VALUES(?, ?)", c.user.jti, c.user.exp || Math.floor(Date.now() / 1000) + 86400);
    await logSecurityEvent(c, "logout", c.user.sub, { role: c.user.role });
  }
  return { logged_out: true };
});
r("POST", "/api/auth/google", "-", "Sign in or sign up with Google for a specific role. Send the Firebase ID token from the frontend.", { id_token: "FIREBASE_ID_TOKEN", role: "client" }, async (c) => {
  await enforceRate(c, "google_ip", getClientIp(c.req), 20, 15 * 60 * 1000);
  need(c.body, "id_token");
  const g = await verifyFirebase(c.env, c.body.id_token);
  if (!g.email || !g.email_verified) bad("Google account email is not verified", 401);
  const email = normEmail(g.email);
  const role = c.body.role === "business" ? "business" : "client";
  let u = await c.one("SELECT * FROM users WHERE role=? AND LOWER(email)=?", role, email), created = false;
  if (!u) {
    const id = uid();
    await c.run("INSERT INTO users(id,role,name,email,image,verified) VALUES(?,?,?,?,?,1)", id, role, g.name || email.split("@")[0], email, g.picture || null);
    u = { id, role, name: g.name || email.split("@")[0], email, phone: null, image: g.picture || null, verified: 1, token_version: 1 }; created = true;
  } else if (!u.verified) {
    // Prevent OAuth pre-hijacking: wipe unverified password credentials and rotate token_version
    const nextVer = (Number(u.token_version) || 1) + 1;
    await c.run("UPDATE users SET password_hash=NULL, salt=NULL, verified=1, token_version=? WHERE id=?", nextVer, u.id);
    u.verified = 1;
    u.token_version = nextVer;
    await logSecurityEvent(c, "oauth_prehijack_mitigated", u.id, { email });
  }
  return S({ token: await signJWT(c.env, { sub: u.id, role: u.role, ver: u.token_version || 1 }), user: { id: u.id, role: u.role, name: u.name, email: u.email, phone: u.phone || null, image: u.image, verified: true }, created }, created ? 201 : 200);
});
r("POST", "/api/auth/otp/send", "-", "Send a 4-digit verification OTP by SMS (Termii) or email (Brevo)", { target: "+2348012345678" }, async (c) => {
  need(c.body, "target");
  await enforceRate(c, "otp_send_ip", getClientIp(c.req), 6, 15 * 60 * 1000);
  await enforceRate(c, "otp_send_target", String(c.body.target).trim(), 3, 15 * 60 * 1000);
  return { sent: true, ...(await otp(c, c.body.target, "verify")) };
});
r("POST", "/api/auth/otp/verify", "-", "Verify a 4-digit OTP and mark the account as verified", { target: "+2348012345678", code: "1234", role: "client" }, async (c) => {
  need(c.body, "target", "code");
  await enforceRate(c, "otp_verify_ip", getClientIp(c.req), 10, 15 * 60 * 1000);
  await enforceRate(c, "otp_verify_target", String(c.body.target).trim(), 5, 15 * 60 * 1000);
  const target = normTarget(c.body.target);
  const role = c.body.role === "business" || c.body.role === "client" ? c.body.role : null;
  await checkOtp(c, target, "verify", c.body.code);
  if (target.includes("@")) {
    if (role) await c.run("UPDATE users SET verified=1 WHERE role=? AND LOWER(email)=?", role, target.toLowerCase());
    else await c.run("UPDATE users SET verified=1 WHERE LOWER(email)=?", target.toLowerCase());
  } else {
    const pv = phoneVariants(target);
    if (pv.length) {
      if (role) await c.run("UPDATE users SET verified=1 WHERE role=? AND phone IN (" + pv.map(() => "?").join(",") + ")", role, ...pv);
      else await c.run("UPDATE users SET verified=1 WHERE phone IN (" + pv.map(() => "?").join(",") + ")", ...pv);
    }
  }
  return { verified: true };
});
r("POST", "/api/auth/password/forgot", "-", "Send a 4-digit password reset code", { identifier: "ada@example.com", role: "client" }, async (c) => {
  need(c.body, "identifier");
  await enforceRate(c, "pw_forgot_ip", getClientIp(c.req), 6, 15 * 60 * 1000);
  await enforceRate(c, "pw_forgot_target", String(c.body.identifier).trim(), 3, 15 * 60 * 1000);
  const role = c.body.role === "business" || c.body.role === "client" ? c.body.role : null;
  const u = await findUserByIdentifier(c, c.body.identifier, role);
  const deliveryTarget = u ? (String(c.body.identifier).includes("@") ? (u.email || u.phone) : (u.phone || u.email)) : null;
  return { sent: true, ...(u && deliveryTarget ? await otp(c, deliveryTarget, "reset") : {}) };
});
r("POST", "/api/auth/password/reset", "-", "Set a new password using the 4-digit reset code", { identifier: "ada@example.com", code: "1234", new_password: "NewPassw0rd!", role: "client" }, async (c) => {
  need(c.body, "identifier", "code", "new_password");
  await enforceRate(c, "pw_reset_ip", getClientIp(c.req), 8, 15 * 60 * 1000);
  await enforceRate(c, "pw_reset_target", String(c.body.identifier).trim(), 5, 15 * 60 * 1000);
  if (typeof c.body.new_password !== "string" || c.body.new_password.length < 8) bad("Password must be at least 8 characters");
  const role = c.body.role === "business" || c.body.role === "client" ? c.body.role : null;
  const u = await findUserByIdentifier(c, c.body.identifier, role);
  if (!u) bad("Invalid or expired code", 401);
  const otpTargets = [...new Set([c.body.identifier, u.phone, u.email].filter(Boolean))];
  let verified = false;
  for (const t of otpTargets) {
    try { await checkOtp(c, t, "reset", c.body.code, true); verified = true; break; } catch { /* try next target */ }
  }
  if (!verified) bad("Invalid or expired code", 401);
  const salt = uid();
  await c.run("UPDATE users SET password_hash=?,salt=?,token_version=COALESCE(token_version,1)+1 WHERE id=?", await hashPw(c.body.new_password, salt), salt, u.id);
  await logSecurityEvent(c, "password_reset", u.id, {});
  return { reset: true };
});
r("POST", "/api/auth/change-password", "client,business", "Change password for the currently signed-in user", { current_password: "OldPassw0rd!", new_password: "NewPassw0rd!" }, async (c) => {
  need(c.body, "new_password");
  const newPw = String(c.body.new_password || "");
  if (newPw.length < 8) bad("New password must be at least 8 characters");
  const u = await c.one("SELECT id,password_hash,salt FROM users WHERE id=?", c.user.sub);
  if (!u) bad("User not found", 404);
  if (c.body.current_password !== undefined && String(c.body.current_password).length > 0 && u.password_hash && u.salt) {
    const checkHash = await hashPw(String(c.body.current_password), u.salt);
    if (!timingSafeEqualStr(checkHash, u.password_hash)) bad("Current password is incorrect", 401);
  }
  const salt = uid();
  await c.run("UPDATE users SET password_hash=?,salt=?,token_version=COALESCE(token_version,1)+1 WHERE id=?", await hashPw(newPw, salt), salt, u.id);
  return { changed: true };
});
r("POST", "/api/auth/staff-login", "-", "Staff log in with the one-time 24h code their business gave them", { code: "1234" }, async (c) => {
  need(c.body, "code");
  await enforceRate(c, "staff_login_ip", getClientIp(c.req), 8, 15 * 60 * 1000);
  const cleanCode = String(c.body.code).trim().toUpperCase();
  await enforceRate(c, "staff_login_code", cleanCode, 5, 15 * 60 * 1000);
  const s = await c.one("SELECT * FROM staff WHERE login_code=? AND active=1", cleanCode);
  if (!s) {
    await logSecurityEvent(c, "staff_login_failed", null, {});
    bad("Invalid staff code", 401);
  }
  if (s.login_code_expires && Number(s.login_code_expires) < Date.now()) {
    await c.run("UPDATE staff SET login_code=NULL, login_code_expires=NULL WHERE id=?", s.id);
    bad("Staff login code has expired. Ask your business owner for a new code.", 401);
  }
  const consumed = await c.run("UPDATE staff SET login_code=NULL, login_code_expires=NULL WHERE id=? AND active=1 AND login_code=?", s.id, cleanCode);
  if (!consumed?.meta || consumed.meta.changes !== 1) bad("Invalid or already used staff code", 401);
  await logSecurityEvent(c, "staff_login_success", s.id, { business_id: s.business_id });
  return { token: await signJWT(c.env, { sub: s.id, role: "staff", bid: s.business_id, ver: s.token_version || 1 }), staff: { id: s.id, name: s.name, title: s.title, image: s.image, onboarded: !!s.onboarded, business_id: s.business_id } };
});
r("GET", "/api/auth/me", "any", "Get the signed-in user", null, async (c) => {
  if (c.user.role === "staff") {
    await ensureSchemaUpgrades(c.env.DB);
    const s = await c.one(
      "SELECT s.id,s.name,s.phone,s.email,s.title,s.image,s.onboarded,s.business_id,s.schedule,s.breaks,b.name business_name,b.address business_address,b.city business_city,b.logo business_logo,b.owner_id,b.is_open business_is_open,u.name owner_name,u.image owner_image FROM staff s LEFT JOIN businesses b ON b.id=s.business_id LEFT JOIN users u ON u.id=b.owner_id WHERE s.id=?",
      c.user.sub
    );
    if (!s) bad("Staff not found", 404);
    const colleagues = s.business_id
      ? await c.all("SELECT id,name,title,image FROM staff WHERE business_id=? AND active=1 AND id!=?", s.business_id, s.id)
      : [];
    return { ...s, onboarded: !!s.onboarded, business_is_open: s.business_is_open !== 0, schedule: pj(s.schedule, {}), breaks: pj(s.breaks, []), colleagues };
  }
  const u = await c.one("SELECT id,role,name,email,phone,image,verified,settings FROM users WHERE id=?", c.user.sub);
  if (!u) bad("User not found", 404);
  return { ...u, verified: !!u.verified, settings: pj(u.settings, { sms: true, email: true }) };
});
r("DELETE", "/api/auth/me", "client,business", "Permanently delete the signed-in account and associated data", null, async (c) => {
  const uidVal = c.user.sub;
  if (c.user.role === "business") {
    const b = await c.one("SELECT id FROM businesses WHERE owner_id=?", uidVal);
    if (b) {
      await c.run("DELETE FROM addons WHERE service_id IN (SELECT id FROM services WHERE business_id=?)", b.id);
      await c.run("DELETE FROM portfolio WHERE staff_id IN (SELECT id FROM staff WHERE business_id=?)", b.id);
      await c.run("DELETE FROM staff WHERE business_id=?", b.id);
      await c.run("DELETE FROM services WHERE business_id=?", b.id);
      await c.run("DELETE FROM payouts WHERE business_id=?", b.id);
      await c.run("DELETE FROM businesses WHERE id=?", b.id);
    }
  }
  await c.run("DELETE FROM wishlist WHERE client_id=?", uidVal);
  await c.run("DELETE FROM notifications WHERE user_id=?", uidVal);
  const delReason = String(c.body?.reason || "Other").slice(0, 120);
  const delDetails = String(c.body?.details || "").slice(0, 500);
  try {
    await c.run("INSERT INTO account_deletions(id,user_id,role,reason,details) VALUES(?,?,?,?,?)", uid(), uidVal, c.user.role || "client", delReason, delDetails);
  } catch { /* non-fatal */ }
  await c.run("DELETE FROM users WHERE id=?", uidVal);
  return { deleted: true };
});
r("PUT", "/api/profile", "client,business", "Update name, email, phone, image URL or notification settings", { name: "Ada O.", settings: { sms: true, email: false } }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const body = { ...c.body };
  const SIX_MONTHS_MS = 180 * 86400000;
  // Enforce 6-month ID name change cooldown for business owners
  if (c.user.role === "business" && body.name !== undefined) {
    const me = await c.one("SELECT name, field_locks FROM users WHERE id=?", c.user.sub);
    const nextName = String(body.name || "").trim();
    if (me && nextName && nextName !== String(me.name || "").trim()) {
      const locks = pj(me.field_locks, {});
      const lastEdit = locks.name ? Date.parse(locks.name) : 0;
      if (lastEdit && Date.now() - lastEdit < SIX_MONTHS_MS) {
        const unlockDate = new Date(lastEdit + SIX_MONTHS_MS).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
        bad(`Your ID name can only be changed once every 6 months. Next change available on ${unlockDate}.`, 409);
      }
      locks.name = now();
      body.field_locks = JSON.stringify(locks);
    }
  }
  if (body.email !== undefined) {
    const cleanEmail = normEmail(body.email);
    if (!cleanEmail) {
      delete body.email;
    } else {
      const clash = await c.one("SELECT id FROM users WHERE role=? AND LOWER(email)=? AND id!=?", c.user.role, cleanEmail, c.user.sub);
      if (clash) bad("Email is already in use", 409);
      body.email = cleanEmail;
      body.verified = 0;
    }
  }
  if (body.phone !== undefined) {
    const cleanPhone = normPhone(body.phone);
    if (!cleanPhone) {
      delete body.phone;
    } else {
      const pv = phoneVariants(cleanPhone);
      const clash = pv.length ? await c.one("SELECT id FROM users WHERE role=? AND phone IN (" + pv.map(() => "?").join(",") + ") AND id!=?", c.user.role, ...pv, c.user.sub) : null;
      if (clash) bad("Phone number is already in use", 409);
      body.phone = cleanPhone;
      body.verified = 0;
    }
  }
  await patch(c, "users", c.user.sub, body, ["name", "email", "phone", "image", "settings", "verified", "gender", "country", "state", "address", "field_locks"]);
  return { updated: true };
});
/* ---------- AI Media Authenticity Forensics & Sightengine Engine ---------- */
async function computeSha256Hex(bytes) {
  const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseImageDimensions(bytes) {
  const len = bytes.length;
  // PNG: signature 89 50 4E 47, IHDR width/height at offsets 16..23
  if (len >= 24 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, len);
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) };
  }
  // JPEG: FF D8 ... SOF0 (C0) or SOF2 (C2)
  if (len >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let i = 2;
    while (i + 9 < len) {
      if (bytes[i] !== 0xff) { i++; continue; }
      const marker = bytes[i + 1];
      if (marker === 0xd9 || marker === 0xda) break;
      const segLen = (bytes[i + 2] << 8) | bytes[i + 3];
      if (segLen < 2) break;
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        const height = (bytes[i + 5] << 8) | bytes[i + 6];
        const width = (bytes[i + 7] << 8) | bytes[i + 8];
        return { width, height };
      }
      i += 2 + segLen;
    }
  }
  // WebP: RIFF....WEBP
  if (len >= 30 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[8] === 0x57 && bytes[9] === 0x45) {
    const chunk = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
    if (chunk === "VP8X" && len >= 30) {
      const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      return { width, height };
    }
    if (chunk === "VP8 " && len >= 30) {
      const width = (bytes[26] | (bytes[27] << 8)) & 0x3fff;
      const height = (bytes[28] | (bytes[29] << 8)) & 0x3fff;
      return { width, height };
    }
    if (chunk === "VP8L" && len >= 25) {
      const b0 = bytes[21], b1 = bytes[22], b2 = bytes[23], b3 = bytes[24];
      const width = 1 + (((b1 & 0x3f) << 8) | b0);
      const height = 1 + (((b3 & 0x0f) << 10) | (b2 << 2) | ((b1 & 0xc0) >> 6));
      return { width, height };
    }
  }
  return { width: 0, height: 0 };
}

function decodeAsciiSlice(bytes, start, end) {
  let out = "";
  const hi = Math.min(bytes.length, end);
  for (let i = start; i < hi; i++) {
    const ch = bytes[i];
    out += ch >= 32 && ch <= 126 ? String.fromCharCode(ch) : " ";
  }
  return out;
}

function analyzeImageForensics(bytes, filename = "") {
  const { width, height } = parseImageDimensions(bytes);
  const headText = decodeAsciiSlice(bytes, 0, Math.min(bytes.length, 65536));
  const tailText = bytes.length > 65536 ? decodeAsciiSlice(bytes, Math.max(65536, bytes.length - 16384), bytes.length) : "";
  const combined = (headText + " " + tailText + " " + String(filename || "")).toLowerCase();

  const flags = [];
  let score = 0.05;

  // 1. Confirmed AI Generator Metadata / C2PA / PNG Prompt Chunks
  const hardSignatures = [
    { re: /trainedalgorithmicmedia|c2pa\.ai|digitalSourceType.*trainedAlgorithmic/i, label: "C2PA AI Content Credentials detected" },
    { re: /\bmidjourney\b/i, label: "Midjourney generator metadata" },
    { re: /\bdall[\s\-·]?e\b|\bopenai\b|\bchatgpt\b/i, label: "OpenAI / DALL-E generator metadata" },
    { re: /\bstable[\s_\-]?diffusion\b|\bcomfyui\b|\bautomatic1111\b|\binvokeai\b|\bnovelai\b/i, label: "Stable Diffusion / ComfyUI metadata" },
    { re: /\badobe\s+firefly\b|\bfirefly\b.*c2pa/i, label: "Adobe Firefly AI metadata" },
    { re: /\bideogram\b|\bleonardo\.ai\b|\bplayground\s*ai\b|\bflux\.1\b|\bmade with google ai\b|\bsynthid\b|\bgoogle\s+imagen\b|\bmeta\s+ai\b|\bbing\s+image\s+creator\b/i, label: "AI image generator signature" },
    { re: /parameters[\s\x00]+.{0,400}steps:\s*\d+.{0,160}sampler:/i, label: "Embedded AI generation prompt parameters" },
  ];

  for (const sig of hardSignatures) {
    if (sig.re.test(combined)) {
      flags.push(sig.label);
      score = Math.max(score, 0.94);
    }
  }

  // 2. Real Camera EXIF Check (protects authentic mobile phone photos!)
  const hasExifHeader = headText.includes("Exif");
  const hasRealCameraMaker = /\b(apple|iphone|samsung|sm-[a-z]\d|tecno|infinix|xiaomi|redmi|poco|oppo|vivo|realme|huawei|honor|google|pixel|oneplus|nokia|motorola|itel|canon|nikon|sony|fujifilm)\b/i.test(headText);
  if (hasExifHeader && hasRealCameraMaker) {
    // Authentic camera EXIF present
    if (score < 0.8) score = Math.min(score, 0.08);
  } else if (score < 0.8) {
    // 3. Suspicious canonical AI resolutions with zero camera EXIF -> hold for quick human review (never hard-block)
    const canonicalAiDims = new Set([
      "1024x1024", "1024x1792", "1792x1024",
      "1344x768", "768x1344", "896x1152", "1152x896",
      "1536x1024", "1024x1536", "512x512", "768x768",
    ]);
    const dimKey = `${width}x${height}`;
    if (width > 0 && canonicalAiDims.has(dimKey) && !hasExifHeader) {
      flags.push(`Exact AI output resolution (${dimKey}) with stripped camera EXIF`);
      score = Math.max(score, 0.56);
    }
  }

  return { width, height, score, flags, hasCameraExif: hasExifHeader && hasRealCameraMaker };
}

async function runSightengineGenai(env, fileObj, ctx = null, timeoutMs = 3500) {
  if (!env.SIGHTENGINE_API_USER || !env.SIGHTENGINE_API_SECRET) return null;
  const t0 = Date.now();
  const ac = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), timeoutMs) : null;
  try {
    const fd = new FormData();
    fd.append("models", "genai");
    fd.append("api_user", env.SIGHTENGINE_API_USER);
    fd.append("api_secret", env.SIGHTENGINE_API_SECRET);
    fd.append("media", fileObj);
    const res = await fetch("https://api.sightengine.com/1.0/check.json", {
      method: "POST",
      body: fd,
      ...(ac ? { signal: ac.signal } : {}),
    });
    const d = await res.json().catch(() => ({}));
    const latency = Date.now() - t0;
    const logTelemetry = env.DB.prepare(
      "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,?,?)"
    ).bind(uid(), "POST", "/sightengine/genai", res.ok ? 200 : res.status, latency, "sightengine", res.ok ? "" : String(d?.error?.message || res.status)).run().catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(logTelemetry);
    else await logTelemetry;
    if (!res.ok || d.status !== "success") return null;
    const aiProb = Number(d?.type?.ai_generated ?? 0);
    return Number.isFinite(aiProb) ? Math.max(0, Math.min(1, aiProb)) : null;
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function sendAiStrikeWarning(c, businessId, ownerId, flagsText, strikeCount) {
  if (!ownerId) return;
  const warningBody =
    `Authenticity Notice (Strike #${strikeCount}): An uploaded salon/service photo was flagged and removed as AI-generated (${flagsText || "AI image detected"}). ` +
    `TREND strictly requires real photos of your actual salon and work to keep customer trust high. ` +
    (strikeCount >= 3
      ? "Repeated AI uploads have flagged your salon for moderation review. Please reply here if you believe this was a mistake."
      : "Please upload authentic photos taken of your real work. Reply here if you need help.");
  try {
    await c.run(
      "INSERT INTO messages(id,sender_id,recipient_id,body,media_url,is_read) VALUES(?,?,?,?,NULL,0)",
      uid(), SUPPORT_SENDER_ID, ownerId, warningBody
    );
    await c.run(
      "INSERT INTO notifications(id,user_id,type,title,body,delivery) VALUES(?,?,?,?,?,'in_app')",
      uid(), ownerId, "ai_media_warning", "Real Salon Photos Required", warningBody
    );
  } catch { /* non-fatal */ }
}

async function isAiAgentEnabled(db) {
  try {
    const row = await db.prepare("SELECT value FROM platform_settings WHERE key='ai_agent_enabled'").first();
    if (!row) return true;
    return row.value === "1" || row.value === "true";
  } catch {
    return true;
  }
}

async function runCloudflareVisionAgent(env, bytes) {
  if (!env.AI || !bytes || bytes.length === 0) return null;
  const t0 = Date.now();
  const prompt =
    "You are TREND's salon photo authenticity reviewer. Inspect this beauty/salon image carefully. " +
    "Decide if it is clearly a genuine real-world photo taken in a real salon or on a real phone camera, OR if it looks AI-generated or you are unsure. " +
    "Look for real lighting, authentic hair strands, natural skin pores/imperfections, and real background objects vs AI artifacts (waxy/plastic skin, CGI gloss, warped fingers/combs/ears, gibberish text). " +
    "Reply ONLY with valid JSON: {\"decision\":\"approve\" or \"flag\",\"confidence\":0-100,\"reason\":\"short 1-sentence visual reason\"}. " +
    "Only use \"approve\" if you are >=70% confident it is a genuine real photo; otherwise use \"flag\" so a human moderator reviews it.";
  try {
    const imageArray = Array.from(bytes);
    let rawText = "";
    try {
      const out = await env.AI.run("@cf/meta/llama-3.2-11b-vision-instruct", {
        prompt,
        image: imageArray,
        max_tokens: 160,
      });
      rawText = String(out?.response || out?.description || "");
    } catch {
      const out = await env.AI.run("@cf/llava-hf/llava-1.5-7b-hf", {
        prompt,
        image: imageArray,
        max_tokens: 160,
      });
      rawText = String(out?.description || out?.response || "");
    }

    const latency = Date.now() - t0;
    try {
      await env.DB.prepare(
        "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,?,?)"
      ).bind(uid(), "POST", "/workers-ai/vision-agent", rawText ? 200 : 502, latency, "workers_ai", rawText ? "" : "empty_response").run();
    } catch { /* non-fatal */ }

    const jsonMatch = rawText.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]);
      const decision = String(parsed.decision || "").toLowerCase() === "approve" ? "approve" : "flag";
      const confidence = Math.max(0, Math.min(100, Math.round(Number(parsed.confidence || 0))));
      const reason = String(parsed.reason || "").trim().slice(0, 220);
      return { decision, confidence, reason };
    }
    const lower = rawText.toLowerCase();
    if (lower.includes("approve") && !lower.includes("flag") && !lower.includes("ai-generated")) {
      return { decision: "approve", confidence: 72, reason: rawText.trim().slice(0, 180) || "Appears genuine" };
    }
    return { decision: "flag", confidence: 55, reason: rawText.trim().slice(0, 180) || "Needs human inspection" };
  } catch (err) {
    try {
      await env.DB.prepare(
        "INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,?,?)"
      ).bind(uid(), "POST", "/workers-ai/vision-agent", 502, Date.now() - t0, "workers_ai", String(err?.message || "agent_error").slice(0, 160)).run();
    } catch { /* non-fatal */ }
    return null;
  }
}

async function getQuarantinedMediaUrls(c) {
  const rows = await c.all("SELECT url FROM media_uploads WHERE status IN ('pending_review','rejected') AND url!='' LIMIT 500");
  return new Set(rows.map((r) => r.url));
}

r("POST", "/api/uploads", "any", "Upload an image or media file (multipart field: file, optional context) to Cloudinary with 2-layer AI authenticity check.", null, async (c) => {
  cldReady(c.env);
  const form = await c.req.formData().catch(() => bad("Expected multipart/form-data", 400));
  const f = form.get("file"); if (!f || !f.size) bad("Attach a file in the 'file' field");
  if (f.size > 10e6) bad("File too large (10 MB max)", 413);
  if (f.type && !/^(image|video)\//i.test(f.type)) bad("Only image or video uploads are allowed", 400);

  const rawContext = String(form.get("context") || c.q.get("context") || "").trim().toLowerCase();
  const skipContexts = new Set(["logo", "avatar", "chat", "receipt", "payment", "report", "support", "admin"]);
  const scanContexts = new Set(["salon_photo", "service_photo", "portfolio_photo", "showcase"]);
  const isImage = !f.type || /^image\//i.test(f.type);
  const isProviderRole = c.user.role === "business" || c.user.role === "staff";
  const shouldScanAi =
    isImage &&
    c.user.role !== "admin" &&
    !skipContexts.has(rawContext) &&
    (scanContexts.has(rawContext) || isProviderRole);

  const effectiveContext = rawContext || (isProviderRole ? "showcase" : "general");

  let sha256 = "";
  let scannedBuf = null;
  let width = 0;
  let height = 0;
  let aiScore = 0;
  let flags = [];
  let engine = "none";
  let moderationStatus = "approved";
  let verdict = "approved";
  let agentDecision = "";
  let agentConfidence = 0;
  let agentReason = "";
  let uploaderBizId = null;

  await enforceRate(c, "upload_user", c.user.sub, 30, 15 * 60 * 1000);
  const imgCheck = await validateImageFile(f);
  if (!imgCheck.ok) bad(imgCheck.reason, 400);

  // Prepare Cloudinary upload helper so it runs IN PARALLEL with AI scanning & D1 checks
  const uploadToCloudinary = async (payloadBlob) => {
    const ts = Math.floor(Date.now() / 1000), folder = "trend", fd = new FormData();
    fd.append("file", payloadBlob, f.name || "upload.jpg");
    fd.append("api_key", c.env.CLOUDINARY_API_KEY);
    fd.append("timestamp", ts);
    fd.append("folder", folder);
    fd.append("signature", await cldSign(c.env, { folder, timestamp: ts }));
    const res = await fetch("https://api.cloudinary.com/v1_1/" + c.env.CLOUDINARY_CLOUD_NAME + "/image/upload", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) bad("Upload failed", 502);
    return data;
  };

  let d;
  if (shouldScanAi) {
    const buf = new Uint8Array(await f.arrayBuffer());
    scannedBuf = buf;

    // Layer 1: Synchronous byte-level C2PA / EXIF / Metadata / Resolution Forensics (<2ms)
    const foren = analyzeImageForensics(buf, f.name || "");
    width = foren.width;
    height = foren.height;
    aiScore = foren.score;
    flags = [...foren.flags];
    engine = "forensics";

    const cldBlob = new Blob([buf], { type: f.type || "image/jpeg" });
    const shouldRunSightengine = aiScore < 0.8 && Boolean(c.env.SIGHTENGINE_API_USER && c.env.SIGHTENGINE_API_SECRET);

    // Run Cloudinary upload, Sightengine AI vision, SHA-256 hash blocklist, and business lookup IN PARALLEL
    const bizLookupPromise = (async () => {
      try {
        if (c.user.role === "business") {
          const bzRow = await c.one("SELECT id FROM businesses WHERE owner_id=?", c.user.sub);
          return bzRow?.id || null;
        }
        if (c.user.role === "staff") {
          const stRow = await c.one("SELECT business_id FROM staff WHERE id=?", c.user.sub);
          return stRow?.business_id || null;
        }
      } catch { /* non-fatal */ }
      return null;
    })();

    const hashCheckPromise = (async () => {
      const hex = await computeSha256Hex(buf);
      const banned = await c.one("SELECT sha256, reason FROM blocked_media_hashes WHERE sha256=?", hex).catch(() => null);
      return { hex, banned };
    })();

    const sightenginePromise = shouldRunSightengine
      ? runSightengineGenai(c.env, new Blob([buf], { type: f.type || "image/jpeg" }), c.ctx, 3500)
      : Promise.resolve(null);

    const [cldData, resolvedBizId, hashRes, seScore] = await Promise.all([
      uploadToCloudinary(cldBlob),
      bizLookupPromise,
      hashCheckPromise,
      sightenginePromise,
    ]);

    d = cldData;
    uploaderBizId = resolvedBizId;
    sha256 = hashRes.hex;

    if (hashRes.banned) {
      aiScore = 1.0;
      flags = [`Previously rejected AI image hash (${hashRes.banned.reason || "Flagged"})`];
      engine = "hash_blocklist";
    } else if (seScore !== null) {
      engine = "forensics+sightengine";
      if (seScore >= 0.45) {
        flags.push(`Sightengine AI vision score: ${Math.round(seScore * 100)}%`);
      }
      aiScore = Math.max(aiScore, seScore);
    }

    // Non-Blocking Tiered Flow (NEVER prevents salon owners from uploading their other photos; Agent NEVER auto-deletes):
    // 1. High AI risk (>= 80% / C2PA / banned hash): quarantined immediately & sent straight to Admin Moderation
    // 2. Borderline (45%-79%): quarantined while Layer 3 Vision Agent runs in background (waitUntil) to auto-approve genuine photos without adding upload latency
    // 3. Clean real photo (< 45%): approved immediately
    const mediaRowId = uid();
    let runAgentInBackground = false;

    if (aiScore >= 0.8) {
      moderationStatus = "pending_review";
      verdict = "flagged_ai";
      agentDecision = "flag";
      agentConfidence = Math.round(aiScore * 100);
      agentReason = "High-confidence AI signal — held for human moderator inspection (not auto-deleted).";
    } else if (aiScore >= 0.45) {
      moderationStatus = "pending_review";
      verdict = "flagged_unsure";
      agentDecision = "flag";
      agentReason = "Queued for AI Review Agent check.";
      runAgentInBackground = Boolean(c.env.AI);
    }

    const insertMediaPromise = c.run(
      "INSERT INTO media_uploads(id,uploader_id,business_id,context,url,public_id,sha256,width,height,ai_score,verdict,flags,engine,status,agent_decision,agent_confidence,agent_reason) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      mediaRowId, c.user.sub, uploaderBizId, effectiveContext, d.secure_url, d.public_id || "", sha256, width || d.width || 0, height || d.height || 0, Math.round(aiScore * 1000) / 1000, verdict, JSON.stringify(flags), engine, moderationStatus, agentDecision, agentConfidence, agentReason
    ).catch(() => {});

    if (moderationStatus === "pending_review") {
      await insertMediaPromise;
      if (runAgentInBackground) {
        c.ctx.waitUntil(
          (async () => {
            try {
              const agentOn = await isAiAgentEnabled(c.env.DB);
              if (!agentOn) return;
              const agentRes = await runCloudflareVisionAgent(c.env, buf);
              if (!agentRes) {
                await c.env.DB.prepare(
                  "UPDATE media_uploads SET agent_decision='flag', agent_reason='Agent unavailable — sent to human moderation queue.' WHERE id=?"
                ).bind(mediaRowId).run();
                return;
              }
              const nextStatus = agentRes.decision === "approve" && agentRes.confidence >= 70 ? "agent_approved" : "pending_review";
              const nextVerdict = nextStatus === "agent_approved" ? "agent_approved" : "flagged_unsure";
              await c.env.DB.prepare(
                "UPDATE media_uploads SET status=?, verdict=?, engine=?, agent_decision=?, agent_confidence=?, agent_reason=? WHERE id=?"
              ).bind(nextStatus, nextVerdict, engine + "+agent", agentRes.decision, agentRes.confidence, agentRes.reason, mediaRowId).run();
            } catch { /* non-fatal */ }
          })()
        );
      }
    } else {
      // Clean photo: persist audit row in background so response returns instantly
      c.ctx.waitUntil(insertMediaPromise);
    }
  } else {
    d = await uploadToCloudinary(f);
  }

  const isFlagged = moderationStatus === "pending_review";
  return S(
    {
      url: d.secure_url,
      public_id: d.public_id,
      type: d.resource_type,
      flagged: isFlagged,
      moderation_status: moderationStatus,
      ai_score: Math.round(aiScore * 100),
      ...(isFlagged
        ? {
            notice:
              "One image has been flagged because it looks AI-generated. Our moderation team will inspect it in less than a minute — you can continue uploading your other photos.",
          }
        : {}),
    },
    201
  );
}, { file: true });

// 2. Client platform
r("GET", "/api/categories", "-", "List service categories", null, (c) => c.all("SELECT * FROM categories ORDER BY name"));
r("GET", "/api/businesses", "-", "List all active non-suspended salons/businesses (even before adding services). Query: q, city, category", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  let sql =
    "SELECT b.*,(SELECT COUNT(*) FROM services s WHERE s.business_id=b.id AND s.active=1) services_count,(SELECT MIN(s.price) FROM services s WHERE s.business_id=b.id AND s.active=1 AND COALESCE(s.kind,'service')!='package') min_price,(SELECT ROUND(AVG(r.rating),1) FROM reviews r JOIN services s ON s.id=r.service_id WHERE s.business_id=b.id) rating,(SELECT COUNT(*) FROM reviews r JOIN services s ON s.id=r.service_id WHERE s.business_id=b.id) reviews_count FROM businesses b WHERE COALESCE(b.suspended,0)=0";
  const a = [];
  if (c.q.get("q")) {
    const like = "%" + c.q.get("q") + "%";
    sql += " AND (b.name LIKE ? OR b.address LIKE ? OR b.city LIKE ? OR b.category LIKE ?)";
    a.push(like, like, like, like);
  }
  if (c.q.get("city")) {
    sql += " AND b.city LIKE ?";
    a.push("%" + c.q.get("city") + "%");
  }
  if (c.q.get("category")) {
    sql += " AND b.category LIKE ?";
    a.push("%" + c.q.get("category") + "%");
  }
  const quarantined = await getQuarantinedMediaUrls(c);
  const cleanUrls = (arr) => arr.filter((u) => !quarantined.has(u));
  const rows = await c.all(sql + " ORDER BY b.created_at DESC LIMIT 100", ...a);
  return rows.map((b) => ({
    ...b,
    lat: b.lat != null ? Number(b.lat) : null,
    lng: b.lng != null ? Number(b.lng) : null,
    is_open: b.is_open !== 0,
    verified_badge: Boolean(b.verified_badge),
    hours: pj(b.hours, {}),
    amenities: pj(b.amenities, []),
    photos: cleanUrls(pj(b.photos, [])),
    services_count: Number(b.services_count || 0),
    min_price: b.min_price != null ? Number(b.min_price) : 0,
    rating: b.rating != null ? Number(b.rating) : 0,
    reviews_count: Number(b.reviews_count || 0),
  }));
});
r("GET", "/api/services", "-", "List services. Query: category, business_id, q", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  let sql = "SELECT s.*,b.owner_id,b.name business_name,b.description business_description,b.address business_address,b.city business_city,b.lat business_lat,b.lng business_lng,b.phone business_phone,b.logo business_logo,b.photos business_photos,b.amenities business_amenities,b.gender business_gender,b.hours business_hours,b.is_open business_is_open,b.verified_badge business_verified,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE service_id=s.id) rating,(SELECT COUNT(*) FROM reviews WHERE service_id=s.id) reviews_count FROM services s JOIN businesses b ON b.id=s.business_id WHERE s.active=1 AND COALESCE(b.suspended,0)=0"; const a = [];
  for (const [k, col] of [["category", "s.category"], ["business_id", "s.business_id"]]) if (c.q.get(k)) { sql += " AND " + col + "=?"; a.push(c.q.get(k)); }
  if (c.q.get("q")) { sql += " AND (s.name LIKE ? OR b.name LIKE ? OR s.category LIKE ?)"; a.push("%" + c.q.get("q") + "%", "%" + c.q.get("q") + "%", "%" + c.q.get("q") + "%"); }
  const quarantined = await getQuarantinedMediaUrls(c);
  const cleanUrls = (arr) => arr.filter((u) => !quarantined.has(u));
  return (await c.all(sql + " ORDER BY s.created_at DESC LIMIT 100", ...a)).map((s) => ({
    ...s,
    business_lat: s.business_lat != null ? Number(s.business_lat) : null,
    business_lng: s.business_lng != null ? Number(s.business_lng) : null,
    business_is_open: s.business_is_open !== 0,
    business_verified: Boolean(s.business_verified),
    business_hours: pj(s.business_hours, {}),
    reviews_count: Number(s.reviews_count || 0),
    images: cleanUrls(pj(s.images, [])),
    business_photos: cleanUrls(pj(s.business_photos, [])),
  }));
});
r("GET", "/api/services/:id", "-", "Service details with price, images, description, specs, packages, gallery and add-ons", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const s = await c.one("SELECT s.*,b.owner_id,b.name business_name,b.description business_description,b.address,b.city,b.address business_address,b.city business_city,b.lat business_lat,b.lng business_lng,b.phone business_phone,b.logo business_logo,b.photos business_photos,b.amenities business_amenities,b.gender business_gender,b.hours business_hours,b.is_open business_is_open,b.verified_badge business_verified,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE service_id=s.id) rating,(SELECT COUNT(*) FROM reviews WHERE service_id=s.id) reviews_count FROM services s JOIN businesses b ON b.id=s.business_id WHERE s.id=? AND s.active=1", c.params.id);
  if (!s) bad("Service not found", 404);
  const quarantined = await getQuarantinedMediaUrls(c);
  const cleanUrls = (arr) => arr.filter((u) => !quarantined.has(u));
  const [addons, rawPackages, staffRows, portfolioRows] = await Promise.all([
    c.all("SELECT * FROM addons WHERE service_id=?", s.id),
    c.all("SELECT * FROM services WHERE business_id=? AND active=1 AND LOWER(COALESCE(kind,'service'))='package' ORDER BY created_at DESC", s.business_id),
    c.all("SELECT st.id,st.name,st.title,st.image,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE staff_id=st.id) rating,(SELECT COUNT(*) FROM reviews WHERE staff_id=st.id) reviews_count FROM staff st WHERE st.business_id=? AND st.active=1", s.business_id),
    c.all("SELECT p.id,p.url,p.created_at,st.name staff_name FROM portfolio p JOIN staff st ON st.id=p.staff_id WHERE st.business_id=? AND p.approved=1 ORDER BY p.created_at DESC LIMIT 24", s.business_id),
  ]);
  const businessPhotos = cleanUrls(pj(s.business_photos, []));
  const serviceImages = cleanUrls(pj(s.images, []));
  const portfolioUrls = cleanUrls(portfolioRows.map((p) => p.url).filter(Boolean));
  const packages = rawPackages.map((pk) => ({
    ...pk,
    images: cleanUrls(pj(pk.images, [])),
  }));
  return {
    ...s,
    business_is_open: s.business_is_open !== 0,
    business_verified: Boolean(s.business_verified),
    business_hours: pj(s.business_hours, {}),
    reviews_count: Number(s.reviews_count || 0),
    images: serviceImages,
    business_photos: businessPhotos,
    addons,
    packages,
    staff: staffRows.map((st) => ({ ...st, reviews_count: Number(st.reviews_count || 0) })),
    gallery: Array.from(new Set([...portfolioUrls, ...businessPhotos])),
  };
});
r("GET", "/api/businesses/:id", "-", "Public salon profile with services, packages, staff, gallery and reviews", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = await c.one("SELECT b.*,u.name owner_name,u.image owner_image FROM businesses b LEFT JOIN users u ON u.id=b.owner_id WHERE b.id=?", c.params.id);
  if (!b) bad("Salon not found", 404);
  const quarantined = await getQuarantinedMediaUrls(c);
  const cleanUrls = (arr) => arr.filter((u) => !quarantined.has(u));
  const [svcRows, staffRows, portfolioRows, reviewRows] = await Promise.all([
    c.all("SELECT s.*,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE service_id=s.id) rating,(SELECT COUNT(*) FROM reviews WHERE service_id=s.id) reviews_count FROM services s WHERE s.business_id=? AND s.active=1 ORDER BY s.created_at DESC", b.id),
    c.all("SELECT st.id,st.name,st.title,st.image,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE staff_id=st.id) rating,(SELECT COUNT(*) FROM reviews WHERE staff_id=st.id) reviews_count FROM staff st WHERE st.business_id=? AND st.active=1", b.id),
    c.all("SELECT p.id,p.url,p.created_at,st.name staff_name FROM portfolio p JOIN staff st ON st.id=p.staff_id WHERE st.business_id=? AND p.approved=1 ORDER BY p.created_at DESC LIMIT 30", b.id),
    c.all("SELECT r.id,r.service_id,r.rating,r.comment,r.reply,r.reply_at,r.created_at,u.name client,u.image client_image,s.name service_name FROM reviews r JOIN services s ON s.id=r.service_id JOIN users u ON u.id=r.client_id WHERE s.business_id=? ORDER BY r.created_at DESC LIMIT 50", b.id),
  ]);
  const services = svcRows.map((s) => ({
    ...s,
    reviews_count: Number(s.reviews_count || 0),
    images: cleanUrls(pj(s.images, [])),
  }));
  const businessPhotos = cleanUrls(pj(b.photos, []));
  const portfolioUrls = cleanUrls(portfolioRows.map((p) => p.url).filter(Boolean));
  const avgRating = reviewRows.length
    ? Math.round((reviewRows.reduce((sum, x) => sum + Number(x.rating || 0), 0) / reviewRows.length) * 10) / 10
    : null;
  return {
    ...b,
    is_open: b.is_open !== 0,
    verified_badge: Boolean(b.verified_badge),
    hours: pj(b.hours, {}),
    photos: businessPhotos,
    amenities: String(b.amenities || "").split(",").map((x) => x.trim()).filter(Boolean),
    services,
    packages: services.filter((s) => String(s.kind || "").toLowerCase() === "package"),
    staff: staffRows.map((st) => ({ ...st, reviews_count: Number(st.reviews_count || 0) })),
    gallery: Array.from(new Set([...businessPhotos, ...portfolioUrls, ...services.flatMap((s) => s.images)])),
    reviews: reviewRows,
    average_rating: avgRating,
    reviews_count: reviewRows.length,
  };
});
r("GET", "/api/services/:id/reviews", "-", "List reviews and the average rating for a service", null, async (c) => {
  const reviews = await c.all("SELECT r.id,r.rating,r.comment,r.reply,r.reply_at,r.created_at,u.name client,u.image client_image FROM reviews r JOIN users u ON u.id=r.client_id WHERE service_id=? ORDER BY r.created_at DESC", c.params.id);
  const avg = reviews.length ? Math.round((reviews.reduce((sum, x) => sum + Number(x.rating || 0), 0) / reviews.length) * 10) / 10 : null;
  return { average_rating: avg, count: reviews.length, reviews };
});
r("POST", "/api/services/:id/reviews", "client", "Review a completed booking (1 to 5 stars)", { booking_id: "BOOKING_ID", rating: 5, comment: "Loved it" }, async (c) => {
  need(c.body, "booking_id", "rating");
  const rating = Number(c.body.rating);
  if (!Number.isFinite(rating) || rating < 1 || rating > 5) bad("rating must be 1 to 5");
  const b = await c.one("SELECT * FROM bookings WHERE id=? AND client_id=? AND service_id=? AND status='completed'", c.body.booking_id, c.user.sub, c.params.id);
  if (!b) bad("Only completed bookings you made can be reviewed", 403);
  if (await c.one("SELECT id FROM reviews WHERE booking_id=?", b.id)) bad("Booking already reviewed", 409);
  await c.run("INSERT INTO reviews(id,service_id,booking_id,client_id,staff_id,rating,comment) VALUES(?,?,?,?,?,?,?)", uid(), b.service_id, b.id, c.user.sub, b.staff_id, Math.round(rating), c.body.comment || ""); return S({ reviewed: true }, 201);
});
r("GET", "/api/wishlist", "client", "List my wishlist", null, async (c) => {
  const rows = await c.all("SELECT s.*,b.name business_name,b.address FROM wishlist w JOIN services s ON s.id=w.service_id JOIN businesses b ON b.id=s.business_id WHERE w.client_id=?", c.user.sub);
  return rows.map((s) => ({ ...s, images: pj(s.images, []) }));
});
r("POST", "/api/wishlist", "client", "Add a service to my wishlist", { service_id: "SERVICE_ID" }, async (c) => { need(c.body, "service_id"); await c.run("INSERT OR IGNORE INTO wishlist VALUES(?,?)", c.user.sub, c.body.service_id); return S({ added: true }, 201); });
r("DELETE", "/api/wishlist/:service_id", "client", "Remove a service from my wishlist", null, async (c) => { await c.run("DELETE FROM wishlist WHERE client_id=? AND service_id=?", c.user.sub, c.params.service_id); return { removed: true }; });

// Booking
r("GET", "/api/services/:id/specialists", "-", "List staff who can perform a service", null, async (c) => {
  const s = await c.one("SELECT business_id FROM services WHERE id=?", c.params.id);
  if (!s) bad("Service not found", 404);
  const staffRows = await c.all("SELECT s.id,s.name,s.title,s.image,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE staff_id=s.id) rating,(SELECT COUNT(*) FROM reviews WHERE staff_id=s.id) reviews_count FROM staff s WHERE business_id=? AND active=1", s.business_id);
  if (staffRows && staffRows.length > 0) return staffRows;
  // When business owner has no staff ("I don't have staff"), show the Business Owner on Select Specialist
  const owner = await c.one(
    "SELECT u.id,u.name,u.image,b.name business_name,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE service_id=?) rating,(SELECT COUNT(*) FROM reviews WHERE service_id=?) reviews_count FROM businesses b JOIN users u ON u.id=b.owner_id WHERE b.id=?",
    c.params.id, c.params.id, s.business_id
  );
  if (!owner) return [];
  return [{
    id: `owner_${owner.id}`,
    name: owner.name || owner.business_name || "Business Owner",
    title: "Business Owner",
    image: owner.image || "",
    rating: owner.rating,
    reviews_count: Number(owner.reviews_count || 0),
  }];
});
r("GET", "/api/availability", "-", "Open time slots. Query: service_id, date (YYYY-MM-DD), staff_id (optional), addons (comma ids, optional)", null, async (c) => {
  const s = await c.one("SELECT * FROM services WHERE id=? AND active=1", c.q.get("service_id")); if (!s) bad("service_id invalid", 404); if (!c.q.get("date")) bad("date required");
  let dur = s.duration; for (const id of (c.q.get("addons") || "").split(",").filter(Boolean)) dur += (await c.one("SELECT duration FROM addons WHERE id=? AND service_id=?", id, s.id))?.duration || 0;
  return { date: c.q.get("date"), duration: dur, slots: await slots(c, s, c.q.get("date"), dur, c.q.get("staff_id")) };
});
r("POST", "/api/bookings", "client", "Create a booking. Starts as 'pending' until the business accepts.", { service_id: "SERVICE_ID", date: "2026-12-05", start: "10:00", staff_id: "", addons: [], appointment_type: "in_shop", notes: "" }, async (c) => {
  const b = c.body; need(b, "service_id", "date", "start");
  if (!/^\d{2}:\d{2}$/.test(String(b.start))) bad("Invalid start time format (HH:MM)");
  // Enforce max 90 days upfront booking limit
  const bookingDateMs = Date.parse(`${b.date}T00:00:00Z`);
  if (Number.isFinite(bookingDateMs)) {
    const todayStartMs = Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate());
    const diffDays = Math.floor((bookingDateMs - todayStartMs) / 86400000);
    if (diffDays > 90) bad("Appointments can only be booked up to 90 days in advance", 400);
  }
  const s = await c.one("SELECT * FROM services WHERE id=? AND active=1", b.service_id) || bad("Service not found", 404);
  let dur = s.duration, price = s.price; const add = [];
  for (const id of b.addons || []) { const a = await c.one("SELECT * FROM addons WHERE id=? AND service_id=?", id, s.id); if (a) { dur += a.duration; price += a.price; add.push(a.id); } }
  const requestedStaff = b.staff_id || null;
  const hit = (await slots(c, s, b.date, dur, requestedStaff)).find((x) => x.start === b.start) || bad("That time is no longer available", 409);
  const id = uid(), staff = requestedStaff || hit.staff_ids[0] || null;
  const endTime = hm(mins(b.start) + dur);
  const ins = await c.run(
    `INSERT INTO bookings(id,client_id,business_id,staff_id,service_id,addons,appointment_type,date,start_time,end_time,price,notes)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?
     WHERE NOT EXISTS (
       SELECT 1 FROM bookings
       WHERE ((? IS NOT NULL AND staff_id=?) OR (? IS NULL AND business_id=? AND staff_id IS NULL))
         AND date=?
         AND status IN ('pending','upcoming','awaiting_arrival','in_progress')
         AND start_time < ? AND end_time > ?
     )`,
    id, c.user.sub, s.business_id, staff, s.id, JSON.stringify(add), b.appointment_type || "in_shop", b.date, b.start, endTime, price, b.notes || "",
    staff, staff, staff, s.business_id, b.date, endTime, b.start
  );
  if (!ins?.meta || ins.meta.changes !== 1) bad("That time is no longer available", 409);
  const [bz, cu] = await Promise.all([
    c.one("SELECT owner_id,name,address,city FROM businesses WHERE id=?", s.business_id),
    c.one("SELECT name FROM users WHERE id=?", c.user.sub),
  ]);
  const bizName = bz?.name || "TREND Salon";
  const bizAddr = [bz?.address, bz?.city].filter(Boolean).join(", ");
  const priceStr = "₦" + Math.round(Number(price || 0)).toLocaleString();
  const baseRows = [
    { label: "Service", value: s.name },
    { label: "Salon", value: bizName },
    ...(bizAddr ? [{ label: "Location", value: bizAddr }] : []),
    ...(cu?.name ? [{ label: "Customer", value: cu.name }] : []),
    { label: "Date & Time", value: `${b.date} at ${b.start}` },
    { label: "Total", value: priceStr },
  ];
  // 1. Send confirmation to Customer immediately
  c.ctx.waitUntil(
    notify(
      c,
      c.user.sub,
      "booking_requested",
      "Booking Request Received",
      `Your request for ${s.name} at ${bizName} on ${b.date} at ${b.start} (${priceStr}) has been sent. We'll notify you as soon as the salon confirms.`,
      renderTrendEmailHtml({
        title: "Booking Request Sent",
        badge: "Pending Confirmation",
        intro: `Thanks for booking with TREND! Your appointment request has been sent to ${bizName} and is awaiting confirmation.`,
        rows: baseRows,
        ctaLabel: "Track My Booking",
        ctaUrl: "https://trend.org.ng/bookings",
      })
    )
  );
  // 2. Alert Business Owner
  if (bz?.owner_id) {
    c.ctx.waitUntil(
      notify(
        c,
        bz.owner_id,
        "new_booking",
        "New Booking Request",
        `${cu?.name || "A client"} booked ${s.name} on ${b.date} at ${b.start} (${priceStr}). Open TREND Partner to accept.`,
        renderTrendEmailHtml({
          title: "You Have a New Booking Request",
          badge: "Action Needed",
          intro: `${cu?.name || "A customer"} just requested an appointment at ${bizName}. Please review and accept promptly.`,
          rows: baseRows,
          ctaLabel: "Review & Accept Booking",
          ctaUrl: "https://trend.org.ng/partner/appointments",
        })
      )
    );
  }
  // 3. Alert Assigned Staff
  if (staff) {
    c.ctx.waitUntil(
      notify(
        c,
        staff,
        "new_booking",
        "New Booking Assigned",
        `${s.name} for ${cu?.name || "a client"} on ${b.date} at ${b.start}.`,
        renderTrendEmailHtml({
          title: "New Appointment Assigned",
          badge: "Schedule Update",
          intro: `You have been assigned a new ${s.name} appointment at ${bizName}.`,
          rows: baseRows,
          ctaLabel: "Open Staff Schedule",
          ctaUrl: "https://trend.org.ng/partner/staff-appointments",
        })
      )
    );
  }
  return S({ id, status: "pending", price, end_time: hm(mins(b.start) + dur), staff_id: staff }, 201);
});
r("GET", "/api/bookings", "client,business,staff", "My bookings (role-aware). Query: status, from, to, q", null, async (c) => {
  const u = c.user; let sql = "SELECT bk.*,s.name service_name,s.duration,s.images service_images,bz.owner_id,bz.name business_name,bz.logo business_logo,bz.address business_address,ou.name owner_name,ou.image owner_image,cu.name client_name,cu.image client_image,cu.gender client_gender,COALESCE(NULLIF(TRIM(st.name),''), ou.name) staff_name,COALESCE(NULLIF(TRIM(st.title),''), 'Business Owner') staff_title,COALESCE(NULLIF(TRIM(st.image),''), NULLIF(TRIM(ou.image),''), bz.logo) staff_image,(SELECT COUNT(*) FROM bookings b2 WHERE b2.client_id=bk.client_id AND b2.business_id=bk.business_id) client_visits FROM bookings bk JOIN services s ON s.id=bk.service_id JOIN businesses bz ON bz.id=bk.business_id LEFT JOIN users ou ON ou.id=bz.owner_id JOIN users cu ON cu.id=bk.client_id LEFT JOIN staff st ON st.id=bk.staff_id WHERE "; const a = [];
  if (u.role === "client") { sql += "bk.client_id=?"; a.push(u.sub); } else if (u.role === "staff") { sql += "bk.staff_id=?"; a.push(u.sub); } else { sql += "bk.business_id=?"; a.push((await biz(c)).id); }
  const st = c.q.get("status"); if (st) { sql += " AND bk.status=?"; a.push(st); }
  if (c.q.get("from")) { sql += " AND bk.date>=?"; a.push(c.q.get("from")); } if (c.q.get("to")) { sql += " AND bk.date<=?"; a.push(c.q.get("to")); }
  if (c.q.get("q")) { sql += " AND (s.name LIKE ? OR cu.name LIKE ?)"; a.push("%" + c.q.get("q") + "%", "%" + c.q.get("q") + "%"); }
  const rows = await c.all(sql + " ORDER BY bk.date DESC,bk.start_time DESC LIMIT 200", ...a);
  const serverNow = Date.now();
  return Promise.all(rows.map(async (row) => {
    const parsedReq = pj(row.reschedule_request, null);
    const rescheduleRemainingSeconds =
      parsedReq && Number(parsedReq.expires_at) > serverNow
        ? Math.max(0, Math.floor((Number(parsedReq.expires_at) - serverNow) / 1000))
        : 0;
    return {
      ...row,
      addons: await resolveBookingAddons(c, row.addons),
      client_note: cleanBookingNote(row.notes),
      client_visits: Number(row.client_visits || 1),
      service_image: pj(row.service_images, [])[0] || null,
      server_now: serverNow,
      reschedule_remaining_seconds: rescheduleRemainingSeconds,
    };
  }));
});
r("GET", "/api/bookings/:id", "client,business,staff", "Booking details", null, async (c) => {
  return loadBooking(c, c.params.id);
});
r("POST", "/api/bookings/:id/cancel", "client,business,staff", "Cancel a booking", { reason: "Change of plans" }, async (c) => {
  const b = await loadBooking(c, c.params.id);
  if (b.status === "in_progress") bad("An appointment that is already in progress cannot be cancelled", 409);
  const actor = c.user.role === "client" ? "client" : "business";
  return setStatus(c, b, "cancelled", { notes: (b.notes || "") + ` [cancelled_by:${actor}] [cancelled: ${c.body.reason || "n/a"}]` });
});
r("POST", "/api/bookings/:id/reschedule", "client,business", "Move a booking to a new date and time", { date: "2026-12-06", start: "11:00" }, async (c) => {
  const b = await loadBooking(c, c.params.id); need(c.body, "date", "start"); if (!["pending", "upcoming"].includes(b.status)) bad("Only pending or upcoming bookings can be rescheduled", 409);
  if (!/^\d{2}:\d{2}$/.test(String(c.body.start))) bad("Invalid start time format (HH:MM)");
  const s = await c.one("SELECT * FROM services WHERE id=?", b.service_id), dur = Math.max(15, mins(b.end_time) - mins(b.start_time));
  if (!(await slots(c, s, c.body.date, dur, b.staff_id || null, b.id)).some((x) => x.start === c.body.start)) bad("That time is not available", 409);
  const nextStatus = c.user.role === "business" ? b.status : "pending";
  const nextEnd = hm(mins(c.body.start) + dur);
  const upd = await c.run(
    `UPDATE bookings
     SET date=?, start_time=?, end_time=?, status=?, reminder_sent=0, updated_at=?
     WHERE id=?
       AND status IN ('pending','upcoming')
       AND NOT EXISTS (
         SELECT 1 FROM bookings
         WHERE ((? IS NOT NULL AND staff_id=?) OR (? IS NULL AND business_id=? AND staff_id IS NULL))
           AND date=? AND id!=?
           AND status IN ('pending','upcoming','awaiting_arrival','in_progress')
           AND start_time < ? AND end_time > ?
       )`,
    c.body.date, c.body.start, nextEnd, nextStatus, now(), b.id,
    b.staff_id || null, b.staff_id || null, b.staff_id || null, b.business_id, c.body.date, b.id, nextEnd, c.body.start
  );
  if (!upd?.meta || upd.meta.changes !== 1) bad("That time is not available", 409);
  const reschedRows = [
    { label: "Service", value: b.service_name },
    { label: "Salon", value: b.business_name },
    { label: "New Date & Time", value: `${c.body.date} at ${c.body.start}` },
  ];
  for (const p of [
    { id: b.client_id, isClient: true },
    { id: b.owner_id, isClient: false },
    { id: b.staff_id, isClient: false },
  ].filter((x) => x.id && x.id !== c.user.sub)) {
    const html = renderTrendEmailHtml({
      title: "Appointment Rescheduled",
      badge: "Rescheduled",
      intro: `${b.service_name} at ${b.business_name} has been moved to ${c.body.date} at ${c.body.start}.`,
      rows: reschedRows,
      ctaLabel: p.isClient ? "View Updated Booking" : "Open Partner Schedule",
      ctaUrl: p.isClient ? "https://trend.org.ng/bookings" : "https://trend.org.ng/partner/appointments",
    });
    c.ctx.waitUntil(notify(c, p.id, "rescheduled", "Booking Rescheduled", `${b.service_name} moved to ${c.body.date} at ${c.body.start}.`, html));
  }
  return { rescheduled: true, status: nextStatus };
});
r("POST", "/api/bookings/:id/reschedule-request", "business,staff", "Request a booking reschedule (time, date, or both) with a 3-minute client response window", { date: "2026-12-06", start: "11:00" }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = await loadBooking(c, c.params.id);
  if (!["pending", "upcoming"].includes(b.status)) bad("Only pending or upcoming bookings can be rescheduled", 409);
  const newDate = String(c.body?.date || b.date).trim();
  const newStart = String(c.body?.start || b.start_time).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(newDate)) bad("Invalid date format (YYYY-MM-DD)");
  if (!/^\d{2}:\d{2}$/.test(newStart)) bad("Invalid start time format (HH:MM)");
  const dateChanged = newDate !== b.date;
  const timeChanged = newStart !== b.start_time;
  if (!dateChanged && !timeChanged) bad("Please select a new date or time");
  const pattern = dateChanged && timeChanged ? "both" : dateChanged ? "date" : "time";
  const existingReq = pj(b.reschedule_request, null);
  if (existingReq && Number(existingReq.expires_at) > Date.now()) bad("A reschedule request is already pending", 409);
  const requestedAt = Date.now();
  const expiresAt = requestedAt + 3 * 60 * 1000;
  const reqObj = { date: newDate, start: newStart, pattern, requested_by: c.user.sub, requested_at: requestedAt, expires_at: expiresAt };
  await c.run("UPDATE bookings SET reschedule_request=?, updated_at=? WHERE id=?", JSON.stringify(reqObj), now(), b.id);
  const caption =
    pattern === "both"
      ? `${b.business_name} requested to reschedule your ${b.service_name} appointment to ${newDate} at ${newStart}.`
      : pattern === "date"
        ? `${b.business_name} requested a date change for your ${b.service_name} appointment to ${newDate}.`
        : `${b.business_name} requested a time change for your ${b.service_name} appointment to ${newStart}.`;
  const title = pattern === "both" ? "Reschedule Date & Time Request" : pattern === "date" ? "Reschedule Date Request" : "Reschedule Time Request";
  if (b.client_id) c.ctx.waitUntil(notify(c, b.client_id, "reschedule_requested", title, caption));
  return { requested: true, reschedule_request: reqObj };
});
r("POST", "/api/bookings/:id/reschedule-undo", "business,staff", "Retract a pending reschedule request", {}, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = await loadBooking(c, c.params.id);
  await c.run("UPDATE bookings SET reschedule_request=NULL, updated_at=? WHERE id=?", now(), b.id);
  return { undone: true };
});
r("POST", "/api/bookings/:id/reschedule-respond", "client", "Accept or decline a provider reschedule request", { accept: true }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = await loadBooking(c, c.params.id);
  const reqObj = pj(b.reschedule_request, null);
  if (!reqObj) bad("No pending reschedule request", 404);
  if (Number(reqObj.expires_at) < Date.now()) {
    await c.run("UPDATE bookings SET reschedule_request=NULL, updated_at=? WHERE id=?", now(), b.id);
    bad("Reschedule request has expired", 410);
  }
  const accept = Boolean(c.body?.accept);
  const recipients = [b.owner_id, b.staff_id].filter((id, i, arr) => id && arr.indexOf(id) === i);
  if (accept) {
    const dur = Math.max(15, mins(b.end_time) - mins(b.start_time));
    const nextEnd = hm(mins(reqObj.start) + dur);
    await c.run(
      "UPDATE bookings SET date=?, start_time=?, end_time=?, reschedule_request=NULL, reminder_sent=0, updated_at=? WHERE id=?",
      reqObj.date, reqObj.start, nextEnd, now(), b.id
    );
    for (const rid of recipients) {
      c.ctx.waitUntil(notify(c, rid, "reschedule_accepted", "Reschedule request accepted", `${b.client_name || "Client"} appointment information has been updated.`));
    }
    return { accepted: true, date: reqObj.date, start: reqObj.start };
  }
  await c.run("UPDATE bookings SET reschedule_request=NULL, updated_at=? WHERE id=?", now(), b.id);
  const patternWord = reqObj.pattern === "time" ? "time" : reqObj.pattern === "both" ? "date and time" : "date";
  for (const rid of recipients) {
    c.ctx.waitUntil(notify(c, rid, "reschedule_declined", "Reschedule request declined", `${b.client_name || "Client"} Declined ${b.business_name || "salon"} reschedule appointment ${patternWord}.`));
  }
  return { accepted: false };
});
r("POST", "/api/bookings/:id/send-notice", "client,business,staff", "Send a push notice for a booking", { message: "Hello am on my way" }, async (c) => {
  const b = await loadBooking(c, c.params.id);
  const msg = String(c.body?.message || "").trim().slice(0, 200);
  if (c.user.role === "client") {
    const text = msg || "Hello am on my way";
    const recipients = [b.owner_id, b.staff_id].filter((id, i, arr) => id && arr.indexOf(id) === i);
    for (const rid of recipients) {
      c.ctx.waitUntil(notify(c, rid, "client_notice", `Notice from ${b.client_name || "Client"}`, text));
    }
    return { sent: true, recipients: recipients.length };
  }
  const text = msg || `${b.business_name || "Your salon"} sent you an urgent reminder for your appointment.`;
  if (b.client_id) {
    c.ctx.waitUntil(notify(c, b.client_id, "provider_notice", `Notice from ${b.business_name || "TREND"}`, text));
  }
  return { sent: true, recipients: b.client_id ? 1 : 0 };
});

// 3. Business platform
r("POST", "/api/business", "business", "Register your business (onboarding)", { name: "Glow Studio", category: "Hair", description: "Premium salon", address: "12 Admiralty Way", city: "Lagos", phone: "+2348000000000", photos: [], amenities: "Wi-Fi, AC", gender: "Unisex", hours: DAY }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  need(c.body, "name"); if (await c.one("SELECT id FROM businesses WHERE owner_id=?", c.user.sub)) bad("Business already registered", 409);
  const id = uid(), b = c.body;
  const quickCoords = b.lat != null && b.lng != null ? { lat: Number(b.lat), lng: Number(b.lng) } : fallbackNigeriaCoords(b.address || "", b.city || "");
  await c.run(
    "INSERT INTO businesses(id,owner_id,name,description,category,address,city,lat,lng,phone,photos,amenities,gender,hours) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    id, c.user.sub, b.name, b.description || "", b.category || "", b.address || "", b.city || "", quickCoords?.lat ?? null, quickCoords?.lng ?? null, b.phone ? normPhone(b.phone) : "", JSON.stringify(b.photos || []), b.amenities || "", b.gender || "Unisex", JSON.stringify(b.hours || {})
  );
  // Refine precise street-level GPS coordinates via OpenStreetMap Nominatim in background
  if ((b.lat == null || b.lng == null) && (b.address || b.city)) {
    c.ctx.waitUntil(
      geocodeAddress(b.address || "", b.city || "")
        .then((coords) => {
          if (coords) return c.run("UPDATE businesses SET lat=?,lng=? WHERE id=?", coords.lat, coords.lng, id);
        })
        .catch(() => {})
    );
  }
  // Link any photos uploaded during onboarding before the business row existed
  try {
    await c.run("UPDATE media_uploads SET business_id=? WHERE uploader_id=? AND business_id IS NULL", id, c.user.sub);
  } catch { /* non-fatal */ }
  return S({ id, lat: quickCoords?.lat ?? null, lng: quickCoords?.lng ?? null }, 201);
});
r("GET", "/api/business/me", "business,staff", "Get my business profile", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = await biz(c);
  return { ...b, is_open: b.is_open !== 0, hours: pj(b.hours, {}), photos: pj(b.photos, []), field_locks: pj(b.field_locks, {}) };
});
r("PUT", "/api/business/me", "business", "Update business info, location and operating hours", { name: "Glow Studio", is_open: true, hours: DAY }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const current = await biz(c);
  const body = { ...c.body };
  const SIX_MONTHS_MS = 180 * 86400000;
  const locks = pj(current.field_locks, {});
  let locksUpdated = false;
  for (const field of ["name", "hours", "address", "city", "gender"]) {
    if (body[field] === undefined) continue;
    const prevVal = field === "hours" ? JSON.stringify(pj(current.hours, {})) : String(current[field] ?? "").trim();
    const nextVal = field === "hours" ? (typeof body.hours === "string" ? body.hours : JSON.stringify(body.hours || {})) : String(body[field] ?? "").trim();
    if (nextVal && nextVal !== prevVal) {
      const lastEdit = locks[field] ? Date.parse(locks[field]) : 0;
      if (lastEdit && Date.now() - lastEdit < SIX_MONTHS_MS) {
        const unlockDate = new Date(lastEdit + SIX_MONTHS_MS).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
        bad(`Business ${field} can only be edited once every 6 months. Next edit available on ${unlockDate}.`, 409);
      }
      locks[field] = now();
      locksUpdated = true;
    }
  }
  if (locksUpdated) body.field_locks = JSON.stringify(locks);
  if (body.phone !== undefined) body.phone = normPhone(body.phone);
  if (body.is_open !== undefined) body.is_open = body.is_open ? 1 : 0;
  const addrChanged = body.address !== undefined || body.city !== undefined;
  if (addrChanged && body.lat === undefined && body.lng === undefined) {
    const nextAddr = body.address !== undefined ? body.address : current.address;
    const nextCity = body.city !== undefined ? body.city : current.city;
    const quick = fallbackNigeriaCoords(nextAddr, nextCity);
    if (quick) { body.lat = quick.lat; body.lng = quick.lng; }
    c.ctx.waitUntil(
      geocodeAddress(nextAddr, nextCity)
        .then((coords) => {
          if (coords) return c.run("UPDATE businesses SET lat=?,lng=? WHERE id=?", coords.lat, coords.lng, current.id);
        })
        .catch(() => {})
    );
  }
  await patch(c, "businesses", current.id, body, ["name", "description", "category", "address", "city", "lat", "lng", "phone", "logo", "photos", "amenities", "gender", "hours", "is_open", "field_locks"]);
  return { updated: true, field_locks: locks };
});
r("GET", "/api/business/services", "business", "List my services", null, async (c) => {
  const bz = await biz(c);
  const rows = await c.all("SELECT * FROM services WHERE business_id=? AND active=1 ORDER BY created_at DESC", bz.id);
  const allAddons = await c.all("SELECT a.* FROM addons a JOIN services s ON s.id=a.service_id WHERE s.business_id=?", bz.id);
  const bySvc = {};
  for (const a of allAddons) (bySvc[a.service_id] ||= []).push(a);
  return rows.map((s) => ({ ...s, images: pj(s.images, []), addons: bySvc[s.id] || [] }));
});
r("POST", "/api/business/services", "business", "Add a service or package, with optional add-ons and style specs", { name: "Silk Press", category: "Hair", description: "Smooth finish", price: 15000, duration: 90, kind: "service", images: [], addons: [{ name: "Deep conditioning", price: 3000, duration: 20 }] }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const b = c.body; need(b, "name", "price", "duration");
  const price = Number(b.price), duration = Number(b.duration);
  if (!Number.isFinite(price) || price < 0) bad("price must be a valid non-negative number");
  if (!Number.isFinite(duration) || duration <= 0) bad("duration must be greater than 0");
  const bz = await biz(c), id = uid();
  await c.run(
    "INSERT INTO services(id,business_id,category,name,description,price,duration,kind,images,service_time_details,maintenance,audience,style_types,service_type,home_service_price,in_person_price) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    id, bz.id, b.category || bz.category, b.name, b.description || "", price, Math.round(duration), b.kind || "service", JSON.stringify(b.images || []),
    String(b.service_time_details || "").trim().slice(0, 400),
    String(b.maintenance || "").trim().slice(0, 240),
    String(b.audience || "").trim().slice(0, 240),
    String(b.style_types || "").trim().slice(0, 400),
    String(b.service_type || "In-Person").trim().slice(0, 64),
    Math.max(0, Number(b.home_service_price) || 0),
    Math.max(0, Number(b.in_person_price) || 0)
  );
  for (const a of b.addons || []) await c.run("INSERT INTO addons(id,service_id,name,price,duration,image) VALUES(?,?,?,?,?,?)", uid(), id, a.name, Math.max(0, Number(a.price) || 0), Math.max(0, Number(a.duration) || 0), String(a.image || ""));
  return S({ id }, 201);
});
const ownSvc = async (c) => (await c.one("SELECT * FROM services WHERE id=? AND business_id=?", c.params.id, (await biz(c)).id)) || bad("Service not found", 404);
r("PUT", "/api/business/services/:id", "business", "Update a service", { price: 16000, active: 1 }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  await ownSvc(c);
  await patch(c, "services", c.params.id, c.body, ["name", "category", "description", "price", "duration", "kind", "images", "active", "service_time_details", "maintenance", "audience", "style_types", "service_type", "home_service_price", "in_person_price"]);
  return { updated: true };
});
r("DELETE", "/api/business/services/:id", "business", "Soft-delete a service (preserves booking history)", null, async (c) => { await ownSvc(c); await c.run("UPDATE services SET active=0 WHERE id=?", c.params.id); return { deleted: true }; });
r("POST", "/api/business/services/:id/addons", "business", "Add an add-on to a service", { name: "Scalp massage", price: 2000, duration: 10 }, async (c) => { await ownSvc(c); need(c.body, "name", "price"); const id = uid(); await c.run("INSERT INTO addons(id,service_id,name,price,duration,image) VALUES(?,?,?,?,?,?)", id, c.params.id, c.body.name, Math.max(0, Number(c.body.price) || 0), Math.max(0, Number(c.body.duration) || 0), String(c.body.image || "")); return S({ id }, 201); });
r("DELETE", "/api/business/services/:id/images", "business", "Remove one image URL from a service", { url: "https://res.cloudinary.com/demo/image/upload/abc.jpg" }, async (c) => {
  const s = await ownSvc(c); need(c.body, "url");
  const current = pj(s.images, []);
  if (!current.includes(c.body.url)) bad("Image not found on this service", 404);
  const imgs = current.filter((u) => u !== c.body.url);
  await c.run("UPDATE services SET images=? WHERE id=?", JSON.stringify(imgs), s.id);
  c.ctx.waitUntil(cldDelete(c.env, c.body.url));
  return { images: imgs };
});
r("POST", "/api/business/services/:id/images", "business", "Attach an uploaded image URL to a service", { url: "https://res.cloudinary.com/demo/image/upload/abc.jpg" }, async (c) => { const s = await ownSvc(c); need(c.body, "url"); const imgs = [...pj(s.images, []), c.body.url]; await c.run("UPDATE services SET images=? WHERE id=?", JSON.stringify(imgs), s.id); return { images: imgs }; });

// Staff management
const ownStaff = async (c) => (await c.one("SELECT * FROM staff WHERE id=? AND business_id=?", c.params.id, (await biz(c)).id)) || bad("Staff not found", 404);
r("GET", "/api/business/staff", "business", "List staff", null, async (c) => {
  const rows = await c.all(
    "SELECT s.id,s.name,s.phone,s.email,s.title,s.image,s.login_code,s.onboarded,s.active,s.schedule,s.breaks,ROUND(AVG(r.rating),1) AS rating,COUNT(r.id) AS review_count FROM staff s LEFT JOIN reviews r ON r.staff_id=s.id WHERE s.business_id=? AND s.active=1 GROUP BY s.id",
    (await biz(c)).id
  );
  return rows.map((s) => ({
    ...s,
    rating: s.rating != null ? Number(s.rating) : 0,
    review_count: Number(s.review_count || 0),
    schedule: pj(s.schedule, {}),
    breaks: pj(s.breaks, []),
  }));
});
r("POST", "/api/business/staff", "business", "Add staff and generate their one-time 24h login code", { name: "Chika", phone: "+2348011111111", title: "Stylist" }, async (c) => {
  need(c.body, "name"); const id = uid(), code = await genStaffCode(c);
  const phone = c.body.phone ? normPhone(c.body.phone) : null;
  const ttlHours = Math.max(1, Math.min(72, Number(c.env.STAFF_CODE_TTL_HOURS) || 24));
  const expires = Date.now() + ttlHours * 3600 * 1000;
  await c.run("INSERT INTO staff(id,business_id,name,phone,email,title,login_code,login_code_expires,token_version) VALUES(?,?,?,?,?,?,?,?,1)", id, (await biz(c)).id, c.body.name, phone, c.body.email ? normEmail(c.body.email) : null, c.body.title || "", code, expires);
  if (phone) c.ctx.waitUntil(sendSMS(c.env, phone, "Your one-time Trend staff login code is " + code + " (valid for " + ttlHours + "h)"));
  return S({ id, login_code: code, expires_at: new Date(expires).toISOString() }, 201);
});
r("PUT", "/api/business/staff/:id", "business", "Update staff profile", { title: "Senior stylist" }, async (c) => {
  await ownStaff(c);
  const body = { ...c.body };
  if (body.phone !== undefined && body.phone) body.phone = normPhone(body.phone);
  if (body.email !== undefined && body.email) body.email = normEmail(body.email);
  await patch(c, "staff", c.params.id, body, ["name", "phone", "email", "title", "image", "active"]);
  return { updated: true };
});
r("DELETE", "/api/business/staff/:id", "business", "Remove staff and revoke their active sessions immediately", null, async (c) => {
  await ownStaff(c);
  await c.run("UPDATE staff SET active=0,login_code=NULL,login_code_expires=NULL,token_version=COALESCE(token_version,1)+1 WHERE id=?", c.params.id);
  await logSecurityEvent(c, "staff_deactivated", c.user.sub, { staff_id: c.params.id });
  return { removed: true };
});
r("POST", "/api/business/staff/:id/new-code", "business", "Generate a new one-time 24h login code for staff", null, async (c) => {
  await ownStaff(c);
  const code = await genStaffCode(c);
  const ttlHours = Math.max(1, Math.min(72, Number(c.env.STAFF_CODE_TTL_HOURS) || 24));
  const expires = Date.now() + ttlHours * 3600 * 1000;
  await c.run("UPDATE staff SET login_code=?,login_code_expires=? WHERE id=?", code, expires, c.params.id);
  await logSecurityEvent(c, "staff_code_regenerated", c.user.sub, { staff_id: c.params.id });
  return { login_code: code, expires_at: new Date(expires).toISOString() };
});
r("PUT", "/api/business/staff/:id/schedule", "business", "Set staff work schedule and breaks", { schedule: DAY, breaks: [["13:00", "14:00"]] }, async (c) => { await ownStaff(c); await patch(c, "staff", c.params.id, c.body, ["schedule", "breaks"]); return { updated: true }; });
r("GET", "/api/business/portfolio", "business", "List portfolio uploads awaiting review (pass ?all=1 for all)", null, async (c) => {
  const showAll = c.q.get("all") === "1";
  return c.all("SELECT p.*,s.name staff_name FROM portfolio p JOIN staff s ON s.id=p.staff_id WHERE s.business_id=?" + (showAll ? "" : " AND p.approved=0") + " ORDER BY p.approved,p.created_at DESC", (await biz(c)).id);
});
r("POST", "/api/business/portfolio/:id/approve", "business", "Approve a staff portfolio image", null, async (c) => {
  const res = await c.run("UPDATE portfolio SET approved=1 WHERE id=? AND staff_id IN (SELECT id FROM staff WHERE business_id=?)", c.params.id, (await biz(c)).id);
  if (!res?.meta?.changes) bad("Portfolio item not found", 404);
  return { approved: true };
});
r("POST", "/api/business/portfolio/:id/decline", "business", "Decline and remove a pending staff portfolio image", null, async (c) => {
  const p = await c.one("SELECT p.* FROM portfolio p JOIN staff s ON s.id=p.staff_id WHERE p.id=? AND s.business_id=?", c.params.id, (await biz(c)).id);
  if (!p) bad("Portfolio item not found", 404);
  await c.run("DELETE FROM portfolio WHERE id=?", p.id);
  c.ctx.waitUntil(cldDelete(c.env, p.url));
  return { declined: true };
});
r("GET", "/api/business/reviews", "business", "List all client reviews for this business", null, async (c) => {
  const b = await biz(c);
  const reviews = await c.all(
    "SELECT r.id,r.rating,r.comment,r.reply,r.reply_at,r.created_at,u.name client_name,u.image client_image,s.name service_name FROM reviews r JOIN services s ON s.id=r.service_id JOIN users u ON u.id=r.client_id WHERE s.business_id=? ORDER BY r.created_at DESC LIMIT 100",
    b.id
  );
  return { count: reviews.length, reviews };
});
r("POST", "/api/business/reviews/:id/reply", "business", "Reply to a client review", { reply: "Thank you for visiting us!" }, async (c) => {
  need(c.body, "reply");
  const b = await biz(c);
  const text = String(c.body.reply || "").trim();
  if (!text) bad("reply is required");
  const res = await c.run(
    "UPDATE reviews SET reply=?,reply_at=datetime('now') WHERE id=? AND service_id IN (SELECT id FROM services WHERE business_id=?)",
    text, c.params.id, b.id
  );
  if (!res?.meta?.changes) bad("Review not found", 404);
  return { replied: true, reply: text, reply_at: new Date().toISOString() };
});

// 4. Appointment management
r("POST", "/api/bookings/:id/accept", "business", "Accept a pending booking (moves to awaiting_arrival if today, else upcoming)", null, async (c) => {
  const b = await loadBooking(c, c.params.id);
  const todayIso = new Date().toISOString().slice(0, 10);
  const nextStatus = b.date && String(b.date) <= todayIso ? "awaiting_arrival" : "upcoming";
  return setStatus(c, b, nextStatus);
});
r("POST", "/api/bookings/:id/decline", "business", "Decline a pending booking", { reason: "Fully booked" }, async (c) => {
  const b = await loadBooking(c, c.params.id);
  return setStatus(c, b, "declined", { notes: (b.notes || "") + ` [cancelled_by:business]` + (c.body.reason ? ` [declined: ${String(c.body.reason)}]` : "") });
});
r("POST", "/api/bookings/:id/status", "business,staff", "Move booking to: awaiting_arrival, in_progress, cancelled", { status: "awaiting_arrival" }, async (c) => {
  need(c.body, "status");
  if (c.body.status === "completed") bad("Use /complete");
  if (!["awaiting_arrival", "in_progress", "cancelled"].includes(c.body.status)) bad("status must be awaiting_arrival, in_progress, or cancelled");
  const b = await loadBooking(c, c.params.id);
  if (c.body.status === "cancelled" && b.status === "in_progress") bad("An appointment that is already in progress cannot be cancelled", 409);
  return setStatus(c, b, c.body.status, c.body.status === "in_progress" ? { started_at: now() } : {});
});
r("POST", "/api/bookings/:id/start", "client,business,staff", "Start the appointment and its timer (client taps Begin Appointment on arrival)", null, async (c) => {
  const b = await loadBooking(c, c.params.id);
  const out = await setStatus(c, b, "in_progress", { started_at: now() });
  if (b.owner_id) {
    c.ctx.waitUntil(notify(c, b.owner_id, "booking_started", "Appointment Started", `${b.client_name || "Client"} has begun ${b.service_name || "their appointment"}.`));
  }
  if (b.staff_id) {
    c.ctx.waitUntil(notify(c, b.staff_id, "booking_started", "Client Arrived — Begin Service", `${b.client_name || "Client"} started ${b.service_name || "the appointment"}.`));
  }
  return out;
});
r("POST", "/api/bookings/:id/complete", "staff,client", "Mark the appointment complete (staff or client only; business owners cannot authorize completion)", null, async (c) => {
  const b = await loadBooking(c, c.params.id);
  const out = await setStatus(c, b, "completed", { completed_at: now() });
  if (c.user.role === "client") {
    await c.run("UPDATE bookings SET client_approved=1 WHERE id=?", b.id);
  }
  return { ...out, duration_minutes: Math.round((Date.now() - Date.parse(b.started_at || now())) / 60000) };
});
r("POST", "/api/bookings/:id/approve", "client", "Client confirms the service was completed", null, async (c) => { const b = await loadBooking(c, c.params.id); if (b.status !== "completed") bad("Booking is not completed", 409); await c.run("UPDATE bookings SET client_approved=1 WHERE id=?", b.id); return { approved: true }; });

// 5. Staff platform
r("PUT", "/api/staff/onboarding", "staff", "Complete staff onboarding", { name: "Chika", title: "Stylist", image: "https://res.cloudinary.com/demo/image/upload/me.jpg" }, async (c) => { await patch(c, "staff", c.user.sub, { ...c.body, onboarded: 1 }, ["name", "title", "image", "onboarded"]); return { onboarded: true }; });
r("GET", "/api/staff/me", "staff", "My profile with business info", null, async (c) => {
  const st = await c.one("SELECT id,name,title,image,phone,schedule,breaks FROM staff WHERE id=?", c.user.sub);
  const bz = await biz(c);
  return {
    staff: st ? { ...st, schedule: pj(st.schedule, {}), breaks: pj(st.breaks, []) } : null,
    business: { ...bz, hours: pj(bz.hours, {}), photos: pj(bz.photos, []) },
  };
});
r("PUT", "/api/staff/availability", "staff", "Update my availability, schedule and breaks", { schedule: DAY, breaks: [["13:00", "14:00"]] }, async (c) => { await patch(c, "staff", c.user.sub, c.body, ["schedule", "breaks"]); return { updated: true }; });
r("POST", "/api/staff/portfolio", "staff", "Add an uploaded image to my portfolio (needs business approval)", { url: "https://res.cloudinary.com/demo/image/upload/work1.jpg" }, async (c) => { need(c.body, "url"); const id = uid(); await c.run("INSERT INTO portfolio(id,staff_id,url) VALUES(?,?,?)", id, c.user.sub, c.body.url); return S({ id, approved: false }, 201); });
r("GET", "/api/staff/portfolio", "staff", "My portfolio", null, (c) => c.all("SELECT * FROM portfolio WHERE staff_id=? ORDER BY created_at DESC", c.user.sub));
r("DELETE", "/api/staff/portfolio/:id", "staff", "Delete one of my portfolio images", null, async (c) => {
  const p = await c.one("SELECT * FROM portfolio WHERE id=? AND staff_id=?", c.params.id, c.user.sub);
  if (!p) bad("Portfolio item not found", 404);
  await c.run("DELETE FROM portfolio WHERE id=?", p.id);
  c.ctx.waitUntil(cldDelete(c.env, p.url));
  return { deleted: true };
});
r("GET", "/api/staff/stats", "staff", "My statistics and client reviews. Query: from, to", null, async (c) => ({ ...(await statsFor(c, "staff_id=?", [c.user.sub])), reviews: await c.all("SELECT rating,comment,created_at FROM reviews WHERE staff_id=? ORDER BY created_at DESC LIMIT 50", c.user.sub) }));
r("GET", "/api/staff/:id/reviews", "any", "List client reviews for a specific specialist", null, async (c) => {
  const rows = await c.all(
    "SELECT r.id,r.rating,r.comment,r.created_at,r.client_id,u.name AS client_name,u.image AS client_image FROM reviews r LEFT JOIN users u ON u.id=r.client_id WHERE r.staff_id=? ORDER BY r.created_at DESC LIMIT 50",
    c.params.id
  );
  return { reviews: rows || [] };
});
r("GET", "/api/staff/:id/portfolio", "any", "List portfolio photos for a specific specialist", null, async (c) => {
  const rows = await c.all(
    "SELECT id,staff_id,url,approved,created_at FROM portfolio WHERE staff_id=? ORDER BY created_at DESC LIMIT 100",
    c.params.id
  );
  return { items: rows || [] };
});

// 6. Messaging and notifications
const SUPPORT_SENDER_ID = "trend_support";
r("GET", "/api/conversations", "any", "List my conversations with peer info, last message and unread count", null, async (c) => {
  const rows = await c.all(
    "SELECT CASE WHEN sender_id=?1 THEN recipient_id ELSE sender_id END peer,MAX(created_at) last_at,SUM(CASE WHEN recipient_id=?1 AND is_read=0 THEN 1 ELSE 0 END) unread FROM messages WHERE sender_id=?1 OR recipient_id=?1 GROUP BY peer ORDER BY last_at DESC",
    c.user.sub
  );
  const out = [];
  for (const row of rows) {
    const last = await c.one("SELECT body,media_url,created_at FROM messages WHERE (sender_id=?1 AND recipient_id=?2) OR (sender_id=?2 AND recipient_id=?1) ORDER BY created_at DESC LIMIT 1", c.user.sub, row.peer);
    if (row.peer === SUPPORT_SENDER_ID) {
      out.push({
        peer: SUPPORT_SENDER_ID,
        user_id: SUPPORT_SENDER_ID,
        name: "TREND Support",
        image: null,
        role: "support",
        is_official: true,
        business_id: null,
        last_message: last?.body || (last?.media_url ? "Photo" : ""),
        last_at: row.last_at,
        unread: Number(row.unread || 0),
      });
      continue;
    }
    const u = await c.one("SELECT id,name,image,role FROM users WHERE id=?", row.peer);
    const st = !u ? await c.one("SELECT id,name,image,'staff' role FROM staff WHERE id=?", row.peer) : null;
    const bizRow = u && u.role === "business" ? await c.one("SELECT id,name,logo FROM businesses WHERE owner_id=?", u.id) : null;
    const party = u || st;
    out.push({
      peer: row.peer,
      user_id: row.peer,
      name: bizRow?.name || party?.name || "User",
      image: bizRow?.logo || party?.image || null,
      role: party?.role || "client",
      business_id: bizRow?.id || null,
      last_message: last?.body || (last?.media_url ? "Photo" : ""),
      last_at: row.last_at,
      unread: Number(row.unread || 0),
    });
  }
  return out;
});
r("GET", "/api/messages", "any", "Messages with one person. Query: with (user id)", null, async (c) => {
  let w = c.q.get("with") || bad("with required");
  const bz = await c.one("SELECT owner_id FROM businesses WHERE id=?", w);
  if (bz?.owner_id) w = bz.owner_id;
  await c.run("UPDATE messages SET is_read=1 WHERE sender_id=? AND recipient_id=?", w, c.user.sub);
  return c.all("SELECT * FROM messages WHERE (sender_id=?1 AND recipient_id=?2) OR (sender_id=?2 AND recipient_id=?1) ORDER BY created_at LIMIT 300", c.user.sub, w);
});
r("POST", "/api/messages", "any", "Send a message, optionally with an uploaded media URL", { to: "USER_ID", body: "Hello!", media_url: "" }, async (c) => {
  need(c.body, "to");
  await enforceRate(c, "msg_user", c.user.sub, 40, 5 * 60 * 1000);
  let toId = String(c.body.to);
  const bz = await c.one("SELECT id, owner_id FROM businesses WHERE id=?", toId);
  if (bz?.owner_id) toId = bz.owner_id;
  if (toId === c.user.sub) bad("Cannot message yourself", 400);
  if (!c.body.body && !c.body.media_url) bad("body or media_url required");
  const mediaCheck = validateSafeMediaUrl(c.body.media_url);
  if (!mediaCheck.ok) bad(mediaCheck.reason, 400);
  // Allow messaging salons/business owners, trend_support, admins, existing threads, or booking/staff peers — block client-to-unrelated-client spam
  const allowedPeer =
    c.user.role === "admin" ||
    toId === "trend_support" ||
    Boolean(bz?.owner_id) ||
    Boolean(await c.one("SELECT id FROM businesses WHERE owner_id=? LIMIT 1", toId)) ||
    Boolean(await c.one("SELECT id FROM messages WHERE (sender_id=?1 AND recipient_id=?2) OR (sender_id=?2 AND recipient_id=?1) LIMIT 1", c.user.sub, toId)) ||
    Boolean(
      await c.one(
        `SELECT bk.id FROM bookings bk JOIN businesses b ON b.id=bk.business_id
         WHERE (bk.client_id=?1 AND (b.owner_id=?2 OR bk.staff_id=?2))
            OR (bk.client_id=?2 AND (b.owner_id=?1 OR bk.staff_id=?1)) LIMIT 1`,
        c.user.sub,
        toId
      )
    ) ||
    Boolean(
      await c.one(
        `SELECT st.id FROM staff st JOIN businesses b ON b.id=st.business_id
         WHERE (b.owner_id=?1 AND st.id=?2) OR (b.owner_id=?2 AND st.id=?1) LIMIT 1`,
        c.user.sub,
        toId
      )
    );
  if (!allowedPeer) bad("You can only message salons, staff, or users connected to your bookings", 403);
  const id = uid();
  await c.run("INSERT INTO messages(id,sender_id,recipient_id,body,media_url) VALUES(?,?,?,?,?)", id, c.user.sub, toId, c.body.body || "", mediaCheck.url);
  c.ctx.waitUntil(notify(c, toId, "message", "New message", (c.body.body || "Sent you media").slice(0, 80)));
  return S({ id, to: toId }, 201);
});
r("GET", "/api/notifications", "any", "My notifications", null, (c) => c.all("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100", c.user.sub));
r("POST", "/api/notifications/:id/read", "any", "Mark a notification as read", null, async (c) => { await c.run("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?", c.params.id, c.user.sub); return { read: true }; });
r("PUT", "/api/settings/notifications", "client,business", "Set notification preferences", { push: true, sms: true, email: true }, async (c) => {
  const u = await c.one("SELECT settings FROM users WHERE id=?", c.user.sub);
  const existing = pj(u?.settings, {});
  const merged = {
    ...existing,
    ...(c.body && typeof c.body === "object" ? c.body : {}),
    push: c.body?.push !== undefined ? Boolean(c.body.push) : (existing.push !== false),
    sms: c.body?.sms !== undefined ? Boolean(c.body.sms) : (existing.sms !== false),
    email: c.body?.email !== undefined ? Boolean(c.body.email) : (existing.email !== false),
  };
  await c.run("UPDATE users SET settings=? WHERE id=?", JSON.stringify(merged), c.user.sub);
  return { updated: true, settings: merged };
});
r("GET", "/api/push/vapid-key", "-", "Get public VAPID key for Web Push subscriptions", null, (c) => ({
  publicKey: c.env.VAPID_PUBLIC_KEY || "",
  configured: Boolean(c.env.VAPID_PUBLIC_KEY && c.env.VAPID_PRIVATE_KEY),
}));
r("GET", "/api/push/status", "any", "Get Web Push configuration and current user's subscription count", null, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const row = await c.one("SELECT COUNT(*) n FROM push_subscriptions WHERE user_id=?", c.user.sub);
  const u = await c.one("SELECT settings FROM users WHERE id=?", c.user.sub);
  const s = pj(u?.settings, {});
  return {
    configured: Boolean(c.env.VAPID_PUBLIC_KEY && c.env.VAPID_PRIVATE_KEY),
    subscriptionCount: Number(row?.n || 0),
    pushEnabled: s.push !== false,
  };
});
r("POST", "/api/push/test", "any", "Send a real test Web Push to the authenticated user's own registered devices", { title: "TREND Test", body: "Push notifications are active on this device." }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  await enforceRate(c, "push_test", c.user.sub, 5, 60 * 1000);
  const title = String(c.body?.title || "TREND Test Notification").trim().slice(0, 80);
  const body = String(c.body?.body || "Push notifications are active on this device.").trim().slice(0, 200);
  const result = await deliverUserWebPush(c, c.user.sub, "push_test", title, body, { enforcePref: false });
  return result;
});
r("POST", "/api/push/subscribe", "any", "Register a browser Web Push subscription for the signed-in user", { endpoint: "https://...", keys: { p256dh: "", auth: "" } }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const endpoint = String(c.body?.endpoint || "").trim();
  const checked = validatePushEndpoint(endpoint);
  if (!checked.ok) {
    await logSecurityEvent(c, "push_ssrf_blocked", c.user.sub, { reason: checked.reason });
    bad(checked.reason, 400);
  }
  const p256dh = String(c.body?.keys?.p256dh || c.body?.p256dh || "").trim();
  const auth = String(c.body?.keys?.auth || c.body?.auth || "").trim();
  try {
    await c.run(
      "INSERT INTO push_subscriptions(id,user_id,role,endpoint,p256dh,auth) VALUES(?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,role=excluded.role,p256dh=excluded.p256dh,auth=excluded.auth",
      uid(), c.user.sub, c.user.role || "client", checked.url, p256dh, auth
    );
  } catch (err) {
    if (!String(err?.message || err).includes("no column named id")) throw err;
    await c.run(
      "INSERT INTO push_subscriptions(endpoint,user_id,role,p256dh,auth) VALUES(?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,role=excluded.role,p256dh=excluded.p256dh,auth=excluded.auth",
      checked.url, c.user.sub, c.user.role || "client", p256dh, auth
    );
  }
  return S({ subscribed: true }, 201);
});
r("DELETE", "/api/push/subscribe", "any", "Unregister a browser Web Push subscription", { endpoint: "https://..." }, async (c) => {
  await ensureSchemaUpgrades(c.env.DB);
  const endpoint = String(c.body?.endpoint || "").trim();
  if (endpoint) {
    await c.run("DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?", c.user.sub, endpoint);
  } else {
    await c.run("DELETE FROM push_subscriptions WHERE user_id=?", c.user.sub);
  }
  return { unsubscribed: true };
});

// 7. Payments (manual)
const positiveAmount = (val) => {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) bad("amount must be a positive number");
  return n;
};
r("GET", "/api/payments/bank-details", "-", "Trend's bank account details for manual transfers", null, (c) => {
  const details = pj(c.env.BANK_DETAILS, null);
  if (!details || !details.account_number || details.account_number === "0000000000" || details.bank_name === "Your Bank") {
    bad("Bank transfer details are not configured on the server", 503);
  }
  return details;
});
r("GET", "/api/payments/resolve-account", "business,admin", "Resolve Nigerian bank account name via Paystack when PAYSTACK_SECRET_KEY is configured", null, async (c) => {
  const acct = String(c.query.account_number || "").replace(/\D/g, "");
  const code = String(c.query.bank_code || "").trim();
  if (acct.length !== 10 || !code) bad("Valid 10-digit account_number and bank_code are required");
  if (!c.env.PAYSTACK_SECRET_KEY) {
    return { resolved: false, configured: false, account_number: acct };
  }
  try {
    const resp = await fetch(
      `https://api.paystack.co/bank/resolve?account_number=${encodeURIComponent(acct)}&bank_code=${encodeURIComponent(code)}`,
      { headers: { Authorization: `Bearer ${c.env.PAYSTACK_SECRET_KEY}` } }
    );
    const data = await resp.json().catch(() => null);
    if (resp.ok && data?.status && data?.data?.account_name) {
      return { resolved: true, configured: true, account_name: data.data.account_name, account_number: acct };
    }
    return { resolved: false, configured: true, error: data?.message || "Could not verify account number" };
  } catch {
    return { resolved: false, configured: true, error: "Bank verification temporarily unavailable" };
  }
});
r("POST", "/api/payments", "client", "Client submits a payment confirmation for a booking", { booking_id: "BOOKING_ID", amount: 15000, method: "transfer", reference: "TRF123", proof_url: "https://res.cloudinary.com/demo/image/upload/receipt.jpg" }, async (c) => {
  need(c.body, "booking_id", "amount");
  const amount = positiveAmount(c.body.amount);
  const proofCheck = validateSafeMediaUrl(c.body.proof_url);
  if (!proofCheck.ok) bad(proofCheck.reason, 400);
  const b = await loadBooking(c, c.body.booking_id), id = uid();
  if (["cancelled", "declined"].includes(b.status)) bad("Cannot pay for a cancelled or declined booking", 409);
  if (Math.abs(amount - Number(b.price)) > 1) bad("Payment amount must match the booking price", 400);
  const dup = await c.one("SELECT id, status FROM payments WHERE booking_id=? AND status IN ('pending','confirmed') LIMIT 1", b.id);
  if (dup) bad("A payment for this booking is already " + dup.status, 409);
  const method = ["transfer", "card", "cash"].includes(c.body.method) ? c.body.method : "transfer";
  await c.run("INSERT INTO payments(id,kind,booking_id,payer_id,business_id,amount,method,reference,proof_url,status) VALUES(?,?,?,?,?,?,?,?,?,'pending')", id, "client_payment", b.id, c.user.sub, b.business_id, amount, method, c.body.reference || "", proofCheck.url);
  return S({ id, status: "pending" }, 201);
});
r("POST", "/api/payments/cash", "business,staff", "Record a cash payment for a booking", { booking_id: "BOOKING_ID", amount: 15000 }, async (c) => {
  need(c.body, "booking_id", "amount");
  const amount = positiveAmount(c.body.amount);
  const b = await loadBooking(c, c.body.booking_id), id = uid();
  if (["cancelled", "declined"].includes(b.status)) bad("Cannot record payment for a cancelled or declined booking", 409);
  if (Math.abs(amount - Number(b.price)) > 1) bad("Cash payment amount must match the booking price", 400);
  const dup = await c.one("SELECT id FROM payments WHERE booking_id=? AND status='confirmed' LIMIT 1", b.id);
  if (dup) bad("Payment for this booking has already been confirmed", 409);
  await c.run("INSERT INTO payments(id,kind,booking_id,payer_id,business_id,amount,method,status) VALUES(?,?,?,?,?,?,?,?)", id, "client_payment", b.id, b.client_id, b.business_id, amount, "cash", "confirmed");
  await logSecurityEvent(c, "cash_payment_recorded", c.user.sub, { booking_id: b.id, amount });
  return S({ id, status: "confirmed" }, 201);
});
r("POST", "/api/payments/business-report", "business", "Business reports a payment made to Trend", { amount: 5000, reference: "TRF999", proof_url: "https://res.cloudinary.com/demo/image/upload/proof.jpg" }, async (c) => {
  need(c.body, "amount");
  const amount = positiveAmount(c.body.amount);
  const proofCheck = validateSafeMediaUrl(c.body.proof_url);
  if (!proofCheck.ok) bad(proofCheck.reason, 400);
  const id = uid();
  await c.run("INSERT INTO payments(id,kind,payer_id,business_id,amount,method,reference,proof_url,status) VALUES(?,?,?,?,?,?,?,?,'pending')", id, "business_remittance", c.user.sub, (await biz(c)).id, amount, "transfer", c.body.reference || "", proofCheck.url);
  return S({ id, status: "pending" }, 201);
});
r("GET", "/api/payments", "client,business,admin", "List payments. Query: status (pending, confirmed, incomplete, unsuccessful)", null, async (c) => {
  const u = c.user, st = c.q.get("status"); const w = u.role === "admin" ? "1=1" : u.role === "client" ? "payer_id=?" : "business_id=?"; const a = u.role === "admin" ? [] : [u.role === "client" ? u.sub : (await biz(c)).id];
  return c.all("SELECT * FROM payments WHERE " + w + (st ? " AND status=?" : "") + " ORDER BY created_at DESC LIMIT 200", ...a, ...(st ? [st] : []));
});
r("POST", "/api/payments/:id/verify", "admin", "Admin sets verification status after checking the bank", { status: "confirmed" }, async (c) => {
  if (!["confirmed", "incomplete", "unsuccessful"].includes(c.body.status)) bad("status must be confirmed, incomplete or unsuccessful");
  const existing = await c.one("SELECT status FROM payments WHERE id=?", c.params.id);
  if (!existing) bad("Payment not found", 404);
  if (existing.status === "confirmed") bad("Payment is already confirmed and cannot be modified", 409);
  await c.run("UPDATE payments SET status=?,verified_at=? WHERE id=?", c.body.status, now(), c.params.id);
  await auditLog(c, "payment_verified", "payment", c.params.id, `Status set to ${c.body.status}`);
  return { updated: true };
});
r("GET", "/api/business/balance", "business", "Commission owed to Trend vs payments confirmed", null, async (c) => {
  const bz = await biz(c);
  const id = bz.id;
  const policy = await getCommissionPolicy(c.env.DB, c.env);
  const cs = salonCommissionState(policy, bz.created_at);
  const pct = cs.effective_commission_pct;
  const sum = async (cond) => (await c.one("SELECT COALESCE(SUM(amount),0) t FROM payments WHERE business_id=? AND " + cond, id)).t;
  const cash = await sum("method='cash' AND status='confirmed'"), paid = await sum("kind='business_remittance' AND status='confirmed'"), pending = await sum("kind='business_remittance' AND status='pending'");
  const owed = Math.max(0, (cash * pct) / 100 - paid);
  return { commission_pct: pct, in_free_trial: cs.in_free_trial, free_trial_days_left: cs.free_trial_days_left, cash_collected: cash, paid_to_trend: paid, pending_verification: pending, outstanding: owed };
});
r("GET", "/api/business/payout", "business", "Get payout wallet details", null, async (c) => (await c.one("SELECT * FROM payouts WHERE business_id=?", (await biz(c)).id)) || {});
r("PUT", "/api/business/payout", "business", "Set payout wallet details", { bank_name: "GTBank", account_number: "0123456789", account_name: "Glow Studio", bank_type: "Commercial Bank" }, async (c) => {
  need(c.body, "bank_name", "account_number", "account_name");
  const b = c.body;
  const bankType = classifyBankType(b.bank_name, b.bank_type);
  await c.run(
    "INSERT INTO payouts(business_id,bank_name,account_number,account_name,bank_type) VALUES(?,?,?,?,?) ON CONFLICT(business_id) DO UPDATE SET bank_name=?2,account_number=?3,account_name=?4,bank_type=?5",
    (await biz(c)).id, b.bank_name, b.account_number, b.account_name, bankType
  );
  return { saved: true, bank_type: bankType };
});
r("DELETE", "/api/business/payout", "business", "Delete saved payout wallet details", null, async (c) => { await c.run("DELETE FROM payouts WHERE business_id=?", (await biz(c)).id); return { deleted: true }; });

// 8. Statistics
r("GET", "/api/stats/business", "business", "Revenue, appointments by status, monthly comparison, new vs returning clients. Query: from, to", null, async (c) => statsFor(c, "business_id=?", [(await biz(c)).id]));
r("GET", "/api/stats/staff/:id", "business", "Performance of one staff member. Query: from, to", null, async (c) => { await ownStaff(c); return statsFor(c, "staff_id=?", [c.params.id]); });

// 9. Analytics Ingestion & Admin Console APIs
r("POST", "/api/analytics/batch", "-", "Ingest batched app analytics events & session heartbeat", { session_id: "sess_1", platform: "web", events: [{ event_name: "app_open", screen: "/home" }] }, async (c) => {
  const b = c.body || {};
  const sessionId = String(b.session_id || "").trim() || uid();
  const platform = ["web", "android", "ios"].includes(String(b.platform || "").toLowerCase()) ? String(b.platform).toLowerCase() : "web";
  const city = String(b.city || "").slice(0, 80);
  const token = (c.req.headers.get("authorization") || "").replace(/^Bearer /i, "");
  const jwtUser = token ? await verifyJWT(c.env, token) : null;
  const userId = jwtUser?.sub || (b.user_id ? String(b.user_id).slice(0, 64) : null);
  const role = jwtUser?.role || (["client", "business", "staff", "admin"].includes(String(b.role || "")) ? String(b.role) : "guest");
  const dur = Math.max(0, Math.min(86400, Math.round(Number(b.session_duration_sec || 0))));
  const events = Array.isArray(b.events) ? b.events.slice(0, 50) : [];
  const screenViews = events.filter((ev) => ev && ev.event_name === "screen_view").length;

  const existing = await c.one("SELECT id, duration_sec, screen_count FROM analytics_sessions WHERE id=?", sessionId);
  if (!existing) {
    await c.run(
      "INSERT INTO analytics_sessions(id,user_id,role,platform,started_at,last_seen_at,duration_sec,screen_count) VALUES(?,?,?,?,datetime('now'),datetime('now'),?,?)",
      sessionId, userId, role, platform, dur, Math.max(1, screenViews)
    );
  } else {
    await c.run(
      "UPDATE analytics_sessions SET user_id=COALESCE(?,user_id), role=CASE WHEN ?!='guest' THEN ? ELSE role END, last_seen_at=datetime('now'), duration_sec=MAX(duration_sec,?), screen_count=screen_count+? WHERE id=?",
      userId, role, role, dur, screenViews, sessionId
    );
  }

  for (const ev of events) {
    if (!ev || !ev.event_name) continue;
    const evName = String(ev.event_name).slice(0, 64);
    const screen = String(ev.screen || "").slice(0, 120);
    const props = ev.properties && typeof ev.properties === "object" ? JSON.stringify(ev.properties).slice(0, 2000) : "{}";
    await c.run(
      "INSERT INTO analytics_events(id,session_id,user_id,role,event_name,screen,properties,platform,city) VALUES(?,?,?,?,?,?,?,?,?)",
      uid(), sessionId, userId, role, evName, screen, props, platform, city
    );
  }
  return { ok: true, ingested: events.length, session_id: sessionId };
});

r("GET", "/api/admin/overview", "admin", "Executive overview KPIs, timeseries, funnel, feature usage, payments & live feed", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const roleFilter = String(c.q.get("role") || "all").toLowerCase();
  const since = "-" + days + " days";
  const prevStart = "-" + (days * 2) + " days";
  const roleWhereEvents = ["client", "business", "staff"].includes(roleFilter) ? " AND role=?" : "";
  const roleArgs = ["client", "business", "staff"].includes(roleFilter) ? [roleFilter] : [];
  const policy = await getCommissionPolicy(c.env.DB, c.env);
  const pct = policy.launch_free_mode ? 0 : policy.commission_pct;

  const opensRow = await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='app_open' AND created_at>=datetime('now',?)" + roleWhereEvents, since, ...roleArgs);
  const prevOpensRow = await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='app_open' AND created_at>=datetime('now',?) AND created_at<datetime('now',?)" + roleWhereEvents, prevStart, since, ...roleArgs);
  const platRows = await c.all("SELECT platform, COUNT(*) t FROM analytics_events WHERE event_name='app_open' AND created_at>=datetime('now',?)" + roleWhereEvents + " GROUP BY platform", since, ...roleArgs);
  const platforms = { web: 0, android: 0, ios: 0 };
  platRows.forEach((p) => { if (platforms[p.platform] !== undefined) platforms[p.platform] = p.t; });

  const clientsTotal = (await c.one("SELECT COUNT(*) t FROM users WHERE role='client'")).t;
  const bizUsersTotal = (await c.one("SELECT COUNT(*) t FROM users WHERE role='business'")).t;
  const bizTotal = (await c.one("SELECT COUNT(*) t FROM businesses")).t;
  const bizOpen = (await c.one("SELECT COUNT(*) t FROM businesses WHERE is_open!=0 AND COALESCE(suspended,0)=0")).t;
  const staffTotal = (await c.one("SELECT COUNT(*) t FROM staff WHERE active=1")).t;
  const filteredTotalSignups =
    roleFilter === "client" ? clientsTotal :
    roleFilter === "business" ? bizUsersTotal :
    roleFilter === "staff" ? staffTotal :
    clientsTotal + bizUsersTotal + staffTotal;
  const signupRoleSql = ["client", "business"].includes(roleFilter) ? " AND role=?" : "";
  const signupRoleArgs = ["client", "business"].includes(roleFilter) ? [roleFilter] : [];
  const signupsPeriod = roleFilter === "staff"
    ? staffTotal
    : (await c.one("SELECT COUNT(*) t FROM users WHERE role!='admin' AND created_at>=datetime('now',?)" + signupRoleSql, since, ...signupRoleArgs)).t;
  const prevSignups = roleFilter === "staff"
    ? 0
    : (await c.one("SELECT COUNT(*) t FROM users WHERE role!='admin' AND created_at>=datetime('now',?) AND created_at<datetime('now',?)" + signupRoleSql, prevStart, since, ...signupRoleArgs)).t;

  const dau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-1 days')" + roleWhereEvents, ...roleArgs)).t;
  const wau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-7 days')" + roleWhereEvents, ...roleArgs)).t;
  const mau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-30 days')" + roleWhereEvents, ...roleArgs)).t;
  const sessStats = await c.one("SELECT COALESCE(AVG(duration_sec),0) avg_dur, COUNT(*) total_sess, COUNT(DISTINCT COALESCE(user_id,id)) uniq_users FROM analytics_sessions WHERE started_at>=datetime('now',?)" + roleWhereEvents, since, ...roleArgs);

  const payAgg = await c.one("SELECT COALESCE(SUM(CASE WHEN status='confirmed' AND kind='client_payment' THEN amount ELSE 0 END),0) gmv, COUNT(CASE WHEN status='confirmed' THEN 1 END) confirmed_cnt, COUNT(CASE WHEN status='pending' THEN 1 END) pending_cnt, COALESCE(SUM(CASE WHEN status='pending' THEN amount ELSE 0 END),0) pending_amt, COUNT(CASE WHEN status IN ('unsuccessful','incomplete') THEN 1 END) failed_cnt FROM payments WHERE created_at>=datetime('now',?)", since);
  const prevGmv = (await c.one("SELECT COALESCE(SUM(amount),0) t FROM payments WHERE status='confirmed' AND kind='client_payment' AND created_at>=datetime('now',?) AND created_at<datetime('now',?)", prevStart, since)).t;
  const settledAll = (await c.one("SELECT COALESCE(SUM(amount),0) t FROM payout_settlements WHERE status='settled'")).t;
  const allConfirmedTransfer = (await c.one("SELECT COALESCE(SUM(amount),0) t FROM payments WHERE status='confirmed' AND kind='client_payment' AND method!='cash'")).t;
  const pendingPayoutsAmt = Math.max(0, Math.round(allConfirmedTransfer * (1 - pct / 100) - settledAll));
  const banksConnected = (await c.one("SELECT COUNT(*) t FROM payouts")).t;

  const bkStats = await c.one("SELECT COUNT(*) total, COUNT(CASE WHEN status IN ('upcoming','awaiting_arrival','in_progress','completed') THEN 1 END) accepted, COUNT(CASE WHEN status='completed' THEN 1 END) completed FROM bookings WHERE created_at>=datetime('now',?)", since);
  const acceptanceRate = bkStats.total > 0 ? Math.round((bkStats.accepted / bkStats.total) * 1000) / 10 : 0;

  // Daily timeseries
  const openDaily = await c.all("SELECT substr(created_at,1,10) d, COUNT(*) t FROM analytics_events WHERE event_name='app_open' AND created_at>=datetime('now',?)" + roleWhereEvents + " GROUP BY d ORDER BY d", since, ...roleArgs);
  const signupDaily = roleFilter === "staff"
    ? []
    : await c.all("SELECT substr(created_at,1,10) d, COUNT(*) t FROM users WHERE role!='admin' AND created_at>=datetime('now',?)" + signupRoleSql + " GROUP BY d ORDER BY d", since, ...signupRoleArgs);
  const activeDaily = await c.all("SELECT substr(last_seen_at,1,10) d, COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now',?)" + roleWhereEvents + " GROUP BY d ORDER BY d", since, ...roleArgs);
  const openMap = Object.fromEntries(openDaily.map((r) => [r.d, r.t]));
  const signupMap = Object.fromEntries(signupDaily.map((r) => [r.d, r.t]));
  const activeMap = Object.fromEntries(activeDaily.map((r) => [r.d, r.t]));
  const timeseries = [];
  for (let i = days - 1; i >= 0; i--) {
    const dt = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    timeseries.push({ date: dt, opens: openMap[dt] || 0, signups: signupMap[dt] || 0, active_users: activeMap[dt] || 0 });
  }

  // Onboarding & activation funnel (blends real D1 users + telemetry)
  const totalUsersAll = roleFilter === "client" ? clientsTotal : roleFilter === "business" ? bizUsersTotal : clientsTotal + bizUsersTotal;
  const verifiedUsers = (await c.one("SELECT COUNT(*) t FROM users WHERE role!='admin' AND verified=1" + signupRoleSql, ...signupRoleArgs)).t;
  const evStarts = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,session_id)) t FROM analytics_events WHERE event_name='signup_started' AND created_at>=datetime('now',?)" + roleWhereEvents, since, ...roleArgs)).t;
  const evTutDone = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,session_id)) t FROM analytics_events WHERE event_name='tutorial_completed' AND created_at>=datetime('now',?)" + roleWhereEvents, since, ...roleArgs)).t;
  const evTutSkip = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,session_id)) t FROM analytics_events WHERE event_name='tutorial_skipped' AND created_at>=datetime('now',?)" + roleWhereEvents, since, ...roleArgs)).t;
  const activeActors = (await c.one("SELECT COUNT(DISTINCT client_id) t FROM bookings")).t + (await c.one("SELECT COUNT(DISTINCT business_id) t FROM services WHERE active=1")).t;
  const openedBase = Math.max(opensRow.t, totalUsersAll, evStarts);
  const funnelRaw = [
    { step: "opened_app", label: "Opened App", count: openedBase },
    { step: "started_signup", label: "Started Sign Up", count: Math.max(evStarts, totalUsersAll) },
    { step: "profile_completed", label: "Completed Profile / Photos", count: totalUsersAll },
    { step: "otp_verified", label: "OTP Verified", count: verifiedUsers },
    { step: "tutorial_completed", label: "Completed Tutorial", count: evTutDone },
    { step: "first_action", label: "First Completed Action", count: activeActors },
  ];
  const onboarding_funnel = funnelRaw.map((item, idx) => {
    if (idx === 0) return { ...item, conversion_pct: 100, dropoff_pct: 0 };
    let ref = funnelRaw[idx - 1].count;
    if (ref === 0) {
      for (let j = idx - 2; j >= 0; j--) {
        if (funnelRaw[j].count > 0) { ref = funnelRaw[j].count; break; }
      }
    }
    const conv = ref > 0 ? Math.min(100, Math.round((item.count / ref) * 100)) : 0;
    return { ...item, conversion_pct: conv, dropoff_pct: Math.max(0, 100 - conv) };
  });

  // Feature usage
  const searchCount = (await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='search_performed' AND created_at>=datetime('now',?)", since)).t;
  const zeroSearchCount = (await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='search_zero_results' AND created_at>=datetime('now',?)", since)).t;
  const servicesCount = (await c.one("SELECT COUNT(*) t FROM services WHERE active=1")).t;
  const messagesCount = (await c.one("SELECT COUNT(*) t FROM messages WHERE created_at>=datetime('now',?)", since)).t;
  const reviewsCount = (await c.one("SELECT COUNT(*) t FROM reviews")).t;
  const portfolioCount = (await c.one("SELECT COUNT(*) t FROM portfolio")).t;
  const bizPhotosRows = await c.all("SELECT photos FROM businesses");
  const ownerPhotosCount = bizPhotosRows.reduce((s, r) => s + pj(r.photos, []).length, 0);

  const feature_usage = [
    { key: "search", label: "Salon Search & Explore", count: searchCount, sub: zeroSearchCount + " zero-result searches" },
    { key: "bookings", label: "Appointments Booked", count: bkStats.total, sub: bkStats.completed + " completed" },
    { key: "post_work", label: "Post Work Uploads", count: ownerPhotosCount + portfolioCount, sub: ownerPhotosCount + " salon • " + portfolioCount + " staff" },
    { key: "services", label: "Services Published", count: servicesCount, sub: "Active catalog items" },
    { key: "messages", label: "In-App Messages", count: messagesCount, sub: "Last " + days + " days" },
    { key: "tutorials", label: "Onboarding Tutorials", count: evTutDone + evTutSkip, sub: evTutDone + " watched • " + evTutSkip + " skipped" },
    { key: "reviews", label: "Client Reviews", count: reviewsCount, sub: "Verified service feedback" },
  ];

  // Zero-result searches
  const zeroRows = await c.all("SELECT properties, city FROM analytics_events WHERE event_name='search_zero_results' AND created_at>=datetime('now',?) ORDER BY created_at DESC LIMIT 200", since);
  const zeroMap = {};
  zeroRows.forEach((zr) => {
    const p = pj(zr.properties, {});
    const q = String(p.query || "").trim();
    if (!q) return;
    const key = q.toLowerCase() + "|" + (zr.city || p.city || "All");
    if (!zeroMap[key]) zeroMap[key] = { query: q, city: zr.city || p.city || "Nigeria", count: 0 };
    zeroMap[key].count++;
  });
  const zero_result_searches = Object.values(zeroMap).sort((a, b) => b.count - a.count).slice(0, 8);

  // Live activity feed (merged recent real actions)
  const recentUsers = await c.all("SELECT id, name, role, created_at FROM users WHERE role!='admin' ORDER BY created_at DESC LIMIT 6");
  const recentBookings = await c.all("SELECT bk.id, bk.price, bk.status, bk.created_at, s.name service_name, bz.name business_name FROM bookings bk LEFT JOIN services s ON s.id=bk.service_id LEFT JOIN businesses bz ON bz.id=bk.business_id ORDER BY bk.created_at DESC LIMIT 6");
  const recentPayments = await c.all("SELECT p.id, p.amount, p.status, p.kind, p.created_at, bz.name business_name FROM payments p LEFT JOIN businesses bz ON bz.id=p.business_id ORDER BY p.created_at DESC LIMIT 6");
  const live_feed = [
    ...recentUsers.map((u) => ({ type: "signup", title: "New " + (u.role === "business" ? "Business Owner" : "Client") + ": " + (u.name || "User"), created_at: u.created_at })),
    ...recentBookings.map((b) => ({ type: b.status === "cancelled" ? "cancel" : "booking", title: (b.service_name || "Booking") + " at " + (b.business_name || "Salon") + " (" + b.status + ")", created_at: b.created_at })),
    ...recentPayments.map((p) => ({ type: p.status === "confirmed" ? "payment" : "pending", title: "₦" + Number(p.amount || 0).toLocaleString() + " " + p.kind.replace("_", " ") + " (" + p.status + ")", created_at: p.created_at })),
  ].sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, 12);

  const pendingReviewReports = (await c.one("SELECT COUNT(*) t FROM review_reports WHERE status='pending'")).t;
  const pendingSupportReports = (await c.one("SELECT COUNT(*) t FROM support_reports WHERE status='pending'")).t;
  const pendingReports = Number(pendingReviewReports || 0) + Number(pendingSupportReports || 0);
  const calcGrowth = (curr, prev) => prev > 0 ? Math.round(((curr - prev) / prev) * 1000) / 10 : curr > 0 ? 100 : 0;

  return {
    days,
    role: roleFilter,
    kpis: {
      app_opens: opensRow.t,
      app_opens_growth: calcGrowth(opensRow.t, prevOpensRow.t),
      platforms,
      total_signups: filteredTotalSignups,
      signups_period: signupsPeriod,
      signups_growth: calcGrowth(signupsPeriod, prevSignups),
      clients_count: clientsTotal,
      salons_count: bizTotal,
      staff_count: staffTotal,
      dau,
      wau,
      mau,
      stickiness_pct: mau > 0 ? Math.round((dau / mau) * 1000) / 10 : 0,
      avg_session_sec: Math.round(sessStats.avg_dur || 0),
      sessions_per_user: sessStats.uniq_users > 0 ? Math.round((sessStats.total_sess / sessStats.uniq_users) * 10) / 10 : 0,
      gmv: Math.round(payAgg.gmv || 0),
      gmv_growth: calcGrowth(payAgg.gmv || 0, prevGmv || 0),
      commission_pct: pct,
      trend_revenue: Math.round(((payAgg.gmv || 0) * pct) / 100),
      open_salons: bizOpen,
      total_salons: bizTotal,
      acceptance_rate_pct: acceptanceRate,
      pending_reports_count: pendingReports,
    },
    timeseries,
    onboarding_funnel,
    feature_usage,
    payments_snapshot: {
      confirmed_count: payAgg.confirmed_cnt || 0,
      pending_count: payAgg.pending_cnt || 0,
      pending_amount: Math.round(payAgg.pending_amt || 0),
      failed_count: payAgg.failed_cnt || 0,
      pending_payouts_amount: pendingPayoutsAmt,
      settled_payouts_amount: Math.round(settledAll || 0),
      banks_connected: banksConnected,
      total_salons: bizTotal,
    },
    live_feed,
    zero_result_searches,
  };
});

r("GET", "/api/admin/funnels", "admin", "Detailed funnel conversion, drop-offs, avg time per step, and top exit screens", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const funnel = String(c.q.get("funnel") || "business").toLowerCase();
  const since = "-" + days + " days";

  const evCount = async (name, extraWhere = "", ...args) =>
    (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,session_id)) t FROM analytics_events WHERE event_name=? AND created_at>=datetime('now',?)" + extraWhere, name, since, ...args)).t;

  let rawSteps = [];
  if (funnel === "client") {
    const clients = (await c.one("SELECT COUNT(*) t FROM users WHERE role='client'")).t;
    const verified = (await c.one("SELECT COUNT(*) t FROM users WHERE role='client' AND verified=1")).t;
    const bookers = (await c.one("SELECT COUNT(DISTINCT client_id) t FROM bookings")).t;
    const completed = (await c.one("SELECT COUNT(DISTINCT client_id) t FROM bookings WHERE status='completed'")).t;
    const opens = Math.max(await evCount("app_open", " AND role IN ('guest','client')"), clients);
    const started = Math.max(await evCount("signup_started", " AND role IN ('guest','client')"), clients);
    rawSteps = [
      { step: "app_open", label: "Opened App", screen: "/onboarding", count: opens },
      { step: "signup_started", label: "Started Client Sign Up", screen: "/sign-up", count: started },
      { step: "profile_done", label: "Completed Profile & Username", screen: "/username", count: clients },
      { step: "otp_verified", label: "OTP Verified", screen: "/phone-verification", count: verified },
      { step: "first_booking", label: "Booked First Appointment", screen: "/booking/review", count: bookers },
      { step: "completed_booking", label: "Completed First Visit", screen: "/bookings", count: completed },
    ];
  } else if (funnel === "staff") {
    const totalStaff = (await c.one("SELECT COUNT(*) t FROM staff WHERE active=1")).t;
    const onboarded = (await c.one("SELECT COUNT(*) t FROM staff WHERE active=1 AND onboarded=1")).t;
    const tutDone = await evCount("tutorial_completed", " AND role='staff'");
    const activeStaff = (await c.one("SELECT COUNT(DISTINCT staff_id) t FROM bookings WHERE staff_id IS NOT NULL")).t;
    const completedStaff = (await c.one("SELECT COUNT(DISTINCT staff_id) t FROM bookings WHERE status='completed' AND staff_id IS NOT NULL")).t;
    rawSteps = [
      { step: "staff_invited", label: "Added by Business Owner", screen: "/staff/add", count: totalStaff },
      { step: "code_verified", label: "Logged In with 4-Digit Code", screen: "/staff-login-code", count: onboarded },
      { step: "tutorial_done", label: "Completed Staff Tutorial", screen: "/staff-home", count: tutDone },
      { step: "assigned_booking", label: "Received First Booking", screen: "/staff-appointments", count: activeStaff },
      { step: "completed_job", label: "Completed First Service", screen: "/staff-completed", count: completedStaff },
    ];
  } else if (funnel === "booking") {
    const salonViews = await evCount("screen_view", " AND screen LIKE '%salon%'");
    const totalBk = (await c.one("SELECT COUNT(*) t FROM bookings WHERE created_at>=datetime('now',?)", since)).t;
    const acceptedBk = (await c.one("SELECT COUNT(*) t FROM bookings WHERE status IN ('upcoming','awaiting_arrival','in_progress','completed') AND created_at>=datetime('now',?)", since)).t;
    const startedBk = (await c.one("SELECT COUNT(*) t FROM bookings WHERE status IN ('in_progress','completed') AND created_at>=datetime('now',?)", since)).t;
    const completedBk = (await c.one("SELECT COUNT(*) t FROM bookings WHERE status='completed' AND created_at>=datetime('now',?)", since)).t;
    const paidBk = (await c.one("SELECT COUNT(DISTINCT booking_id) t FROM payments WHERE status='confirmed' AND created_at>=datetime('now',?)", since)).t;
    rawSteps = [
      { step: "viewed_salon", label: "Viewed Salon Detail", screen: "/salon/[id]", count: Math.max(salonViews, totalBk) },
      { step: "booking_created", label: "Submitted Booking Request", screen: "/booking/review", count: totalBk },
      { step: "booking_accepted", label: "Salon Accepted Booking", screen: "/partner/appointments", count: acceptedBk },
      { step: "booking_started", label: "Client Tapped Begin", screen: "/bookings", count: startedBk },
      { step: "booking_completed", label: "Appointment Completed", screen: "/staff-ongoing-detail", count: completedBk },
      { step: "payment_confirmed", label: "Payment Confirmed", screen: "/payments", count: paidBk },
    ];
  } else {
    // business onboarding funnel
    const bizUsers = (await c.one("SELECT COUNT(*) t FROM users WHERE role='business'")).t;
    const bizRegistered = (await c.one("SELECT COUNT(*) t FROM businesses")).t;
    const bizVerified = (await c.one("SELECT COUNT(*) t FROM users WHERE role='business' AND verified=1")).t;
    const bizWithServices = (await c.one("SELECT COUNT(DISTINCT business_id) t FROM services WHERE active=1")).t;
    const bizWithStaff = (await c.one("SELECT COUNT(DISTINCT business_id) t FROM staff WHERE active=1")).t;
    const bizWithBank = (await c.one("SELECT COUNT(*) t FROM payouts")).t;
    const starts = Math.max(await evCount("signup_started", " AND role='business'"), bizUsers);
    rawSteps = [
      { step: "biz_signup_start", label: "Started Business Sign Up", screen: "/partner/sign-up", count: starts },
      { step: "biz_account", label: "Created Owner Account", screen: "/partner/business-name", count: bizUsers },
      { step: "biz_photos", label: "Uploaded 3+ Salon Photos", screen: "/partner/business-photos", count: bizRegistered },
      { step: "biz_otp", label: "Verified OTP", screen: "/partner/business-otp", count: bizVerified },
      { step: "biz_service", label: "Published First Service", screen: "/partner/add-service", count: bizWithServices },
      { step: "biz_staff", label: "Added First Staff Member", screen: "/partner/staff/add", count: bizWithStaff },
      { step: "biz_bank", label: "Connected Payout Bank", screen: "/partner/payout", count: bizWithBank },
    ];
  }

  const base = rawSteps[0]?.count || 0;
  const steps = rawSteps.map((s, idx) => {
    if (idx === 0) {
      return { ...s, step_conversion_pct: 100, overall_conversion_pct: 100, dropoff_count: 0, dropoff_pct: 0 };
    }
    let ref = rawSteps[idx - 1].count;
    if (ref === 0) {
      for (let j = idx - 2; j >= 0; j--) {
        if (rawSteps[j].count > 0) { ref = rawSteps[j].count; break; }
      }
    }
    const stepConv = ref > 0 ? Math.min(100, Math.round((s.count / ref) * 1000) / 10) : 0;
    const overallConv = base > 0 ? Math.min(100, Math.round((s.count / base) * 1000) / 10) : 0;
    return {
      ...s,
      step_conversion_pct: stepConv,
      overall_conversion_pct: overallConv,
      dropoff_count: Math.max(0, ref - s.count),
      dropoff_pct: Math.max(0, Math.round((100 - stepConv) * 10) / 10),
    };
  });

  // Top exit screens (last screen seen per session)
  const exitRows = await c.all(
    "SELECT screen, COUNT(*) exits FROM (SELECT session_id, screen, MAX(created_at) FROM analytics_events WHERE screen!='' AND created_at>=datetime('now',?) GROUP BY session_id) GROUP BY screen ORDER BY exits DESC LIMIT 10",
    since
  );

  return { days, funnel, steps, top_exit_screens: exitRows };
});

r("GET", "/api/admin/payments", "admin", "Admin payment verification queue, GMV stats, and salon payout balances", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const status = String(c.q.get("status") || "all").toLowerCase();
  const since = "-" + days + " days";
  const policy = await getCommissionPolicy(c.env.DB, c.env);
  const pct = policy.launch_free_mode ? 0 : policy.commission_pct;

  const statusWhere = ["pending", "confirmed", "incomplete", "unsuccessful"].includes(status) ? " AND p.status=?" : "";
  const statusArgs = ["pending", "confirmed", "incomplete", "unsuccessful"].includes(status) ? [status] : [];

  const payments = await c.all(
    "SELECT p.*, u.name payer_name, u.phone payer_phone, bz.name business_name, bk.date booking_date, s.name service_name " +
      "FROM payments p LEFT JOIN users u ON u.id=p.payer_id LEFT JOIN businesses bz ON bz.id=p.business_id LEFT JOIN bookings bk ON bk.id=p.booking_id LEFT JOIN services s ON s.id=bk.service_id " +
      "WHERE p.created_at>=datetime('now',?)" + statusWhere + " ORDER BY p.created_at DESC LIMIT 200",
    since, ...statusArgs
  );

  const agg = await c.one(
    "SELECT COALESCE(SUM(CASE WHEN status='confirmed' AND kind='client_payment' THEN amount ELSE 0 END),0) gmv, " +
      "COALESCE(SUM(CASE WHEN status='pending' THEN amount ELSE 0 END),0) pending_amt, " +
      "COUNT(CASE WHEN status='pending' THEN 1 END) pending_cnt, " +
      "COUNT(CASE WHEN status='confirmed' THEN 1 END) confirmed_cnt, " +
      "COUNT(CASE WHEN status IN ('unsuccessful','incomplete') THEN 1 END) failed_cnt " +
      "FROM payments WHERE created_at>=datetime('now',?)",
    since
  );

  const salonBalances = await c.all(
    "SELECT bz.id business_id, bz.name business_name, bz.city, bz.owner_id, bz.created_at salon_created_at, " +
      "u.name owner_name, u.phone owner_phone, u.email owner_email, " +
      "po.bank_name, po.account_number, po.account_name, po.bank_type, " +
      "COALESCE((SELECT SUM(amount) FROM payments WHERE business_id=bz.id AND kind='client_payment' AND method!='cash' AND status='confirmed'),0) confirmed_transfers, " +
      "COALESCE((SELECT SUM(amount) FROM payments WHERE business_id=bz.id AND kind='client_payment' AND method='cash' AND status='confirmed'),0) confirmed_cash, " +
      "COALESCE((SELECT SUM(amount) FROM payout_settlements WHERE business_id=bz.id AND status='settled'),0) total_settled " +
      "FROM businesses bz LEFT JOIN users u ON u.id=bz.owner_id LEFT JOIN payouts po ON po.business_id=bz.id ORDER BY confirmed_transfers DESC, bz.created_at DESC LIMIT 200"
  );

  const payouts_due = salonBalances.map((sb) => {
    const cs = salonCommissionState(policy, sb.salon_created_at);
    const gross = Number(sb.confirmed_transfers || 0);
    const fee = Math.round((gross * cs.effective_commission_pct) / 100);
    const netEarned = Math.max(0, gross - fee);
    const settled = Number(sb.total_settled || 0);
    const payable = Math.max(0, netEarned - settled);
    const bankConnected = Boolean(sb.bank_name && sb.account_number);
    return {
      ...sb,
      bank_type: bankConnected ? classifyBankType(sb.bank_name, sb.bank_type) : "",
      effective_commission_pct: cs.effective_commission_pct,
      in_free_trial: cs.in_free_trial,
      free_trial_days_left: cs.free_trial_days_left,
      tier_label: cs.tier_label,
      commission_fee: fee,
      net_earned: netEarned,
      payable_amount: payable,
      bank_connected: bankConnected,
    };
  });

  const settlements = await c.all(
    "SELECT ps.*, bz.name business_name FROM payout_settlements ps LEFT JOIN businesses bz ON bz.id=ps.business_id ORDER BY ps.created_at DESC LIMIT 100"
  );

  const totalPayable = payouts_due.reduce((acc, x) => acc + x.payable_amount, 0);
  const totalSettled = payouts_due.reduce((acc, x) => acc + Number(x.total_settled || 0), 0);
  const totalCommissionRevenue = payouts_due.reduce((acc, x) => acc + Number(x.commission_fee || 0), 0);
  const missingWalletCount = payouts_due.filter((x) => !x.bank_connected).length;

  return {
    days,
    commission_pct: pct,
    commission_policy: policy,
    summary: {
      gmv: Math.round(agg.gmv || 0),
      trend_revenue: Math.round(totalCommissionRevenue),
      pending_verification_count: agg.pending_cnt || 0,
      pending_verification_amount: Math.round(agg.pending_amt || 0),
      confirmed_count: agg.confirmed_cnt || 0,
      failed_count: agg.failed_cnt || 0,
      pending_payouts_amount: Math.round(totalPayable),
      settled_payouts_amount: Math.round(totalSettled),
      missing_wallets_count: missingWalletCount,
    },
    payments,
    payouts_due,
    settlements,
  };
});

r("POST", "/api/admin/payouts", "admin", "Record a settled manual payout to a salon", { business_id: "BIZ_ID", amount: 50000, reference: "PAYOUT-001" }, async (c) => {
  need(c.body, "business_id", "amount");
  const amount = positiveAmount(c.body.amount);
  const bz = await c.one("SELECT id, name FROM businesses WHERE id=?", c.body.business_id);
  if (!bz) bad("Business not found", 404);
  const po = await c.one("SELECT * FROM payouts WHERE business_id=?", bz.id);
  const id = uid();
  await c.run(
    "INSERT INTO payout_settlements(id,business_id,amount,bank_name,account_number,account_name,reference,proof_url,status,settled_by,notes) VALUES(?,?,?,?,?,?,?,?,'settled',?,?)",
    id, bz.id, amount, po?.bank_name || c.body.bank_name || "", po?.account_number || c.body.account_number || "", po?.account_name || c.body.account_name || "", String(c.body.reference || ""), c.body.proof_url || null, c.user.sub, String(c.body.notes || "")
  );
  await auditLog(c, "payout_recorded", "business", bz.id, `Settled ₦${Math.round(amount).toLocaleString()} for ${bz.name} (ref: ${c.body.reference || "n/a"})`);
  return S({ id, settled: true, business_id: bz.id, amount }, 201);
});

r("GET", "/api/admin/directory", "admin", "Search and filter Salons, Clients, Staff, and Dormant accounts", null, async (c) => {
  const tab = String(c.q.get("tab") || "salons").toLowerCase();
  const q = String(c.q.get("q") || "").trim().toLowerCase();
  const status = String(c.q.get("status") || "all").toLowerCase();
  const bank = String(c.q.get("bank") || "all").toLowerCase();
  const city = String(c.q.get("city") || "all").toLowerCase();

  const counts = {
    clients: (await c.one("SELECT COUNT(*) t FROM users WHERE role='client'")).t,
    salons: (await c.one("SELECT COUNT(*) t FROM businesses")).t,
    open_salons: (await c.one("SELECT COUNT(*) t FROM businesses WHERE is_open!=0 AND COALESCE(suspended,0)=0")).t,
    staff: (await c.one("SELECT COUNT(*) t FROM staff WHERE active=1")).t,
    onboarded_staff: (await c.one("SELECT COUNT(*) t FROM staff WHERE active=1 AND onboarded=1")).t,
    dormant_salons: (await c.one("SELECT COUNT(*) t FROM businesses b WHERE NOT EXISTS (SELECT 1 FROM services s WHERE s.business_id=b.id AND s.active=1)")).t,
  };

  let items = [];
  if (tab === "clients") {
    const rows = await c.all(
      "SELECT u.id, u.name, u.email, u.phone, u.image, u.verified, u.created_at, " +
        "(SELECT COUNT(*) FROM bookings WHERE client_id=u.id) bookings_count, " +
        "COALESCE((SELECT SUM(amount) FROM payments WHERE payer_id=u.id AND status='confirmed'),0) total_spent " +
        "FROM users u WHERE u.role='client' ORDER BY u.created_at DESC LIMIT 200"
    );
    items = rows.filter((r) => !q || `${r.name || ""} ${r.email || ""} ${r.phone || ""}`.toLowerCase().includes(q));
  } else if (tab === "staff") {
    const rows = await c.all(
      "SELECT st.id, st.name, st.phone, st.email, st.title, st.image, st.login_code, st.onboarded, bz.name business_name, bz.city, " +
        "(SELECT COUNT(*) FROM bookings WHERE staff_id=st.id AND status='completed') completed_bookings, " +
        "(SELECT ROUND(AVG(rating),1) FROM reviews WHERE staff_id=st.id) rating " +
        "FROM staff st LEFT JOIN businesses bz ON bz.id=st.business_id WHERE st.active=1 ORDER BY st.onboarded DESC, st.name ASC LIMIT 200"
    );
    items = rows.filter((r) => !q || `${r.name || ""} ${r.business_name || ""} ${r.title || ""} ${r.phone || ""}`.toLowerCase().includes(q));
  } else {
    const rows = await c.all(
      "SELECT bz.id, bz.name, bz.city, bz.address, bz.phone, bz.category, bz.is_open, COALESCE(bz.suspended,0) suspended, COALESCE(bz.verified_badge,0) verified_badge, COALESCE(bz.featured,0) featured, bz.photos, bz.created_at, " +
        "u.name owner_name, u.phone owner_phone, u.email owner_email, " +
        "(SELECT COUNT(*) FROM services WHERE business_id=bz.id AND active=1) services_count, " +
        "(SELECT COUNT(*) FROM staff WHERE business_id=bz.id AND active=1) staff_count, " +
        "(SELECT COUNT(*) FROM bookings WHERE business_id=bz.id) bookings_count, " +
        "COALESCE((SELECT SUM(amount) FROM payments WHERE business_id=bz.id AND status='confirmed' AND kind='client_payment'),0) gmv, " +
        "(SELECT ROUND(AVG(r.rating),1) FROM reviews r JOIN services s ON s.id=r.service_id WHERE s.business_id=bz.id) rating, " +
        "CASE WHEN EXISTS (SELECT 1 FROM payouts po WHERE po.business_id=bz.id) THEN 1 ELSE 0 END bank_connected " +
        "FROM businesses bz LEFT JOIN users u ON u.id=bz.owner_id ORDER BY bz.created_at DESC LIMIT 200"
    );
    items = rows
      .map((r) => ({ ...r, is_open: r.is_open !== 0, photos: pj(r.photos, []) }))
      .filter((r) => {
        if (tab === "dormant" && r.services_count > 0) return false;
        if (q && !`${r.name || ""} ${r.owner_name || ""} ${r.owner_phone || ""} ${r.city || ""} ${r.address || ""}`.toLowerCase().includes(q)) return false;
        if (status === "open" && (!r.is_open || r.suspended)) return false;
        if (status === "closed" && (r.is_open || r.suspended)) return false;
        if (status === "suspended" && !r.suspended) return false;
        if (bank === "connected" && !r.bank_connected) return false;
        if (bank === "missing" && r.bank_connected) return false;
        if (city !== "all" && String(r.city || "").toLowerCase() !== city) return false;
        return true;
      });
  }

  return { tab, counts, items };
});

r("POST", "/api/admin/salons/:id/action", "admin", "Verify, feature, or suspend a salon", { action: "verify" }, async (c) => {
  need(c.body, "action");
  const act = String(c.body.action).toLowerCase();
  const bz = await c.one("SELECT id FROM businesses WHERE id=?", c.params.id);
  if (!bz) bad("Salon not found", 404);
  if (act === "verify") await c.run("UPDATE businesses SET verified_badge=1 WHERE id=?", bz.id);
  else if (act === "unverify") await c.run("UPDATE businesses SET verified_badge=0 WHERE id=?", bz.id);
  else if (act === "feature") await c.run("UPDATE businesses SET featured=1 WHERE id=?", bz.id);
  else if (act === "unfeature") await c.run("UPDATE businesses SET featured=0 WHERE id=?", bz.id);
  else if (act === "suspend") await c.run("UPDATE businesses SET suspended=1, is_open=0 WHERE id=?", bz.id);
  else if (act === "unsuspend") await c.run("UPDATE businesses SET suspended=0 WHERE id=?", bz.id);
  else bad("Unsupported action");
  await auditLog(c, `salon_${act}`, "business", bz.id, `Applied action '${act}' to salon`);
  return { ok: true, id: bz.id, action: act };
});

// Admin operational removal endpoints (accessible to Main Admin & all added sub-admins)
r("DELETE", "/api/admin/salons/:id", "admin", "Permanently remove a salon and its catalog/staff", null, async (c) => {
  const bz = await c.one("SELECT id, name FROM businesses WHERE id=?", c.params.id);
  if (!bz) bad("Salon not found", 404);
  await c.run("DELETE FROM addons WHERE service_id IN (SELECT id FROM services WHERE business_id=?)", bz.id);
  await c.run("DELETE FROM portfolio WHERE staff_id IN (SELECT id FROM staff WHERE business_id=?)", bz.id);
  await c.run("DELETE FROM staff WHERE business_id=?", bz.id);
  await c.run("DELETE FROM services WHERE business_id=?", bz.id);
  await c.run("DELETE FROM payouts WHERE business_id=?", bz.id);
  await c.run("DELETE FROM businesses WHERE id=?", bz.id);
  await auditLog(c, "salon_deleted", "business", bz.id, `Deleted salon ${bz.name}`);
  return { deleted: true, id: bz.id, name: bz.name };
});

r("DELETE", "/api/admin/users/:id", "admin", "Permanently remove a client or business user account", null, async (c) => {
  const u = await c.one("SELECT id, role, name FROM users WHERE id=?", c.params.id);
  if (!u) bad("User not found", 404);
  if (u.role === "business") {
    const b = await c.one("SELECT id FROM businesses WHERE owner_id=?", u.id);
    if (b) {
      await c.run("DELETE FROM addons WHERE service_id IN (SELECT id FROM services WHERE business_id=?)", b.id);
      await c.run("DELETE FROM portfolio WHERE staff_id IN (SELECT id FROM staff WHERE business_id=?)", b.id);
      await c.run("DELETE FROM staff WHERE business_id=?", b.id);
      await c.run("DELETE FROM services WHERE business_id=?", b.id);
      await c.run("DELETE FROM payouts WHERE business_id=?", b.id);
      await c.run("DELETE FROM businesses WHERE id=?", b.id);
    }
  }
  await c.run("DELETE FROM wishlist WHERE client_id=?", u.id);
  await c.run("DELETE FROM notifications WHERE user_id=?", u.id);
  await c.run("DELETE FROM users WHERE id=?", u.id);
  await auditLog(c, "user_deleted", "user", u.id, `Deleted ${u.role} account ${u.name || u.id}`);
  return { deleted: true, id: u.id, name: u.name };
});

r("DELETE", "/api/admin/staff/:id", "admin", "Permanently remove a staff member", null, async (c) => {
  const st = await c.one("SELECT id, name FROM staff WHERE id=?", c.params.id);
  if (!st) bad("Staff member not found", 404);
  await c.run("DELETE FROM portfolio WHERE staff_id=?", st.id);
  await c.run("DELETE FROM staff WHERE id=?", st.id);
  await auditLog(c, "staff_deleted", "staff", st.id, `Deleted staff ${st.name}`);
  return { deleted: true, id: st.id, name: st.name };
});

// 10. Isolated Admin Console Auth & Main-Admin-Only Access Management
async function auditLog(c, action, targetType = "", targetId = "", details = "") {
  try {
    await c.run(
      "INSERT INTO admin_audit_logs(id,admin_id,admin_email,action,target_type,target_id,details) VALUES(?,?,?,?,?,?,?)",
      uid(), c.admin?.id || c.user?.sub || "", c.admin?.email || "admin", action, targetType, String(targetId || ""), String(details || "").slice(0, 300)
    );
  } catch { /* non-fatal */ }
}
function isMainAdminRow(row) {
  return Boolean(row && Number(row.is_main_admin) === 1 && normEmail(row.email) === MAIN_ADMIN_EMAIL);
}
function requireMainAdmin(c) {
  if (!isMainAdminRow(c.admin)) bad("Restricted to Main Admin only", 403);
}

r("POST", "/api/admin/auth/login", "-", "Admin Console login against isolated admin_accounts table", { email: "admin@trend.org.ng", password: "secret" }, async (c) => {
  const rawEmail = c.body.email || c.body.identifier;
  if (!rawEmail || !c.body.password) bad("Email and password are required");
  const cleanEmail = normEmail(rawEmail);
  await enforceRate(c, "admin_login_ip", getClientIp(c.req), 10, 15 * 60 * 1000);
  await enforceRate(c, "admin_login_acct", cleanEmail, 6, 15 * 60 * 1000);
  const a = await c.one("SELECT * FROM admin_accounts WHERE LOWER(email)=?", cleanEmail);
  if (!a || !a.salt || !a.password_hash || !timingSafeEqualStr(a.password_hash, await hashPw(c.body.password, a.salt))) {
    await logSecurityEvent(c, "admin_login_failed", null, { email: cleanEmail });
    bad("Invalid admin email or password", 401);
  }
  if (!a.active) bad("This admin account has been suspended", 403);
  await c.run("UPDATE admin_accounts SET last_login_at=datetime('now') WHERE id=?", a.id);
  const mainFlag = isMainAdminRow(a);
  return {
    token: await signJWT(c.env, { sub: a.id, role: "admin" }),
    user: {
      id: a.id,
      role: "admin",
      name: a.name,
      email: a.email,
      is_main_admin: mainFlag,
    },
  };
});

r("GET", "/api/admin/auth/me", "admin", "Get signed-in Admin Console account", null, async (c) => {
  const a = c.admin;
  return {
    id: a.id,
    role: "admin",
    name: a.name,
    email: a.email,
    is_main_admin: isMainAdminRow(a),
    last_login_at: a.last_login_at,
    created_at: a.created_at,
  };
});

r("POST", "/api/admin/auth/change-password", "admin", "Change signed-in admin's own password", { current_password: "old", new_password: "NewPassword123!" }, async (c) => {
  need(c.body, "current_password", "new_password");
  const cur = String(c.body.current_password);
  const next = String(c.body.new_password);
  if (next.length < 6) bad("New password must be at least 6 characters");
  const full = await c.one("SELECT id, password_hash, salt FROM admin_accounts WHERE id=?", c.admin.id);
  if (!full || full.password_hash !== (await hashPw(cur, full.salt))) {
    bad("Current password is incorrect", 401);
  }
  const salt = uid();
  await c.run("UPDATE admin_accounts SET password_hash=?, salt=? WHERE id=?", await hashPw(next, salt), salt, full.id);
  await auditLog(c, "admin_password_changed", "admin", full.id, "Admin updated own password");
  return { ok: true };
});

r("GET", "/api/admin/admins", "admin", "Main Admin only: list all admin accounts", null, async (c) => {
  requireMainAdmin(c);
  const rows = await c.all(
    "SELECT id, name, email, is_main_admin, active, created_by, last_login_at, created_at FROM admin_accounts ORDER BY is_main_admin DESC, created_at DESC"
  );
  return {
    main_admin_email: MAIN_ADMIN_EMAIL,
    admins: rows.map((r) => ({
      ...r,
      is_main_admin: isMainAdminRow(r),
      active: Boolean(r.active),
    })),
  };
});

r("POST", "/api/admin/admins", "admin", "Main Admin only: create a new sub-admin account", { name: "Ops Lead", email: "ops@trend.org.ng", password: "TempPassword123!" }, async (c) => {
  requireMainAdmin(c);
  need(c.body, "name", "email", "password");
  const name = String(c.body.name).trim();
  const email = normEmail(c.body.email);
  const password = String(c.body.password);
  if (!name) bad("Name is required");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad("Enter a valid email address");
  if (password.length < 6) bad("Password must be at least 6 characters");
  const existing = await c.one("SELECT id FROM admin_accounts WHERE LOWER(email)=?", email);
  if (existing) bad("An admin with this email already exists", 409);

  const id = uid(), salt = uid();
  const hash = await hashPw(password, salt);
  await c.run(
    "INSERT INTO admin_accounts(id,name,email,password_hash,salt,is_main_admin,active,created_by) VALUES(?,?,?,?,?,0,1,?)",
    id, name, email, hash, salt, c.admin.email
  );
  await auditLog(c, "admin_created", "admin", id, `Created sub-admin ${email}`);

  return S({
    admin: { id, name, email, is_main_admin: false, active: true, created_by: c.admin.email, last_login_at: null, created_at: now() },
  }, 201);
});

r("POST", "/api/admin/admins/:id/reset-password", "admin", "Main Admin only: reset a sub-admin password", { password: "NewPassword123!" }, async (c) => {
  requireMainAdmin(c);
  need(c.body, "password");
  const password = String(c.body.password);
  if (password.length < 6) bad("Password must be at least 6 characters");
  const target = await c.one("SELECT id, name, email, is_main_admin FROM admin_accounts WHERE id=?", c.params.id);
  if (!target) bad("Admin account not found", 404);
  if (isMainAdminRow(target)) bad("Use Change Password in your profile menu for the Main Admin account", 400);

  const salt = uid();
  await c.run("UPDATE admin_accounts SET password_hash=?, salt=? WHERE id=?", await hashPw(password, salt), salt, target.id);
  await auditLog(c, "admin_password_reset", "admin", target.id, `Reset password for ${target.email}`);
  return { ok: true, id: target.id };
});

r("POST", "/api/admin/admins/:id/toggle-status", "admin", "Main Admin only: suspend or reactivate a sub-admin", null, async (c) => {
  requireMainAdmin(c);
  const target = await c.one("SELECT id, email, is_main_admin, active FROM admin_accounts WHERE id=?", c.params.id);
  if (!target) bad("Admin account not found", 404);
  if (isMainAdminRow(target)) bad("Cannot suspend the Main Admin account", 400);
  const nextActive = target.active ? 0 : 1;
  await c.run("UPDATE admin_accounts SET active=? WHERE id=?", nextActive, target.id);
  await auditLog(c, nextActive ? "admin_reactivated" : "admin_suspended", "admin", target.id, `${target.email} set active=${nextActive}`);
  return { ok: true, id: target.id, active: Boolean(nextActive) };
});

r("DELETE", "/api/admin/admins/:id", "admin", "Main Admin only: permanently delete a sub-admin", null, async (c) => {
  requireMainAdmin(c);
  const target = await c.one("SELECT id, email, is_main_admin FROM admin_accounts WHERE id=?", c.params.id);
  if (!target) bad("Admin account not found", 404);
  if (isMainAdminRow(target)) bad("Cannot delete the Main Admin account", 400);
  await c.run("DELETE FROM admin_accounts WHERE id=?", target.id);
  await auditLog(c, "admin_deleted", "admin", target.id, `Deleted sub-admin ${target.email}`);
  return { deleted: true, id: target.id };
});

// 11. Phase 2 Admin Analytics, Marketplace, Moderation, System Health & Brevo Alerts
r("POST", "/api/reviews/:id/report", "any", "Flag a client review for moderation", { reason: "Abusive language", details: "" }, async (c) => {
  const rev = await c.one("SELECT id, comment FROM reviews WHERE id=?", c.params.id);
  if (!rev) bad("Review not found", 404);
  const id = uid();
  const reason = String(c.body?.reason || "Inappropriate content").slice(0, 120);
  const details = String(c.body?.details || "").slice(0, 500);
  await c.run(
    "INSERT INTO review_reports(id,review_id,reporter_id,reason,details,status) VALUES(?,?,?,?,?,'pending')",
    id, rev.id, c.user.sub, reason, details
  );
  // Also surface in TREND Support chat thread so admins can reply directly to the reporter
  const chatBody = `[Review Report • ${reason}]${details ? `\n${details}` : ""}${rev.comment ? `\nReported review: "${String(rev.comment).slice(0, 140)}"` : ""}`;
  await c.run(
    "INSERT INTO messages(id,sender_id,recipient_id,body,media_url,is_read) VALUES(?,?,?,?,NULL,0)",
    uid(), c.user.sub, SUPPORT_SENDER_ID, chatBody
  );
  return S({ id, reported: true }, 201);
});

r("POST", "/api/reports", "any", "Submit a general support inquiry, salon/client complaint, or issue report", { category: "support", reason: "Need help", details: "" }, async (c) => {
  const category = String(c.body?.category || "support").trim().toLowerCase().slice(0, 40);
  const targetType = String(c.body?.target_type || "").trim().toLowerCase().slice(0, 40);
  const targetId = String(c.body?.target_id || "").trim().slice(0, 120);
  const targetName = String(c.body?.target_name || "").trim().slice(0, 120);
  const reason = String(c.body?.reason || c.body?.subject || "Support Request").trim().slice(0, 160);
  const details = String(c.body?.details || c.body?.message || "").trim().slice(0, 1500);
  const mediaUrl = c.body?.media_url ? String(c.body.media_url).trim() : null;
  if (!reason && !details) bad("Please provide a reason or details", 400);

  const id = uid();
  const role = c.user.role || "client";
  await c.run(
    "INSERT INTO support_reports(id,reporter_id,reporter_role,category,target_type,target_id,target_name,reason,details,media_url,status) VALUES(?,?,?,?,?,?,?,?,?,?,'pending')",
    id, c.user.sub, role, category, targetType, targetId, targetName, reason, details, mediaUrl
  );

  // Drop directly into the reporter's TREND Support chat thread so admins see & reply like WhatsApp
  const tag = category === "support" ? "Support" : `Report • ${category}`;
  const targetNote = targetName ? ` (${targetName})` : "";
  const chatBody = `[${tag}: ${reason}${targetNote}]${details ? `\n${details}` : ""}`;
  await c.run(
    "INSERT INTO messages(id,sender_id,recipient_id,body,media_url,is_read) VALUES(?,?,?,?,?,0)",
    uid(), c.user.sub, SUPPORT_SENDER_ID, chatBody, mediaUrl
  );

  return S({ id, reported: true, status: "pending" }, 201);
});

r("GET", "/api/admin/features", "admin", "Phase 2: Feature adoption, tutorial breakdown, screen dwell time & weekly retention cohorts", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const roleFilter = String(c.q.get("role") || "all").toLowerCase();
  const since = "-" + days + " days";
  const roleWhere = ["client", "business", "staff"].includes(roleFilter) ? " AND role=?" : "";
  const roleArgs = ["client", "business", "staff"].includes(roleFilter) ? [roleFilter] : [];

  const searchCount = (await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='search_performed' AND created_at>=datetime('now',?)" + roleWhere, since, ...roleArgs)).t;
  const zeroSearch = (await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='search_zero_results' AND created_at>=datetime('now',?)" + roleWhere, since, ...roleArgs)).t;
  const bkAgg = await c.one("SELECT COUNT(*) total, COUNT(CASE WHEN status='completed' THEN 1 END) completed FROM bookings WHERE created_at>=datetime('now',?)", since);
  const msgCount = (await c.one("SELECT COUNT(*) t FROM messages WHERE created_at>=datetime('now',?)", since)).t;
  const msgThreads = (await c.one("SELECT COUNT(DISTINCT CASE WHEN sender_id<recipient_id THEN sender_id||'|'||recipient_id ELSE recipient_id||'|'||sender_id END) t FROM messages WHERE created_at>=datetime('now',?)", since)).t;
  const bizPhotosRows = await c.all("SELECT photos FROM businesses");
  const ownerPhotos = bizPhotosRows.reduce((s, r) => s + pj(r.photos, []).length, 0);
  const staffPhotos = (await c.one("SELECT COUNT(*) t FROM portfolio")).t;
  const servicesActive = (await c.one("SELECT COUNT(*) t FROM services WHERE active=1")).t;
  const servicesAll = (await c.one("SELECT COUNT(*) t FROM services")).t;
  const reviewsTotal = (await c.one("SELECT COUNT(*) t FROM reviews")).t;
  const reviewsReplied = (await c.one("SELECT COUNT(*) t FROM reviews WHERE reply IS NOT NULL AND reply!=''")).t;
  const statsViews = (await c.one("SELECT COUNT(*) t FROM analytics_events WHERE event_name='screen_view' AND (screen LIKE '%stat%' OR screen LIKE '%dashboard%') AND created_at>=datetime('now',?)" + roleWhere, since, ...roleArgs)).t;

  const avgSession = Math.round((await c.one("SELECT COALESCE(AVG(duration_sec),0) avg_dur FROM analytics_sessions WHERE started_at>=datetime('now',?)" + roleWhere, since, ...roleArgs)).avg_dur || 0);

  const reviewLabel = reviewsTotal === 1 ? "review" : "reviews";
  const allAdoption = [
    { key: "search", roles: ["all", "client"], label: "Salon Search & Explore", initiated: searchCount, completed: Math.max(0, searchCount - zeroSearch), pct: searchCount > 0 ? Math.round(((searchCount - zeroSearch) / searchCount) * 100) : 0, sub: `${searchCount.toLocaleString()} uses (${zeroSearch} zero-result)` },
    { key: "bookings", roles: ["all", "client", "business", "staff"], label: "Booking Flow", initiated: bkAgg.total, completed: bkAgg.completed, pct: bkAgg.total > 0 ? Math.round((bkAgg.completed / bkAgg.total) * 100) : 0, sub: `${bkAgg.total} started → ${bkAgg.completed} completed` },
    { key: "messages", roles: ["all", "client", "business", "staff"], label: "In-App Messaging", initiated: msgCount, completed: msgCount, pct: msgCount > 0 ? 100 : 0, sub: `${msgCount.toLocaleString()} messages (${msgThreads} threads)` },
    { key: "post_work", roles: ["all", "business", "staff"], label: "Post Work Uploads", initiated: roleFilter === "staff" ? staffPhotos : roleFilter === "business" ? ownerPhotos : ownerPhotos + staffPhotos, completed: roleFilter === "staff" ? staffPhotos : roleFilter === "business" ? ownerPhotos : ownerPhotos + staffPhotos, pct: (roleFilter === "staff" ? staffPhotos : roleFilter === "business" ? ownerPhotos : ownerPhotos + staffPhotos) > 0 ? 100 : 0, sub: `${ownerPhotos + staffPhotos} photos (${ownerPhotos} Owner • ${staffPhotos} Staff)` },
    { key: "services", roles: ["all", "business"], label: "Add Service Wizard", initiated: servicesAll, completed: servicesActive, pct: servicesAll > 0 ? Math.round((servicesActive / servicesAll) * 100) : 0, sub: `${servicesActive} active of ${servicesAll} total` },
    { key: "reviews", roles: ["all", "client", "business"], label: "Client Reviews & Replies", initiated: reviewsTotal, completed: reviewsReplied, pct: reviewsTotal > 0 ? Math.round((reviewsReplied / reviewsTotal) * 100) : 0, sub: `${reviewsTotal} ${reviewLabel} (${reviewsTotal > 0 ? Math.round((reviewsReplied / reviewsTotal) * 100) : 0}% replied)` },
    { key: "stats", roles: ["all", "business"], label: "Business Statistics & Dashboard", initiated: statsViews, completed: statsViews, pct: statsViews > 0 ? 100 : 0, sub: `${statsViews.toLocaleString()} screen views` },
  ];
  const adoption = allAdoption
    .filter((f) => roleFilter === "all" || f.roles.includes(roleFilter))
    .map(({ roles: _r, ...rest }) => rest);

  const sortedByUsage = [...adoption].sort((a, b) => b.initiated - a.initiated);
  const topFeature = sortedByUsage[0] || { label: "Salon Search & Explore", initiated: 0 };

  // Tutorials watch vs skip
  const tutRows = await c.all("SELECT event_name, role, properties FROM analytics_events WHERE event_name IN ('tutorial_completed','tutorial_skipped') AND created_at>=datetime('now',?)", since);
  let ownerW = 0, ownerS = 0, staffW = 0, staffS = 0;
  const skipStepCounts = {};
  tutRows.forEach((tr) => {
    const props = pj(tr.properties, {});
    const rRole = props.role || tr.role;
    if (tr.event_name === "tutorial_completed") {
      if (rRole === "staff") staffW++; else ownerW++;
    } else {
      if (rRole === "staff") staffS++; else ownerS++;
      const stepNum = Number(props.step_index || 1);
      skipStepCounts[stepNum] = (skipStepCounts[stepNum] || 0) + 1;
    }
  });
  const totalTut = ownerW + ownerS + staffW + staffS;
  const totalWatched = ownerW + staffW;
  const tutCompletionPct = totalTut > 0 ? Math.round((totalWatched / totalTut) * 1000) / 10 : 0;
  const highestSkipStep = Object.entries(skipStepCounts).sort((a, b) => b[1] - a[1])[0]?.[0] || null;

  // Time / activity by screen
  const screenRows = await c.all(
    "SELECT screen, COUNT(*) views, COUNT(DISTINCT session_id) sessions FROM analytics_events WHERE event_name='screen_view' AND screen!='' AND created_at>=datetime('now',?)" + roleWhere + " GROUP BY screen ORDER BY views DESC LIMIT 8",
    since, ...roleArgs
  );
  const time_by_screen = screenRows.map((sr) => ({
    screen: sr.screen,
    views: sr.views,
    sessions: sr.sessions,
    est_dwell_sec: sr.sessions > 0 ? Math.min(600, Math.round((sr.views / sr.sessions) * 35)) : 0,
  }));

  // DAU / WAU / MAU + 4 weekly signup cohorts
  const dau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-1 days')" + roleWhere, ...roleArgs)).t;
  const wau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-7 days')" + roleWhere, ...roleArgs)).t;
  const mau = (await c.one("SELECT COUNT(DISTINCT COALESCE(user_id,id)) t FROM analytics_sessions WHERE last_seen_at>=datetime('now','-30 days')" + roleWhere, ...roleArgs)).t;

  const cohortRows = [];
  for (let w = 3; w >= 0; w--) {
    const startDays = (w + 1) * 7;
    const endDays = w * 7;
    const dtLabel = new Date(Date.now() - startDays * 86400000).toLocaleDateString("en-US", { month: "short", day: "2-digit", timeZone: "UTC" });
    const usersInCohort = await c.all(
      "SELECT id, created_at FROM users WHERE role!='admin' AND created_at>=datetime('now',?) AND created_at<datetime('now',?)",
      `-${startDays} days`, endDays === 0 ? "+1 days" : `-${endDays} days`
    );
    const sz = usersInCohort.length;
    const calcRet = async (dayOffset) => {
      if (sz === 0 || startDays < dayOffset) return null;
      const ids = usersInCohort.map((u) => u.id);
      const ph = ids.map(() => "?").join(",");
      const activeCnt = (await c.one(
        `SELECT COUNT(DISTINCT user_id) t FROM analytics_sessions WHERE user_id IN (${ph}) AND last_seen_at>=datetime('now',?)`,
        ...ids, `-${Math.max(1, startDays - dayOffset)} days`
      )).t;
      return Math.min(100, Math.round((activeCnt / sz) * 100));
    };
    cohortRows.push({
      cohort: dtLabel,
      users: sz,
      d1: await calcRet(1),
      d7: await calcRet(7),
      d14: await calcRet(14),
      d30: await calcRet(30),
    });
  }

  return {
    days,
    role: roleFilter,
    kpis: {
      most_used_feature: topFeature.label,
      most_used_count: topFeature.initiated,
      avg_session_sec: avgSession,
      completed_core_actions: bkAgg.completed + ownerPhotos + staffPhotos + servicesActive + reviewsTotal,
      tutorial_completion_pct: tutCompletionPct,
      tutorial_skip_pct: totalTut > 0 ? Math.round((100 - tutCompletionPct) * 10) / 10 : 0,
      highest_skip_step: highestSkipStep ? `Step ${highestSkipStep}` : "No skips recorded",
    },
    adoption,
    tutorials: {
      owner: {
        watched: ownerW,
        skipped: ownerS,
        pct_watched: ownerW + ownerS > 0 ? Math.round((ownerW / (ownerW + ownerS)) * 100) : 0,
        pct_skipped: ownerW + ownerS > 0 ? Math.round((ownerS / (ownerW + ownerS)) * 100) : 0,
      },
      staff: {
        watched: staffW,
        skipped: staffS,
        pct_watched: staffW + staffS > 0 ? Math.round((staffW / (staffW + staffS)) * 100) : 0,
        pct_skipped: staffW + staffS > 0 ? Math.round((staffS / (staffW + staffS)) * 100) : 0,
      },
      highest_skip_step: highestSkipStep ? Number(highestSkipStep) : null,
    },
    time_by_screen,
    cohorts: { dau, wau, mau, rows: cohortRows },
  };
});

r("GET", "/api/admin/marketplace", "admin", "Phase 2: Booking fulfillment lifecycle, category supply/demand, top salons/staff & zero-result searches", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const city = String(c.q.get("city") || "all").toLowerCase();
  const since = "-" + days + " days";
  const cityWhereBz = city !== "all" ? " AND LOWER(bz.city)=?" : "";
  const cityArgs = city !== "all" ? [city] : [];

  const totalSalons = (await c.one("SELECT COUNT(*) t FROM businesses bz WHERE 1=1" + cityWhereBz, ...cityArgs)).t;
  const openSalons = (await c.one("SELECT COUNT(*) t FROM businesses bz WHERE bz.is_open!=0 AND COALESCE(bz.suspended,0)=0" + cityWhereBz, ...cityArgs)).t;

  const bkSummary = await c.one(
    "SELECT COUNT(*) total, " +
      "COUNT(CASE WHEN bk.status IN ('upcoming','awaiting_arrival','in_progress','completed') THEN 1 END) accepted, " +
      "COUNT(CASE WHEN bk.status='completed' THEN 1 END) completed, " +
      "COUNT(CASE WHEN bk.status='cancelled' THEN 1 END) cancelled " +
      "FROM bookings bk LEFT JOIN businesses bz ON bz.id=bk.business_id WHERE bk.created_at>=datetime('now',?)" + cityWhereBz,
    since, ...cityArgs
  );

  // Daily booking lifecycle series
  const dailyRows = await c.all(
    "SELECT substr(bk.created_at,1,10) d, COUNT(*) requested, " +
      "COUNT(CASE WHEN bk.status IN ('upcoming','awaiting_arrival','in_progress','completed') THEN 1 END) accepted, " +
      "COUNT(CASE WHEN bk.status='completed' THEN 1 END) completed, " +
      "COUNT(CASE WHEN bk.status='cancelled' THEN 1 END) cancelled " +
      "FROM bookings bk LEFT JOIN businesses bz ON bz.id=bk.business_id WHERE bk.created_at>=datetime('now',?)" + cityWhereBz + " GROUP BY d ORDER BY d",
    since, ...cityArgs
  );
  const dailyMap = Object.fromEntries(dailyRows.map((r) => [r.d, r]));
  const lifecycle = [];
  for (let i = Math.min(days, 30) - 1; i >= 0; i--) {
    const dt = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    const row = dailyMap[dt] || { requested: 0, accepted: 0, completed: 0, cancelled: 0 };
    lifecycle.push({ date: dt, ...row });
  }

  // Supply vs Demand by Category
  const catRows = await c.all(
    "SELECT COALESCE(NULLIF(s.category,''), 'General') category, COUNT(DISTINCT s.business_id) salons, COUNT(bk.id) bookings " +
      "FROM services s LEFT JOIN bookings bk ON bk.service_id=s.id AND bk.created_at>=datetime('now',?) WHERE s.active=1 GROUP BY category ORDER BY bookings DESC, salons DESC LIMIT 12",
    since
  );
  const categories = catRows.map((cr) => {
    const ratio = cr.salons > 0 ? cr.bookings / cr.salons : cr.bookings;
    const status = cr.salons <= 1 && cr.bookings > 0 ? "Low Supply" : ratio >= 5 ? "High Demand" : "Balanced";
    return { category: cr.category, salons: cr.salons, bookings: cr.bookings, status };
  });

  // Top performing salons & staff
  const top_salons = await c.all(
    "SELECT bz.id, bz.name, bz.city, COUNT(bk.id) bookings, " +
      "COALESCE((SELECT SUM(amount) FROM payments WHERE business_id=bz.id AND status='confirmed' AND kind='client_payment'),0) gmv, " +
      "(SELECT ROUND(AVG(r.rating),1) FROM reviews r JOIN services s ON s.id=r.service_id WHERE s.business_id=bz.id) rating " +
      "FROM businesses bz LEFT JOIN bookings bk ON bk.business_id=bz.id AND bk.status='completed' WHERE 1=1" + cityWhereBz +
      " GROUP BY bz.id ORDER BY gmv DESC, bookings DESC LIMIT 8",
    ...cityArgs
  );

  const top_staff = await c.all(
    "SELECT st.id, st.name, st.title, bz.name business_name, bz.city, COUNT(bk.id) bookings, " +
      "COALESCE(SUM(CASE WHEN bk.status='completed' THEN bk.price ELSE 0 END),0) gmv, " +
      "(SELECT ROUND(AVG(rating),1) FROM reviews WHERE staff_id=st.id) rating " +
      "FROM staff st LEFT JOIN businesses bz ON bz.id=st.business_id LEFT JOIN bookings bk ON bk.staff_id=st.id AND bk.status='completed' " +
      "WHERE st.active=1" + cityWhereBz + " GROUP BY st.id ORDER BY bookings DESC, gmv DESC LIMIT 8",
    ...cityArgs
  );

  // Zero-result searches
  const zeroRows = await c.all("SELECT properties, city FROM analytics_events WHERE event_name='search_zero_results' AND created_at>=datetime('now',?) ORDER BY created_at DESC LIMIT 300", since);
  const zeroMap = {};
  const zeroAreas = new Set();
  zeroRows.forEach((zr) => {
    const p = pj(zr.properties, {});
    const q = String(p.query || "").trim();
    if (!q) return;
    const cName = zr.city || p.city || "Nigeria";
    if (city !== "all" && cName.toLowerCase() !== city) return;
    zeroAreas.add(cName);
    const key = q.toLowerCase() + "|" + cName;
    if (!zeroMap[key]) zeroMap[key] = { query: q, city: cName, count: 0 };
    zeroMap[key].count++;
  });
  const zero_result_searches = Object.values(zeroMap).sort((a, b) => b.count - a.count).slice(0, 10);

  return {
    days,
    city,
    kpis: {
      open_salons: openSalons,
      total_salons: totalSalons,
      online_pct: totalSalons > 0 ? Math.round((openSalons / totalSalons) * 100) : 0,
      acceptance_rate_pct: bkSummary.total > 0 ? Math.round((bkSummary.accepted / bkSummary.total) * 1000) / 10 : 0,
      accepted_count: bkSummary.accepted || 0,
      total_requests: bkSummary.total || 0,
      completed_count: bkSummary.completed || 0,
      cancellation_rate_pct: bkSummary.total > 0 ? Math.round((bkSummary.cancelled / bkSummary.total) * 1000) / 10 : 0,
      cancelled_count: bkSummary.cancelled || 0,
      zero_result_count: zeroRows.length,
      zero_result_areas: zeroAreas.size,
    },
    lifecycle,
    categories,
    top_salons,
    top_staff,
    zero_result_searches,
  };
});

r("GET", "/api/admin/moderation", "admin", "Phase 2: Review reports queue, portfolio photo moderation & account deletion reasons", null, async (c) => {
  const days = Math.max(1, Math.min(365, parseInt(c.q.get("days") || "30", 10) || 30));
  const filter = String(c.q.get("filter") || "pending").toLowerCase();
  const since = "-" + days + " days";

  const statusWhere = filter === "pending" ? " AND rr.status='pending'" : filter === "resolved" ? " AND rr.status!='pending'" : "";
  const review_reports = await c.all(
    "SELECT rr.*, r.rating, r.comment, r.client_id, r.created_at review_created_at, " +
      "cu.name client_name, cu.phone client_phone, cu.email client_email, " +
      "ru.name reporter_name, ru.role reporter_role, ru.phone reporter_phone, ru.email reporter_email, " +
      "bz.id salon_id, bz.name salon_name, bz.owner_id salon_owner_id " +
      "FROM review_reports rr " +
      "LEFT JOIN reviews r ON r.id=rr.review_id " +
      "LEFT JOIN users cu ON cu.id=r.client_id " +
      "LEFT JOIN users ru ON ru.id=rr.reporter_id " +
      "LEFT JOIN services s ON s.id=r.service_id " +
      "LEFT JOIN businesses bz ON bz.id=s.business_id " +
      "WHERE 1=1" + statusWhere + " ORDER BY rr.created_at DESC LIMIT 100"
  );

  const srStatusWhere = filter === "pending" ? " AND sr.status='pending'" : filter === "resolved" ? " AND sr.status!='pending'" : "";
  const support_reports = await c.all(
    "SELECT sr.*, " +
      "COALESCE(u.name, st.name, 'TREND User') reporter_name, " +
      "COALESCE(u.phone, st.phone, '') reporter_phone, " +
      "COALESCE(u.email, st.email, '') reporter_email, " +
      "bz.name reporter_salon_name " +
      "FROM support_reports sr " +
      "LEFT JOIN users u ON u.id=sr.reporter_id " +
      "LEFT JOIN staff st ON st.id=sr.reporter_id " +
      "LEFT JOIN businesses bz ON bz.owner_id=sr.reporter_id " +
      "WHERE 1=1" + srStatusWhere + " ORDER BY sr.created_at DESC LIMIT 100"
  );

  const portfolio_items = await c.all(
    "SELECT p.id, p.url, p.approved, p.created_at, st.name staff_name, bz.name salon_name " +
      "FROM portfolio p LEFT JOIN staff st ON st.id=p.staff_id LEFT JOIN businesses bz ON bz.id=st.business_id " +
      "ORDER BY p.approved ASC, p.created_at DESC LIMIT 24"
  );

  const delRows = await c.all(
    "SELECT COALESCE(NULLIF(reason,''), 'Other') reason, COUNT(*) count FROM account_deletions WHERE created_at>=datetime('now',?) GROUP BY reason ORDER BY count DESC",
    since
  );
  const delTotal = delRows.reduce((s, r) => s + r.count, 0);
  const deletion_reasons = delRows.map((r) => ({
    reason: r.reason,
    count: r.count,
    pct: delTotal > 0 ? Math.round((r.count / delTotal) * 100) : 0,
  }));

  const pendingReviews = (await c.one("SELECT COUNT(*) t FROM review_reports WHERE status='pending'")).t;
  const pendingIssueReports = (await c.one("SELECT COUNT(*) t FROM support_reports WHERE status='pending'")).t;
  const unapprovedPhotos = (await c.one("SELECT COUNT(*) t FROM portfolio WHERE approved=0")).t;
  const otpFlags = (await c.one("SELECT COUNT(*) t FROM api_telemetry WHERE service IN ('termii','brevo') AND status>=400 AND created_at>=datetime('now','-1 days')")).t;

  const aiMediaWhere = filter === "pending" ? " WHERE mu.status IN ('pending_review','agent_approved')" : filter === "resolved" ? " WHERE mu.status IN ('approved','rejected')" : "";
  const aiMediaRows = await c.all(
    "SELECT mu.*, bz.name salon_name, bz.owner_id salon_owner_id, COALESCE(bz.ai_strikes, 0) salon_ai_strikes, " +
      "COALESCE(u.name, st.name, 'Uploader') uploader_name " +
      "FROM media_uploads mu " +
      "LEFT JOIN businesses bz ON bz.id=mu.business_id " +
      "LEFT JOIN users u ON u.id=mu.uploader_id " +
      "LEFT JOIN staff st ON st.id=mu.uploader_id" +
      aiMediaWhere + " ORDER BY CASE WHEN mu.status='pending_review' THEN 0 WHEN mu.status='agent_approved' THEN 1 WHEN mu.status='rejected' THEN 2 ELSE 3 END, mu.created_at DESC LIMIT 60"
  );
  const ai_media_queue = aiMediaRows.map((m) => ({
    ...m,
    ai_score_pct: Math.round(Number(m.ai_score || 0) * 100),
    flags: pj(m.flags, []),
  }));
  const pendingAiMedia = Number((await c.one("SELECT COUNT(*) t FROM media_uploads WHERE status='pending_review'"))?.t || 0);
  const agentApprovedAiMedia = Number((await c.one("SELECT COUNT(*) t FROM media_uploads WHERE status='agent_approved'"))?.t || 0);
  const blockedAiMedia = Number((await c.one("SELECT COUNT(*) t FROM media_uploads WHERE status='rejected'"))?.t || 0);
  const agentEnabled = await isAiAgentEnabled(c.env.DB);
  const repeatOffenders = await c.all(
    "SELECT id, name, owner_id, city, COALESCE(ai_strikes, 0) ai_strikes, suspended FROM businesses WHERE COALESCE(ai_strikes, 0) >= 3 ORDER BY ai_strikes DESC LIMIT 20"
  );

  return {
    days,
    kpis: {
      pending_reviews: pendingReviews,
      pending_issue_reports: pendingIssueReports,
      pending_ai_media: pendingAiMedia,
      pending_total_reports: Number(pendingReviews || 0) + Number(pendingIssueReports || 0) + pendingAiMedia,
      flagged_photos: unapprovedPhotos,
      account_deletions: delTotal,
      otp_flags: otpFlags,
    },
    ai_stats: {
      pending_count: pendingAiMedia,
      agent_approved_count: agentApprovedAiMedia,
      blocked_count: blockedAiMedia,
      sightengine_configured: Boolean(c.env.SIGHTENGINE_API_USER && c.env.SIGHTENGINE_API_SECRET),
      agent_configured: Boolean(c.env.AI),
      agent_enabled: agentEnabled,
      repeat_offenders: repeatOffenders,
    },
    ai_media_queue,
    review_reports,
    support_reports,
    portfolio_items,
    deletion_reasons,
  };
});

r("PUT", "/api/admin/moderation/ai-agent", "admin", "Toggle the 24/7 Autonomous AI Review Agent ON or OFF", { enabled: true }, async (c) => {
  const enabled = Boolean(c.body?.enabled);
  await c.run(
    "INSERT INTO platform_settings(key,value,updated_at) VALUES('ai_agent_enabled',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')",
    enabled ? "1" : "0"
  );
  await auditLog(c, "ai_agent_toggled", "platform_settings", "ai_agent_enabled", `Autonomous AI Review Agent turned ${enabled ? "ON" : "OFF"}`);
  return { ok: true, enabled };
});

r("POST", "/api/admin/moderation/media/:id", "admin", "Approve or reject/delete a flagged AI media upload (blacklists hash & warns salon on reject)", { action: "approve" }, async (c) => {
  need(c.body, "action");
  const action = String(c.body.action || "").toLowerCase();
  if (!["approve", "reject"].includes(action)) bad("action must be approve or reject", 400);
  const item = await c.one("SELECT * FROM media_uploads WHERE id=?", c.params.id);
  if (!item) bad("Media record not found", 404);

  if (action === "approve") {
    await c.run("UPDATE media_uploads SET status='approved', verdict='approved', reviewed_by=? WHERE id=?", c.admin.email, item.id);
    await auditLog(c, "ai_media_approved", "media_upload", item.id, `Approved flagged ${item.context} upload`);
    return { ok: true, id: item.id, status: "approved" };
  }

  // Reject: blacklist SHA-256, delete from Cloudinary, strip URL from businesses/services/portfolio, increment strike & warn salon!
  await c.run("UPDATE media_uploads SET status='rejected', verdict='rejected', reviewed_by=? WHERE id=?", c.admin.email, item.id);
  if (item.sha256) {
    await c.run(
      "INSERT OR IGNORE INTO blocked_media_hashes(sha256,reason,blocked_by,original_business_id) VALUES(?,?,?,?)",
      item.sha256, String(c.body?.reason || "Rejected as AI-generated by admin"), c.admin.email, item.business_id || ""
    );
  }
  if (item.url) {
    c.ctx.waitUntil(cldDelete(c.env, item.url));
    // Remove URL from any service images, business photos, or portfolio rows
    await c.run("DELETE FROM portfolio WHERE url=?", item.url);
    if (item.business_id) {
      const bz = await c.one("SELECT id, photos, owner_id FROM businesses WHERE id=?", item.business_id);
      if (bz) {
        const photos = pj(bz.photos, []).filter((u) => u !== item.url);
        await c.run("UPDATE businesses SET photos=?, ai_strikes = COALESCE(ai_strikes, 0) + 1 WHERE id=?", JSON.stringify(photos), bz.id);
        const sRow = await c.one("SELECT ai_strikes FROM businesses WHERE id=?", bz.id);
        c.ctx.waitUntil(sendAiStrikeWarning(c, bz.id, bz.owner_id, String(c.body?.reason || "Flagged as AI-generated during moderation"), Number(sRow?.ai_strikes || 1)));
      }
      const svcs = await c.all("SELECT id, images FROM services WHERE business_id=?", item.business_id);
      for (const s of svcs) {
        const imgs = pj(s.images, []);
        if (imgs.includes(item.url)) {
          await c.run("UPDATE services SET images=? WHERE id=?", JSON.stringify(imgs.filter((u) => u !== item.url)), s.id);
        }
      }
    }
  }
  await auditLog(c, "ai_media_rejected", "media_upload", item.id, `Rejected & deleted AI ${item.context} upload (${item.url || "no-url"})`);
  return { ok: true, id: item.id, status: "rejected" };
});

r("POST", "/api/admin/moderation/reports/:id/resolve", "admin", "Resolve or dismiss a general support/issue report", { action: "resolve", note: "" }, async (c) => {
  need(c.body, "action");
  const action = String(c.body.action || "").toLowerCase();
  if (!["resolve", "dismiss"].includes(action)) bad("action must be resolve or dismiss", 400);
  const sr = await c.one("SELECT * FROM support_reports WHERE id=?", c.params.id);
  if (!sr) bad("Support report not found", 404);
  const status = action === "resolve" ? "resolved" : "dismissed";
  const note = String(c.body?.note || "").trim().slice(0, 300);
  await c.run(
    "UPDATE support_reports SET status=?, resolved_by=?, resolution_note=? WHERE id=?",
    status, c.admin.email, note, sr.id
  );
  await auditLog(c, `support_report_${status}`, "support_report", sr.id, `${sr.reason}${note ? `: ${note}` : ""}`);
  return { ok: true, id: sr.id, status };
});

r("POST", "/api/admin/moderation/reviews/:id/resolve", "admin", "Phase 2: Dismiss report, remove review, or remove offending user", { action: "dismiss" }, async (c) => {
  need(c.body, "action");
  const action = String(c.body.action).toLowerCase();
  const rr = await c.one("SELECT * FROM review_reports WHERE id=?", c.params.id);
  if (!rr) bad("Report not found", 404);

  if (action === "dismiss") {
    await c.run("UPDATE review_reports SET status='dismissed', resolved_by=? WHERE id=?", c.admin.email, rr.id);
  } else if (action === "remove_review") {
    await c.run("DELETE FROM reviews WHERE id=?", rr.review_id);
    await c.run("UPDATE review_reports SET status='removed', resolved_by=? WHERE id=?", c.admin.email, rr.id);
  } else if (action === "suspend_user") {
    const rev = await c.one("SELECT client_id FROM reviews WHERE id=?", rr.review_id);
    await c.run("DELETE FROM reviews WHERE id=?", rr.review_id);
    if (rev?.client_id) {
      await c.run("DELETE FROM wishlist WHERE client_id=?", rev.client_id);
      await c.run("DELETE FROM notifications WHERE user_id=?", rev.client_id);
      await c.run("DELETE FROM users WHERE id=?", rev.client_id);
    }
    await c.run("UPDATE review_reports SET status='user_removed', resolved_by=? WHERE id=?", c.admin.email, rr.id);
  } else {
    bad("action must be dismiss, remove_review, or suspend_user");
  }
  await auditLog(c, `review_report_${action}`, "review_report", rr.id, `Resolved review report (${action})`);
  return { ok: true, id: rr.id, action };
});

r("POST", "/api/admin/moderation/portfolio/:id", "admin", "Phase 2: Approve or remove a staff portfolio photo", { action: "approve" }, async (c) => {
  need(c.body, "action");
  const action = String(c.body.action).toLowerCase();
  const item = await c.one("SELECT id, url FROM portfolio WHERE id=?", c.params.id);
  if (!item) bad("Portfolio item not found", 404);
  if (action === "approve") {
    await c.run("UPDATE portfolio SET approved=1 WHERE id=?", item.id);
  } else if (action === "remove") {
    await cldDelete(c.env, item.url);
    await c.run("DELETE FROM portfolio WHERE id=?", item.id);
  } else {
    bad("action must be approve or remove");
  }
  await auditLog(c, `portfolio_${action}`, "portfolio", item.id, `Portfolio photo ${action}d`);
  return { ok: true, id: item.id, action };
});

r("GET", "/api/admin/health", "admin", "Phase 2: Cloudflare Worker latency, D1 health, Termii/Brevo delivery, client crashes & alert rules", null, async (c) => {
  const hours = Math.max(1, Math.min(168, parseInt(c.q.get("hours") || "24", 10) || 24));
  const since = `-${hours} hours`;

  const pingStart = Date.now();
  await c.one("SELECT 1 ok");
  const d1PingMs = Date.now() - pingStart;

  const apiAgg = await c.one(
    "SELECT COUNT(*) total, COALESCE(AVG(latency_ms),0) avg_ms, COUNT(CASE WHEN status>=500 THEN 1 END) err_5xx, COUNT(CASE WHEN status>=400 THEN 1 END) err_all FROM api_telemetry WHERE service='api' AND created_at>=datetime('now',?)",
    since
  );
  const uptimePct = apiAgg.total > 0 ? Math.round(((apiAgg.total - apiAgg.err_5xx) / apiAgg.total) * 10000) / 100 : 100;

  const termiiAgg = await c.one("SELECT COUNT(*) total, COUNT(CASE WHEN status>=400 THEN 1 END) failed FROM api_telemetry WHERE service='termii' AND created_at>=datetime('now',?)", since);
  const brevoAgg = await c.one("SELECT COUNT(*) total, COUNT(CASE WHEN status>=400 THEN 1 END) failed FROM api_telemetry WHERE service='brevo' AND created_at>=datetime('now',?)", since);
  const uploadAgg = await c.one("SELECT COUNT(*) total, COUNT(CASE WHEN status>=400 THEN 1 END) failed FROM api_telemetry WHERE path='/api/uploads' AND created_at>=datetime('now',?)", since);

  // Hourly (1h / 24h) or Daily (7d / 168h) bucket series
  const traffic_series = [];
  if (hours > 24) {
    const dayCount = Math.max(1, Math.round(hours / 24));
    const dayRows = await c.all(
      "SELECT substr(created_at,1,10) d, COUNT(*) requests, COUNT(CASE WHEN status>=400 THEN 1 END) errors FROM api_telemetry WHERE service='api' AND created_at>=datetime('now',?) GROUP BY d ORDER BY d",
      since
    );
    const dayMap = Object.fromEntries(dayRows.map((r) => [r.d, r]));
    for (let i = dayCount - 1; i >= 0; i--) {
      const dt = new Date(Date.now() - i * 86400000);
      const key = dt.toISOString().slice(0, 10);
      const hit = dayMap[key] || { requests: 0, errors: 0 };
      traffic_series.push({
        hour: dt.toLocaleDateString("en-US", { month: "short", day: "2-digit", timeZone: "UTC" }),
        requests: hit.requests,
        errors: hit.errors,
      });
    }
  } else {
    const bucketRows = await c.all(
      "SELECT substr(created_at,1,13) hr, COUNT(*) requests, COUNT(CASE WHEN status>=400 THEN 1 END) errors FROM api_telemetry WHERE service='api' AND created_at>=datetime('now',?) GROUP BY hr ORDER BY hr",
      since
    );
    const bucketMap = Object.fromEntries(bucketRows.map((r) => [r.hr, r]));
    const stepCount = Math.max(1, Math.min(hours, 24));
    for (let i = stepCount - 1; i >= 0; i--) {
      const dt = new Date(Date.now() - i * 3600000);
      const key = dt.toISOString().slice(0, 13).replace("T", " ");
      const keyT = dt.toISOString().slice(0, 13);
      const hit = bucketMap[key] || bucketMap[keyT] || { requests: 0, errors: 0 };
      traffic_series.push({
        hour: dt.toISOString().slice(11, 13) + ":00",
        requests: hit.requests,
        errors: hit.errors,
      });
    }
  }

  // Slowest & most called endpoints
  const epRows = await c.all(
    "SELECT method, path, COUNT(*) calls, ROUND(AVG(latency_ms)) avg_ms, MAX(latency_ms) max_ms, COUNT(CASE WHEN status>=400 THEN 1 END) errors FROM api_telemetry WHERE service='api' AND created_at>=datetime('now',?) GROUP BY method, path ORDER BY calls DESC LIMIT 10",
    since
  );
  const endpoints = epRows.map((e) => ({
    endpoint: `${e.method} ${e.path}`,
    calls: e.calls,
    p95_ms: Math.round((Number(e.avg_ms || 0) + Number(e.max_ms || 0)) / 2),
    error_rate_pct: e.calls > 0 ? Math.round((e.errors / e.calls) * 10000) / 100 : 0,
  }));

  // Frontend client errors from analytics_events
  const errRows = await c.all(
    "SELECT screen, platform, properties, COUNT(*) hits, COUNT(DISTINCT COALESCE(user_id,session_id)) users, MAX(created_at) last_seen FROM analytics_events WHERE event_name='client_error' AND created_at>=datetime('now',?) GROUP BY screen, platform, properties ORDER BY last_seen DESC LIMIT 12",
    since
  );
  const client_errors = errRows.map((er) => {
    const p = pj(er.properties, {});
    return {
      message: String(p.message || p.error || "ClientException").slice(0, 120),
      platform: er.platform || "web",
      screen: er.screen || "/",
      users: er.users,
      hits: er.hits,
      last_seen: er.last_seen,
    };
  });

  const rules = await c.all("SELECT key, label, description, enabled, recipient_email, updated_at FROM alert_rules ORDER BY key");

  return {
    hours,
    services: {
      workers: { status: uptimePct >= 99 ? "operational" : "degraded", uptime_pct: uptimePct, avg_latency_ms: Math.round(apiAgg.avg_ms || 0), total_requests: apiAgg.total, error_rate_pct: apiAgg.total > 0 ? Math.round((apiAgg.err_all / apiAgg.total) * 10000) / 100 : 0 },
      d1: { status: "healthy", ping_ms: d1PingMs },
      termii: { status: termiiAgg.total === 0 || termiiAgg.failed / termiiAgg.total < 0.05 ? "operational" : "warning", delivered_pct: termiiAgg.total > 0 ? Math.round(((termiiAgg.total - termiiAgg.failed) / termiiAgg.total) * 1000) / 10 : 100, failed: termiiAgg.failed, total: termiiAgg.total, configured: Boolean(c.env.TERMII_API_KEY) },
      brevo: { status: brevoAgg.total === 0 || brevoAgg.failed / brevoAgg.total < 0.05 ? "operational" : "warning", delivered_pct: brevoAgg.total > 0 ? Math.round(((brevoAgg.total - brevoAgg.failed) / brevoAgg.total) * 1000) / 10 : 100, failed: brevoAgg.failed, total: brevoAgg.total, configured: Boolean(c.env.BREVO_API_KEY) },
      cloudinary: { status: c.env.CLOUDINARY_CLOUD_NAME ? "operational" : "warning", success_pct: uploadAgg.total > 0 ? Math.round(((uploadAgg.total - uploadAgg.failed) / uploadAgg.total) * 1000) / 10 : 100, uploads: uploadAgg.total },
    },
    traffic_series,
    endpoints,
    client_errors,
    alert_rules: rules.map((r) => ({ ...r, enabled: Boolean(r.enabled) })),
  };
});

r("PUT", "/api/admin/health/alerts/:key", "admin", "Phase 2: Toggle an automated Brevo alert rule", { enabled: true }, async (c) => {
  const rule = await c.one("SELECT key FROM alert_rules WHERE key=?", c.params.key);
  if (!rule) bad("Alert rule not found", 404);
  const enabled = c.body?.enabled ? 1 : 0;
  await c.run("UPDATE alert_rules SET enabled=?, updated_at=datetime('now') WHERE key=?", enabled, rule.key);
  await auditLog(c, "alert_rule_toggled", "alert_rule", rule.key, `Set enabled=${Boolean(enabled)}`);
  return { ok: true, key: rule.key, enabled: Boolean(enabled) };
});

async function buildAndSendDailySummary(env) {
  await ensureSchemaUpgrades(env.DB);
  const one = (s, ...a) => env.DB.prepare(s).bind(...a).first();
  const rule = await one("SELECT enabled, recipient_email FROM alert_rules WHERE key='daily_summary_9pm'");
  const to = rule?.recipient_email || MAIN_ADMIN_EMAIL;
  const policy = await getCommissionPolicy(env.DB, env);
  const pct = policy.launch_free_mode ? 0 : policy.commission_pct;

  const signups24h = (await one("SELECT COUNT(*) t FROM users WHERE role!='admin' AND created_at>=datetime('now','-1 days')")).t;
  const bookings24h = (await one("SELECT COUNT(*) t FROM bookings WHERE created_at>=datetime('now','-1 days')")).t;
  const gmv24h = (await one("SELECT COALESCE(SUM(amount),0) t FROM payments WHERE status='confirmed' AND kind='client_payment' AND created_at>=datetime('now','-1 days')")).t;
  const pendingPay = (await one("SELECT COUNT(*) t FROM payments WHERE status='pending'")).t;
  const openSalons = (await one("SELECT COUNT(*) t FROM businesses WHERE is_open!=0 AND COALESCE(suspended,0)=0")).t;
  const err5xx = (await one("SELECT COUNT(*) t FROM api_telemetry WHERE service='api' AND status>=500 AND created_at>=datetime('now','-1 days')")).t;

  const html =
    `<div style="font-family:Inter,Arial,sans-serif;color:#000814;max-width:560px;line-height:1.6">` +
    `<h2 style="margin:0 0 8px">TREND Daily Executive Summary (9:00 PM WAT)</h2>` +
    `<p style="color:#606066;margin:0 0 16px">Last 24 hours snapshot across Clients, Salons &amp; Staff</p>` +
    `<table style="width:100%;border-collapse:collapse;font-size:14px">` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">New Signups (24h)</td><td style="text-align:right;font-weight:700;border-bottom:1px solid #EBEBF5">${signups24h}</td></tr>` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">Bookings Created (24h)</td><td style="text-align:right;font-weight:700;border-bottom:1px solid #EBEBF5">${bookings24h}</td></tr>` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">Confirmed GMV (24h)</td><td style="text-align:right;font-weight:700;border-bottom:1px solid #EBEBF5">₦${Math.round(gmv24h).toLocaleString()}</td></tr>` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">TREND ${pct}% Revenue (24h)</td><td style="text-align:right;font-weight:700;color:#0C790C;border-bottom:1px solid #EBEBF5">₦${Math.round((gmv24h * pct) / 100).toLocaleString()}</td></tr>` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">Pending Payment Proofs</td><td style="text-align:right;font-weight:700;border-bottom:1px solid #EBEBF5">${pendingPay}</td></tr>` +
    `<tr><td style="padding:8px 0;border-bottom:1px solid #EBEBF5">Live Open Salons</td><td style="text-align:right;font-weight:700;border-bottom:1px solid #EBEBF5">${openSalons}</td></tr>` +
    `<tr><td style="padding:8px 0">Worker 5xx Errors (24h)</td><td style="text-align:right;font-weight:700;color:${err5xx > 0 ? "#CC2929" : "#0C790C"}">${err5xx}</td></tr>` +
    `</table>` +
    `<p style="margin-top:16px"><a href="https://trend-admin-console.trend-api.workers.dev" style="color:#000814;font-weight:600">Open TREND Admin Console →</a></p></div>`;

  const delivery = await sendEmail(env, to, "TREND Daily Executive Summary", html);
  return { delivery, recipient: to };
}

async function evaluateThresholdAlerts(env) {
  await ensureSchemaUpgrades(env.DB);
  const all = async (s, ...a) => (await env.DB.prepare(s).bind(...a).all()).results;
  const one = (s, ...a) => env.DB.prepare(s).bind(...a).first();
  const rules = await all("SELECT * FROM alert_rules WHERE enabled=1");
  const alerts = [];

  for (const r of rules) {
    if (r.key === "worker_5xx_spike") {
      const cnt = (await one("SELECT COUNT(*) t FROM api_telemetry WHERE service='api' AND status>=500 AND created_at>=datetime('now','-1 hours')")).t;
      if (cnt > 10) alerts.push({ to: r.recipient_email || MAIN_ADMIN_EMAIL, subject: "[TREND ALERT] Worker 5xx Error Spike", body: `${cnt} server 5xx errors occurred in the last hour.` });
    } else if (r.key === "termii_otp_delivery") {
      const agg = await one("SELECT COUNT(*) total, COUNT(CASE WHEN status>=400 THEN 1 END) failed FROM api_telemetry WHERE service='termii' AND created_at>=datetime('now','-1 hours')");
      if (agg.total >= 5 && agg.failed / agg.total > 0.05) {
        alerts.push({ to: r.recipient_email || MAIN_ADMIN_EMAIL, subject: "[TREND ALERT] Termii SMS OTP Delivery Degradation", body: `${agg.failed} of ${agg.total} SMS OTPs failed in the last hour.` });
      }
    } else if (r.key === "payment_failure_rate") {
      const agg = await one("SELECT COUNT(*) total, COUNT(CASE WHEN status IN ('unsuccessful','incomplete') THEN 1 END) failed FROM payments WHERE created_at>=datetime('now','-1 hours')");
      if (agg.total >= 5 && agg.failed / agg.total > 0.05) {
        alerts.push({ to: r.recipient_email || MAIN_ADMIN_EMAIL, subject: "[TREND ALERT] Elevated Payment Failure Rate", body: `${agg.failed} of ${agg.total} payments failed or were incomplete in the last hour.` });
      }
    }
  }
  for (const a of alerts) {
    await sendEmail(env, a.to, a.subject, `<p>${escHtml(a.body)}</p><p><a href="https://trend-admin-console.trend-api.workers.dev">Inspect System Health →</a></p>`);
  }
  return alerts.length;
}

r("POST", "/api/admin/health/send-summary", "admin", "Phase 2: Send an on-demand Executive Summary digest via Brevo", null, async (c) => {
  await auditLog(c, "summary_sent", "alert", "daily_summary_9pm", "Manual executive summary triggered");
  return buildAndSendDailySummary(c.env);
});

// 12. Bookings Explorer & Admin Audit Log
r("GET", "/api/admin/bookings", "admin", "List and filter platform bookings with client, salon, staff & service details", null, async (c) => {
  const status = String(c.q.get("status") || "all").toLowerCase();
  const q = String(c.q.get("q") || "").trim().toLowerCase();

  const summary = await c.one(
    "SELECT COUNT(*) total, " +
      "COUNT(CASE WHEN status='pending' THEN 1 END) pending, " +
      "COUNT(CASE WHEN status='upcoming' THEN 1 END) upcoming, " +
      "COUNT(CASE WHEN status='awaiting_arrival' THEN 1 END) awaiting_arrival, " +
      "COUNT(CASE WHEN status='in_progress' THEN 1 END) in_progress, " +
      "COUNT(CASE WHEN status='completed' THEN 1 END) completed, " +
      "COUNT(CASE WHEN status IN ('cancelled','declined') THEN 1 END) cancelled " +
      "FROM bookings"
  );

  const validStatuses = ["pending", "upcoming", "awaiting_arrival", "in_progress", "completed", "cancelled", "declined"];
  const statusWhere = status === "cancelled"
    ? " WHERE bk.status IN ('cancelled','declined')"
    : validStatuses.includes(status)
    ? " WHERE bk.status=?"
    : "";
  const statusArgs = status !== "cancelled" && validStatuses.includes(status) ? [status] : [];

  const rows = await c.all(
    "SELECT bk.id, bk.client_id, bk.business_id, bk.date, bk.start_time, bk.end_time, bk.price, bk.status, bk.appointment_type, bk.notes, bk.started_at, bk.completed_at, bk.client_approved, bk.created_at, " +
      "cu.name client_name, cu.phone client_phone, cu.email client_email, " +
      "bz.name salon_name, bz.city salon_city, bz.owner_id salon_owner_id, " +
      "st.name staff_name, s.name service_name " +
      "FROM bookings bk " +
      "LEFT JOIN users cu ON cu.id=bk.client_id " +
      "LEFT JOIN businesses bz ON bz.id=bk.business_id " +
      "LEFT JOIN staff st ON st.id=bk.staff_id " +
      "LEFT JOIN services s ON s.id=bk.service_id" +
      statusWhere + " ORDER BY bk.created_at DESC LIMIT 200",
    ...statusArgs
  );

  // Red-flagged salons: 3+ business-initiated cancellations/declines (for manual fine monitoring)
  const red_flagged_businesses = await c.all(
    "SELECT bz.id business_id, bz.name salon_name, bz.city, bz.owner_id, " +
      "u.name owner_name, u.phone owner_phone, u.email owner_email, " +
      "COUNT(bk.id) cancel_count " +
      "FROM bookings bk " +
      "JOIN businesses bz ON bz.id=bk.business_id " +
      "LEFT JOIN users u ON u.id=bz.owner_id " +
      "WHERE (bk.status='declined' OR (bk.status='cancelled' AND (bk.notes NOT LIKE '%[cancelled_by:client]%' OR bk.notes IS NULL))) " +
      "GROUP BY bz.id HAVING COUNT(bk.id) >= 3 ORDER BY cancel_count DESC LIMIT 50"
  );

  const items = q
    ? rows.filter((r) => `${r.client_name || ""} ${r.salon_name || ""} ${r.service_name || ""} ${r.staff_name || ""} ${r.date || ""} ${r.id}`.toLowerCase().includes(q))
    : rows;

  return { summary, items, red_flagged_businesses };
});

r("POST", "/api/admin/bookings/:id/cancel", "admin", "Force-cancel a booking as Admin", { reason: "Cancelled by admin" }, async (c) => {
  const bk = await c.one("SELECT id, client_id, business_id, status FROM bookings WHERE id=?", c.params.id);
  if (!bk) bad("Booking not found", 404);
  if (bk.status === "cancelled") return { ok: true, id: bk.id, status: "cancelled" };
  const reason = String(c.body?.reason || "Cancelled by TREND Admin").slice(0, 200);
  await c.run("UPDATE bookings SET status='cancelled', notes=?, updated_at=datetime('now') WHERE id=?", reason, bk.id);
  await auditLog(c, "booking_cancelled", "booking", bk.id, reason);
  if (bk.client_id) {
    await notify(c, bk.client_id, "booking_cancelled", "Booking Cancelled", reason);
  }
  return { ok: true, id: bk.id, status: "cancelled" };
});

r("GET", "/api/admin/audit-logs", "admin", "Inspect recent admin actions for accountability", null, async (c) => {
  const limit = Math.max(10, Math.min(200, parseInt(c.q.get("limit") || "100", 10) || 100));
  const q = String(c.q.get("q") || "").trim().toLowerCase();
  const rows = await c.all("SELECT * FROM admin_audit_logs ORDER BY created_at DESC LIMIT ?", limit);
  const items = q
    ? rows.filter((r) => `${r.admin_email || ""} ${r.action || ""} ${r.target_type || ""} ${r.details || ""}`.toLowerCase().includes(q))
    : rows;
  return { total: items.length, items };
});

// 13. Admin <-> In-App Messaging & Broadcasts (Unified TREND Support Identity)
async function resolveSupportPeer(c, rawId) {
  let targetId = String(rawId || "").trim();
  if (!targetId) bad("Recipient id is required", 400);
  const bizById = await c.one(
    "SELECT b.id,b.owner_id,b.name,b.city,b.logo,b.is_open,p.account_number FROM businesses b LEFT JOIN payouts p ON p.business_id=b.id WHERE b.id=?",
    targetId
  );
  if (bizById?.owner_id) targetId = bizById.owner_id;

  const u = await c.one("SELECT id,name,email,phone,image,role FROM users WHERE id=?", targetId);
  if (u) {
    const bizRow = u.role === "business"
      ? (bizById || await c.one("SELECT b.id,b.owner_id,b.name,b.city,b.logo,b.is_open,p.account_number FROM businesses b LEFT JOIN payouts p ON p.business_id=b.id WHERE b.owner_id=?", u.id))
      : null;
    let svcCount = 0;
    if (bizRow) {
      const sc = await c.one("SELECT COUNT(*) c FROM services WHERE business_id=? AND active=1", bizRow.id);
      svcCount = Number(sc?.c || 0);
    }
    return {
      peer_id: u.id,
      name: bizRow?.name || u.name || u.email || u.phone || "TREND User",
      owner_name: bizRow ? (u.name || u.email || "") : "",
      role: bizRow ? "business" : (u.role || "client"),
      business_id: bizRow?.id || null,
      city: bizRow?.city || "",
      phone: u.phone || "",
      email: u.email || "",
      image: bizRow?.logo || u.image || null,
      is_dormant: bizRow ? svcCount === 0 : false,
      bank_connected: bizRow ? Boolean(bizRow.account_number) : false,
    };
  }

  const st = await c.one(
    "SELECT s.id,s.name,s.email,s.phone,s.image,s.title staff_role,s.business_id,b.name business_name,b.city FROM staff s LEFT JOIN businesses b ON b.id=s.business_id WHERE s.id=?",
    targetId
  );
  if (st) {
    return {
      peer_id: st.id,
      name: st.name || "Staff Member",
      owner_name: st.business_name ? `${st.staff_role || "Staff"} @ ${st.business_name}` : (st.staff_role || "Staff"),
      role: "staff",
      business_id: st.business_id || null,
      city: st.city || "",
      phone: st.phone || "",
      email: st.email || "",
      image: st.image || null,
      is_dormant: false,
      bank_connected: false,
    };
  }

  return null;
}

async function notifyAdminMessage(c, userId, title, body, { sendEmailFlag = false, sendSmsFlag = false } = {}) {
  const u = await c.one("SELECT email,phone,settings FROM users WHERE id=?", userId)
    || await c.one("SELECT email,phone,'{}' settings FROM staff WHERE id=?", userId);
  const notifId = uid();
  await c.run(
    "INSERT INTO notifications(id,user_id,type,title,body,delivery) VALUES(?,?,?,?,?,?)",
    notifId, userId, "admin_message", title, body, "in_app"
  ).catch(() => {});

  const channels = ["in_app"];
  const tasks = [
    (async () => {
      const pushSummary = await deliverUserWebPush(c, userId, "admin_message", title, body, { enforcePref: false });
      if (pushSummary.sent > 0) channels.push("push:sent");
      else if (pushSummary.failed > 0) channels.push("push:failed:" + (pushSummary.reason || "error"));
    })(),
  ];
  if (u) {
    if (sendSmsFlag && u.phone) {
      tasks.push(
        (async () => {
          const r = await sendSMS(c.env, u.phone, `${title}: ${body}`);
          channels.push("sms:" + r);
        })()
      );
    }
    if (sendEmailFlag && u.email) {
      tasks.push(
        (async () => {
          const r = await sendEmail(
            c.env,
            u.email,
            title,
            `<div style="font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;color:#000814;">` +
              `<h2 style="margin:0 0 12px;font-size:18px;">${escHtml(title)}</h2>` +
              `<p style="margin:0 0 16px;line-height:1.6;white-space:pre-line;">${escHtml(body)}</p>` +
              `<p style="font-size:12px;color:#606066;">Reply directly inside your TREND app Messages inbox.</p>` +
            `</div>`
          );
          channels.push("email:" + r);
        })()
      );
    }
  }
  await Promise.allSettled(tasks);
  await c.run("UPDATE notifications SET delivery=? WHERE id=?", channels.join(","), notifId).catch(() => {});
  return channels.join(",");
}

async function resolveBroadcastRecipients(c, segment, cityFilter = "all") {
  const city = String(cityFilter || "all").trim().toLowerCase();
  const seen = new Set();
  const recipients = [];
  const pushRecip = (id, label, role, recCity) => {
    if (!id || seen.has(id)) return;
    if (city !== "all" && !String(recCity || "").toLowerCase().includes(city)) return;
    seen.add(id);
    recipients.push({ peer_id: id, name: label || "TREND User", role, city: recCity || "" });
  };

  if (segment === "dormant_salons" || segment === "missing_bank" || segment === "all_salons") {
    const rows = await c.all(
      "SELECT b.id, b.owner_id, b.name, b.city, p.account_number, " +
        "(SELECT COUNT(*) FROM services s WHERE s.business_id=b.id AND s.active=1) svc_count " +
        "FROM businesses b LEFT JOIN payouts p ON p.business_id=b.id WHERE b.owner_id IS NOT NULL"
    );
    for (const r of rows) {
      if (segment === "dormant_salons" && Number(r.svc_count || 0) > 0) continue;
      if (segment === "missing_bank" && r.account_number) continue;
      pushRecip(r.owner_id, r.name, "business", r.city);
    }
  } else if (segment === "all_clients") {
    const rows = await c.all("SELECT id, name, email FROM users WHERE role='client'");
    for (const r of rows) pushRecip(r.id, r.name || r.email, "client", "");
  } else if (segment === "all_staff") {
    const rows = await c.all("SELECT s.id, s.name, b.city FROM staff s LEFT JOIN businesses b ON b.id=s.business_id");
    for (const r of rows) pushRecip(r.id, r.name, "staff", r.city);
  } else {
    bad("Invalid segment. Use dormant_salons, missing_bank, all_salons, all_clients, or all_staff", 400);
  }

  return recipients;
}

r("GET", "/api/admin/messages/conversations", "admin", "List all TREND Support conversations with unread reply counts, report flags, and tab counts", null, async (c) => {
  const q = String(c.q.get("q") || "").trim().toLowerCase();
  const roleFilter = String(c.q.get("role") || "all").trim().toLowerCase();

  const rows = await c.all(
    "SELECT CASE WHEN sender_id=?1 THEN recipient_id ELSE sender_id END peer, " +
      "MAX(created_at) last_at, " +
      "SUM(CASE WHEN recipient_id=?1 AND is_read=0 THEN 1 ELSE 0 END) unread " +
      "FROM messages WHERE sender_id=?1 OR recipient_id=?1 GROUP BY peer ORDER BY last_at DESC LIMIT 250",
    SUPPORT_SENDER_ID
  );

  // Open & total reports grouped by reporter_id across support_reports + review_reports
  const srRows = await c.all("SELECT reporter_id, status, reason, category, created_at FROM support_reports ORDER BY created_at DESC LIMIT 500");
  const rrRows = await c.all("SELECT reporter_id, status, reason, created_at FROM review_reports ORDER BY created_at DESC LIMIT 500");
  const reportStats = new Map();
  const addReportStat = (repId, status, reason, category) => {
    if (!repId) return;
    const prev = reportStats.get(repId) || { open: 0, total: 0, latest_reason: "", latest_category: "" };
    prev.total += 1;
    if (status === "pending") prev.open += 1;
    if (!prev.latest_reason && reason) {
      prev.latest_reason = reason;
      prev.latest_category = category || "report";
    }
    reportStats.set(repId, prev);
  };
  for (const r of srRows) addReportStat(r.reporter_id, r.status, r.reason, r.category);
  for (const r of rrRows) addReportStat(r.reporter_id, r.status, r.reason, "review_report");

  const teamUnreadRow = await c.one(
    "SELECT COUNT(*) t FROM admin_team_messages WHERE recipient_admin_id=? AND is_read=0",
    c.user.sub
  );
  const teamUnread = Number(teamUnreadRow?.t || 0);

  const items = [];
  let totalUnread = 0;
  const unreadByPeer = {};
  const counts = { all: 0, unread: 0, reports: 0, client: 0, business: 0, staff: 0, team_unread: teamUnread };

  for (const row of rows) {
    const peer = await resolveSupportPeer(c, row.peer);
    const last = await c.one(
      "SELECT id,sender_id,body,media_url,created_at FROM messages WHERE (sender_id=?1 AND recipient_id=?2) OR (sender_id=?2 AND recipient_id=?1) ORDER BY created_at DESC LIMIT 1",
      SUPPORT_SENDER_ID,
      row.peer
    );
    const unread = Number(row.unread || 0);
    totalUnread += unread;
    if (unread > 0) {
      unreadByPeer[row.peer] = unread;
      if (peer?.business_id) unreadByPeer[peer.business_id] = unread;
    }

    const rStat = reportStats.get(row.peer) || { open: 0, total: 0, latest_reason: "", latest_category: "" };
    const roleVal = peer?.role || "client";
    counts.all += 1;
    if (unread > 0) counts.unread += 1;
    if (rStat.total > 0) counts.reports += 1;
    if (roleVal === "business") counts.business += 1;
    else if (roleVal === "staff") counts.staff += 1;
    else counts.client += 1;

    const entry = {
      peer_id: row.peer,
      business_id: peer?.business_id || null,
      name: peer?.name || "Removed User",
      owner_name: peer?.owner_name || "",
      role: roleVal,
      city: peer?.city || "",
      phone: peer?.phone || "",
      email: peer?.email || "",
      image: peer?.image || null,
      is_dormant: !!peer?.is_dormant,
      open_reports_count: rStat.open,
      total_reports_count: rStat.total,
      latest_report_reason: rStat.latest_reason || null,
      last_message: last?.body || (last?.media_url ? "Photo attachment" : ""),
      last_from_admin: last?.sender_id === SUPPORT_SENDER_ID,
      last_at: row.last_at,
      unread,
    };

    if (roleFilter === "unread" && unread === 0) continue;
    if (roleFilter === "reports" && rStat.total === 0) continue;
    if (["business", "client", "staff"].includes(roleFilter) && entry.role !== roleFilter) continue;
    if (q && !`${entry.name} ${entry.owner_name} ${entry.city} ${entry.phone} ${entry.email} ${entry.last_message} ${entry.latest_report_reason || ""}`.toLowerCase().includes(q)) continue;
    items.push(entry);
  }

  return { total_unread: totalUnread + teamUnread, support_unread: totalUnread, team_unread: teamUnread, counts, unread_by_peer: unreadByPeer, items };
});

r("GET", "/api/admin/messages/thread", "admin", "Load 2-way TREND Support chat thread with one salon, client, or staff member plus any open reports", null, async (c) => {
  const rawWith = c.q.get("with");
  if (!rawWith) bad("with parameter required", 400);
  const peer = await resolveSupportPeer(c, rawWith);
  const peerId = peer?.peer_id || String(rawWith);

  await c.run(
    "UPDATE messages SET is_read=1 WHERE sender_id=? AND recipient_id=? AND is_read=0",
    peerId,
    SUPPORT_SENDER_ID
  );

  const msgs = await c.all(
    "SELECT m.id, m.sender_id, m.recipient_id, m.body, m.media_url, m.is_read, m.created_at, " +
      "am.admin_name, am.admin_email, am.broadcast_id, am.channels " +
      "FROM messages m LEFT JOIN admin_message_meta am ON am.message_id=m.id " +
      "WHERE (m.sender_id=?1 AND m.recipient_id=?2) OR (m.sender_id=?2 AND m.recipient_id=?1) " +
      "ORDER BY m.created_at ASC LIMIT 300",
    SUPPORT_SENDER_ID,
    peerId
  );

  const openSupportReports = await c.all(
    "SELECT id, category, target_type, target_id, target_name, reason, details, status, created_at FROM support_reports WHERE reporter_id=? AND status='pending' ORDER BY created_at DESC LIMIT 10",
    peerId
  );
  const openReviewReports = await c.all(
    "SELECT rr.id, 'review_report' category, 'review' target_type, rr.review_id target_id, COALESCE(cu.name, 'Client Review') target_name, rr.reason, rr.details, rr.status, rr.created_at " +
      "FROM review_reports rr LEFT JOIN reviews r ON r.id=rr.review_id LEFT JOIN users cu ON cu.id=r.client_id " +
      "WHERE rr.reporter_id=? AND rr.status='pending' ORDER BY rr.created_at DESC LIMIT 10",
    peerId
  );

  return {
    peer: peer || {
      peer_id: peerId,
      name: "Removed Account",
      owner_name: "",
      role: "client",
      business_id: null,
      city: "",
      phone: "",
      email: "",
      image: null,
      is_dormant: false,
      bank_connected: false,
    },
    open_reports: [
      ...openSupportReports.map((r) => ({ ...r, kind: "support_report" })),
      ...openReviewReports.map((r) => ({ ...r, kind: "review_report" })),
    ],
    messages: msgs.map((m) => ({
      id: m.id,
      body: m.body || "",
      media_url: m.media_url || null,
      from_admin: m.sender_id === SUPPORT_SENDER_ID,
      is_read: !!m.is_read,
      admin_name: m.admin_name || null,
      admin_email: m.admin_email || null,
      broadcast_id: m.broadcast_id || null,
      channels: m.channels || "in_app",
      created_at: m.created_at,
    })),
  };
});

r("GET", "/api/admin/messages/search-peers", "admin", "Search salons, clients, and staff to start a new TREND Support chat", null, async (c) => {
  const q = String(c.q.get("q") || "").trim().toLowerCase();
  const salons = await c.all(
    "SELECT b.id, b.owner_id, b.name, b.city, b.logo, u.name owner_name, u.phone, u.email " +
      "FROM businesses b LEFT JOIN users u ON u.id=b.owner_id WHERE b.owner_id IS NOT NULL ORDER BY b.created_at DESC LIMIT 100"
  );
  const clients = await c.all(
    "SELECT id, name, phone, email, image FROM users WHERE role='client' ORDER BY created_at DESC LIMIT 100"
  );
  const staffRows = await c.all(
    "SELECT s.id, s.name, s.phone, s.email, s.image, s.title, b.name business_name, b.city " +
      "FROM staff s LEFT JOIN businesses b ON b.id=s.business_id ORDER BY s.name ASC LIMIT 100"
  );

  const all = [
    ...salons.map((b) => ({
      id: b.owner_id,
      name: b.name || "Salon",
      subtitle: [b.owner_name, b.city, b.phone || b.email].filter(Boolean).join(" • "),
      role: "business",
      image: b.logo || null,
    })),
    ...clients.map((u) => ({
      id: u.id,
      name: u.name || u.email || u.phone || "Client",
      subtitle: [u.phone, u.email].filter(Boolean).join(" • ") || "Client",
      role: "client",
      image: u.image || null,
    })),
    ...staffRows.map((s) => ({
      id: s.id,
      name: s.name || "Staff Member",
      subtitle: [s.title || "Staff", s.business_name, s.city].filter(Boolean).join(" • "),
      role: "staff",
      image: s.image || null,
    })),
  ];

  const items = q
    ? all.filter((x) => `${x.name} ${x.subtitle} ${x.role}`.toLowerCase().includes(q))
    : all;

  return { items: items.slice(0, 40) };
});

// 14. Internal Admin-to-Admin Team Chat (Main Admin & Sub-Admins)
r("GET", "/api/admin/team/conversations", "admin", "List TREND Admin team members and internal chat previews", null, async (c) => {
  const admins = await c.all(
    "SELECT id, name, email, is_main_admin, active FROM admin_accounts WHERE active=1 AND id!=? ORDER BY is_main_admin DESC, name ASC",
    c.user.sub
  );
  const items = [];
  let totalUnread = 0;
  for (const a of admins) {
    const last = await c.one(
      "SELECT id, sender_admin_id, body, media_url, created_at FROM admin_team_messages " +
        "WHERE (sender_admin_id=?1 AND recipient_admin_id=?2) OR (sender_admin_id=?2 AND recipient_admin_id=?1) " +
        "ORDER BY created_at DESC LIMIT 1",
      c.user.sub,
      a.id
    );
    const ur = await c.one(
      "SELECT COUNT(*) t FROM admin_team_messages WHERE sender_admin_id=? AND recipient_admin_id=? AND is_read=0",
      a.id,
      c.user.sub
    );
    const unread = Number(ur?.t || 0);
    totalUnread += unread;
    items.push({
      admin_id: a.id,
      name: a.name || a.email,
      email: a.email,
      is_main_admin: !!a.is_main_admin,
      last_message: last?.body || (last?.media_url ? "Photo attachment" : ""),
      last_from_me: last?.sender_admin_id === c.user.sub,
      last_at: last?.created_at || null,
      unread,
    });
  }
  items.sort((x, y) => String(y.last_at || "").localeCompare(String(x.last_at || "")));
  return { total_unread: totalUnread, items };
});

r("GET", "/api/admin/team/thread", "admin", "Load internal admin-to-admin chat thread", null, async (c) => {
  const otherId = String(c.q.get("with") || "").trim();
  if (!otherId) bad("with parameter required", 400);
  const peer = await c.one("SELECT id, name, email, is_main_admin FROM admin_accounts WHERE id=?", otherId);
  if (!peer) bad("Admin account not found", 404);

  await c.run(
    "UPDATE admin_team_messages SET is_read=1 WHERE sender_admin_id=? AND recipient_admin_id=? AND is_read=0",
    peer.id,
    c.user.sub
  );

  const rows = await c.all(
    "SELECT id, sender_admin_id, recipient_admin_id, body, media_url, is_read, created_at FROM admin_team_messages " +
      "WHERE (sender_admin_id=?1 AND recipient_admin_id=?2) OR (sender_admin_id=?2 AND recipient_admin_id=?1) " +
      "ORDER BY created_at ASC LIMIT 300",
    c.user.sub,
    peer.id
  );

  return {
    peer: {
      admin_id: peer.id,
      name: peer.name || peer.email,
      email: peer.email,
      is_main_admin: !!peer.is_main_admin,
    },
    messages: rows.map((m) => ({
      id: m.id,
      body: m.body || "",
      media_url: m.media_url || null,
      from_me: m.sender_admin_id === c.user.sub,
      is_read: !!m.is_read,
      created_at: m.created_at,
    })),
  };
});

r("POST", "/api/admin/team/send", "admin", "Send an internal message to another TREND Admin", { to: "ADMIN_ID", body: "Hey team!" }, async (c) => {
  need(c.body, "to");
  const toId = String(c.body.to || "").trim();
  if (toId === c.user.sub) bad("Cannot message yourself", 400);
  const body = String(c.body.body || "").trim();
  const mediaUrl = c.body.media_url ? String(c.body.media_url).trim() : null;
  if (!body && !mediaUrl) bad("Message text or image is required", 400);

  const peer = await c.one("SELECT id, name, email FROM admin_accounts WHERE id=? AND active=1", toId);
  if (!peer) bad("Admin account not found or inactive", 404);

  const id = uid();
  await c.run(
    "INSERT INTO admin_team_messages(id,sender_admin_id,recipient_admin_id,body,media_url,is_read) VALUES(?,?,?,?,?,0)",
    id, c.user.sub, peer.id, body, mediaUrl
  );

  return S({
    id,
    body,
    media_url: mediaUrl,
    from_me: true,
    is_read: false,
    created_at: new Date().toISOString().replace("T", " ").slice(0, 19),
  }, 201);
});

r("POST", "/api/admin/messages/send", "admin", "Send a 1-to-1 TREND Support message to a salon owner, client, or staff member", { to: "USER_OR_BUSINESS_ID", body: "Hello from TREND!" }, async (c) => {
  need(c.body, "to");
  const body = String(c.body.body || "").trim();
  const mediaUrl = c.body.media_url ? String(c.body.media_url).trim() : null;
  if (!body && !mediaUrl) bad("Message text or image is required", 400);

  const peer = await resolveSupportPeer(c, c.body.to);
  if (!peer) bad("Recipient account not found", 404);

  const sendEmailFlag = !!c.body.send_email;
  const sendSmsFlag = !!c.body.send_sms;
  const msgId = uid();

  const adminRow = await c.one("SELECT name,email FROM admin_accounts WHERE id=?", c.user.sub);
  const adminName = adminRow?.name || "TREND Admin";
  const adminEmail = adminRow?.email || c.user.email || "";

  await c.run(
    "INSERT INTO messages(id,sender_id,recipient_id,body,media_url,is_read) VALUES(?,?,?,?,?,0)",
    msgId, SUPPORT_SENDER_ID, peer.peer_id, body, mediaUrl
  );

  const channels = ["in_app", ...(sendEmailFlag ? ["email"] : []), ...(sendSmsFlag ? ["sms"] : [])].join(",");
  await c.run(
    "INSERT INTO admin_message_meta(message_id,admin_id,admin_name,admin_email,broadcast_id,channels) VALUES(?,?,?,?,?,?)",
    msgId, c.user.sub, adminName, adminEmail, "", channels
  );

  const notifBody = body || "Sent you a photo attachment";
  c.ctx.waitUntil(
    notifyAdminMessage(c, peer.peer_id, "Message from TREND Support", notifBody, { sendEmailFlag, sendSmsFlag })
  );

  await auditLog(
    c,
    "message_sent",
    peer.role,
    peer.peer_id,
    `To ${peer.name} (${channels}): ${(body || "[Image]").slice(0, 120)}`
  );

  return S({
    id: msgId,
    peer_id: peer.peer_id,
    body,
    media_url: mediaUrl,
    from_admin: true,
    admin_name: adminName,
    admin_email: adminEmail,
    channels,
    created_at: new Date().toISOString().replace("T", " ").slice(0, 19),
  }, 201);
});

r("GET", "/api/admin/messages/broadcast", "admin", "Preview broadcast recipient count and fetch recent broadcast history", null, async (c) => {
  const segment = String(c.q.get("segment") || "dormant_salons");
  const city = String(c.q.get("city") || "all");
  const recipients = await resolveBroadcastRecipients(c, segment, city);
  const history = await c.all("SELECT * FROM admin_broadcasts ORDER BY created_at DESC LIMIT 15");
  return {
    segment,
    city,
    count: recipients.length,
    sample: recipients.slice(0, 6),
    history,
  };
});

r("POST", "/api/admin/messages/broadcast", "admin", "Send a TREND Support broadcast message to a targeted segment", { segment: "dormant_salons", body: "Publish your first service on TREND!" }, async (c) => {
  need(c.body, "segment");
  const segment = String(c.body.segment || "");
  const city = String(c.body.city || "all");
  const body = String(c.body.body || "").trim();
  const mediaUrl = c.body.media_url ? String(c.body.media_url).trim() : null;
  if (!body && !mediaUrl) bad("Message text or image is required", 400);

  const recipients = await resolveBroadcastRecipients(c, segment, city);
  if (recipients.length === 0) bad("No recipients match this segment and city filter", 400);

  const sendEmailFlag = !!c.body.send_email;
  const sendSmsFlag = !!c.body.send_sms;
  const channels = ["in_app", ...(sendEmailFlag ? ["email"] : []), ...(sendSmsFlag ? ["sms"] : [])].join(",");

  const adminRow = await c.one("SELECT name,email FROM admin_accounts WHERE id=?", c.user.sub);
  const adminName = adminRow?.name || "TREND Admin";
  const adminEmail = adminRow?.email || c.user.email || "";
  const broadcastId = uid();

  await c.run(
    "INSERT INTO admin_broadcasts(id,admin_id,admin_name,admin_email,segment,city,body,media_url,channels,recipient_count) VALUES(?,?,?,?,?,?,?,?,?,?)",
    broadcastId, c.user.sub, adminName, adminEmail, segment, city, body, mediaUrl, channels, recipients.length
  );

  for (const rcp of recipients) {
    const msgId = uid();
    await c.run(
      "INSERT INTO messages(id,sender_id,recipient_id,body,media_url,is_read) VALUES(?,?,?,?,?,0)",
      msgId, SUPPORT_SENDER_ID, rcp.peer_id, body, mediaUrl
    );
    await c.run(
      "INSERT INTO admin_message_meta(message_id,admin_id,admin_name,admin_email,broadcast_id,channels) VALUES(?,?,?,?,?,?)",
      msgId, c.user.sub, adminName, adminEmail, broadcastId, channels
    );
  }

  const notifBody = body || "New announcement from TREND";
  c.ctx.waitUntil(
    (async () => {
      for (const rcp of recipients) {
        try {
          await notifyAdminMessage(c, rcp.peer_id, "TREND Announcement", notifBody, { sendEmailFlag, sendSmsFlag });
        } catch { /* keep broadcasting remaining recipients */ }
      }
    })()
  );

  await auditLog(
    c,
    "broadcast_sent",
    segment,
    broadcastId,
    `Sent to ${recipients.length} recipient(s) [city=${city}, channels=${channels}]: ${(body || "[Image]").slice(0, 100)}`
  );

  return S({
    id: broadcastId,
    segment,
    city,
    recipient_count: recipients.length,
    channels,
  }, 201);
});

// 15. Dynamic Commission Policy, Unified All-Users Directory & Dropped Signup Leads
r("GET", "/api/admin/settings/commission", "admin", "Read active platform commission policy", null, async (c) => {
  return getCommissionPolicy(c.env.DB, c.env);
});

r("PUT", "/api/admin/settings/commission", "admin", "Main Admin only: update platform commission rate, free trial days, or launch free mode", { commission_pct: 5, free_trial_days: 30, launch_free_mode: false }, async (c) => {
  if (!c.admin?.is_main_admin) bad("Only the Main Admin can modify commission rates", 403);
  const current = await getCommissionPolicy(c.env.DB, c.env);
  const nextPct = c.body?.commission_pct !== undefined ? Math.max(0, Math.min(50, Number(c.body.commission_pct))) : current.commission_pct;
  const nextDays = c.body?.free_trial_days !== undefined ? Math.max(0, Math.min(365, Math.round(Number(c.body.free_trial_days)))) : current.free_trial_days;
  const nextFreeMode = c.body?.launch_free_mode !== undefined ? Boolean(c.body.launch_free_mode) : current.launch_free_mode;

  if (!Number.isFinite(nextPct) || !Number.isFinite(nextDays)) bad("Invalid numeric values", 400);

  await c.run("INSERT INTO platform_settings(key,value,updated_at) VALUES('commission_pct',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')", String(nextPct));
  await c.run("INSERT INTO platform_settings(key,value,updated_at) VALUES('free_trial_days',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')", String(nextDays));
  await c.run("INSERT INTO platform_settings(key,value,updated_at) VALUES('launch_free_mode',?,datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')", nextFreeMode ? "1" : "0");

  await auditLog(
    c,
    "commission_policy_updated",
    "platform_settings",
    "commission",
    `Rate: ${nextPct}%, Free trial: ${nextDays}d, Global free launch: ${nextFreeMode ? "ON" : "OFF"}`
  );

  return { commission_pct: nextPct, free_trial_days: nextDays, launch_free_mode: nextFreeMode };
});

r("GET", "/api/admin/users", "admin", "Unified directory of all TREND platform users (Clients, Business Owners, and Staff) with full profile details", null, async (c) => {
  const roleFilter = String(c.q.get("role") || "all").trim().toLowerCase();
  const q = String(c.q.get("q") || "").trim().toLowerCase();

  const userRows = await c.all(
    "SELECT u.id, u.role, u.name, u.email, u.phone, u.image, u.verified, u.gender, u.country, u.state, u.address, u.created_at, " +
      "bz.id salon_id, bz.name salon_name, bz.city salon_city, bz.address salon_address, po.bank_name, po.account_number, " +
      "(SELECT COUNT(*) FROM bookings bk WHERE bk.client_id=u.id) client_bookings, " +
      "(SELECT COALESCE(SUM(amount),0) FROM payments p WHERE p.payer_id=u.id AND p.status='confirmed') client_spent, " +
      "(SELECT COUNT(*) FROM bookings bk WHERE bk.business_id=bz.id) salon_bookings, " +
      "(SELECT COALESCE(SUM(amount),0) FROM payments p WHERE p.business_id=bz.id AND p.kind='client_payment' AND p.status='confirmed') salon_gmv " +
      "FROM users u LEFT JOIN businesses bz ON bz.owner_id=u.id LEFT JOIN payouts po ON po.business_id=bz.id " +
      "WHERE u.role IN ('client','business') ORDER BY u.created_at DESC LIMIT 300"
  );

  const staffRows = await c.all(
    "SELECT s.id, s.name, s.email, s.phone, s.image, s.title, s.login_code, s.onboarded, s.business_id, " +
      "bz.name salon_name, bz.city salon_city, " +
      "(SELECT COUNT(*) FROM bookings bk WHERE bk.staff_id=s.id AND bk.status='completed') completed_bookings " +
      "FROM staff s LEFT JOIN businesses bz ON bz.id=s.business_id ORDER BY s.name ASC LIMIT 300"
  );

  const droppedLeadsCount = Number((await c.one("SELECT COUNT(*) t FROM signup_leads WHERE status IN ('dropped','contacted')"))?.t || 0);

  const unified = [
    ...userRows.map((u) => ({
      id: u.id,
      kind: "user",
      role: u.role === "business" ? "business" : "client",
      name: u.name || (u.role === "business" ? u.salon_name : "") || u.email || u.phone || "Unnamed User",
      email: u.email || "",
      phone: u.phone || "",
      image: u.image || null,
      gender: u.gender || "",
      country: u.country || "",
      state: u.state || "",
      address: u.address || u.salon_address || "",
      city: u.salon_city || u.state || "",
      salon_id: u.salon_id || null,
      salon_name: u.salon_name || null,
      bank_connected: Boolean(u.bank_name && u.account_number),
      title: u.role === "business" ? "Salon Owner" : "Client",
      verified: Boolean(u.verified),
      onboarded: true,
      bookings_count: u.role === "business" ? Number(u.salon_bookings || 0) : Number(u.client_bookings || 0),
      total_amount: u.role === "business" ? Number(u.salon_gmv || 0) : Number(u.client_spent || 0),
      created_at: u.created_at,
    })),
    ...staffRows.map((s) => ({
      id: s.id,
      kind: "staff",
      role: "staff",
      name: s.name || "Staff Member",
      email: s.email || "",
      phone: s.phone || "",
      image: s.image || null,
      gender: "",
      country: "",
      state: "",
      address: "",
      city: s.salon_city || "",
      salon_id: s.business_id || null,
      salon_name: s.salon_name || null,
      bank_connected: false,
      title: s.title || "Specialist",
      verified: Boolean(s.onboarded),
      onboarded: Boolean(s.onboarded),
      login_code: s.login_code || "",
      bookings_count: Number(s.completed_bookings || 0),
      total_amount: 0,
      created_at: null,
    })),
  ];

  const counts = {
    total: unified.length,
    clients: unified.filter((x) => x.role === "client").length,
    business_owners: unified.filter((x) => x.role === "business").length,
    staff: unified.filter((x) => x.role === "staff").length,
    dropped_leads: droppedLeadsCount,
  };

  let items = unified;
  if (["client", "business", "staff"].includes(roleFilter)) {
    items = items.filter((x) => x.role === roleFilter);
  }
  if (q) {
    items = items.filter((x) =>
      `${x.name} ${x.email} ${x.phone} ${x.salon_name || ""} ${x.city} ${x.state} ${x.country} ${x.address} ${x.gender} ${x.role}`.toLowerCase().includes(q)
    );
  }

  return { counts, items };
});

r("GET", "/api/admin/leads", "admin", "List dropped and contacted signup leads for direct call / WhatsApp recovery", null, async (c) => {
  const statusFilter = String(c.q.get("status") || "open").toLowerCase();
  const roleFilter = String(c.q.get("role") || "all").toLowerCase();
  const q = String(c.q.get("q") || "").trim().toLowerCase();

  const allRows = await c.all("SELECT * FROM signup_leads ORDER BY updated_at DESC LIMIT 300");
  const summary = {
    total_open: allRows.filter((r) => r.status === "dropped" || r.status === "contacted").length,
    dropped: allRows.filter((r) => r.status === "dropped").length,
    contacted: allRows.filter((r) => r.status === "contacted").length,
    converted: allRows.filter((r) => r.status === "converted").length,
    client_open: allRows.filter((r) => r.role === "client" && r.status !== "converted").length,
    business_open: allRows.filter((r) => r.role === "business" && r.status !== "converted").length,
  };

  let items = allRows;
  if (statusFilter === "open") items = items.filter((r) => r.status === "dropped" || r.status === "contacted");
  else if (["dropped", "contacted", "converted"].includes(statusFilter)) items = items.filter((r) => r.status === statusFilter);
  if (["client", "business"].includes(roleFilter)) items = items.filter((r) => r.role === roleFilter);
  if (q) items = items.filter((r) => `${r.phone} ${r.email} ${r.name} ${r.last_step} ${r.role}`.toLowerCase().includes(q));

  return { summary, items };
});

r("POST", "/api/admin/leads/:id/contacted", "admin", "Mark a dropped signup lead as contacted (or reset to dropped)", { status: "contacted", notes: "" }, async (c) => {
  const lead = await c.one("SELECT * FROM signup_leads WHERE id=?", c.params.id);
  if (!lead) bad("Lead not found", 404);
  const nextStatus = c.body?.status === "dropped" ? "dropped" : "contacted";
  const notes = String(c.body?.notes || lead.notes || "").slice(0, 300);
  await c.run("UPDATE signup_leads SET status=?, notes=?, updated_at=datetime('now') WHERE id=?", nextStatus, notes, lead.id);
  await auditLog(c, "lead_" + nextStatus, "signup_lead", lead.id, `${lead.role} ${lead.phone || lead.email} (${lead.last_step})`);
  return { ok: true, id: lead.id, status: nextStatus };
});

r("POST", "/api/admin/leads/:id/nudge-sms", "admin", "Send a friendly Termii recovery SMS to a dropped signup lead", { message: "" }, async (c) => {
  const lead = await c.one("SELECT * FROM signup_leads WHERE id=?", c.params.id);
  if (!lead) bad("Lead not found", 404);
  if (!lead.phone) bad("This lead does not have a phone number", 400);
  const defaultMsg = lead.role === "business"
    ? "Hi from TREND! We noticed you started registering your salon on TREND Partner. Need help finishing setup? Reply or open the app to complete your salon profile — launch is 0% commission for your first month!"
    : "Hi from TREND! We noticed you started creating your TREND account. Open the app to finish setup and discover top salons near you!";
  const body = String(c.body?.message || defaultMsg).trim().slice(0, 320);
  const delivery = await sendSMS(c.env, lead.phone, body);
  await c.run("UPDATE signup_leads SET status='contacted', notes=?, updated_at=datetime('now') WHERE id=?", `SMS nudge (${delivery})`, lead.id);
  await auditLog(c, "lead_sms_nudge", "signup_lead", lead.id, `SMS to ${lead.phone} (${delivery})`);
  return { ok: true, delivery };
});

/* ---------- dispatcher ---------- */
const compile = (p) => new RegExp("^" + p.replace(/:(\w+)/g, "(?<$1>[^/]+)") + "$");
routes.forEach((x) => (x.re = compile(x.path)));
const can = (auth, role) => auth === "-" || auth === "any" || auth.split(",").includes(role) || role === "admin";

async function sendUpcomingBookingReminders(env) {
  await ensureSchemaUpgrades(env.DB);
  const c = {
    env,
    all: async (s, ...a) => (await env.DB.prepare(s).bind(...a).all()).results,
    one: (s, ...a) => env.DB.prepare(s).bind(...a).first(),
    run: (s, ...a) => env.DB.prepare(s).bind(...a).run(),
  };
  // Compute current Nigeria (WAT = UTC+1) timestamp
  const nowWatMs = Date.now() + 60 * 60 * 1000;
  const nowWat = new Date(nowWatMs);
  const todayStr = nowWat.toISOString().slice(0, 10);
  const tomorrowStr = new Date(nowWatMs + 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const upcoming = await c.all(
    "SELECT bk.*,s.name service_name,bz.owner_id,bz.name business_name,bz.address business_address,bz.city business_city,cu.name client_name FROM bookings bk JOIN services s ON s.id=bk.service_id JOIN businesses bz ON bz.id=bk.business_id LEFT JOIN users cu ON cu.id=bk.client_id WHERE bk.status IN ('upcoming','awaiting_arrival') AND COALESCE(bk.reminder_sent,0)=0 AND bk.date IN (?,?) LIMIT 50",
    todayStr,
    tomorrowStr
  );
  for (const bk of upcoming) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(bk.date || "") || !/^\d{2}:\d{2}/.test(bk.start_time || "")) continue;
    const apptWatMs = Date.parse(`${bk.date}T${bk.start_time.slice(0, 5)}:00Z`);
    if (Number.isNaN(apptWatMs)) continue;
    const diffMins = (apptWatMs - nowWatMs) / 60000;
    if (diffMins < 15 || diffMins > 135) continue;
    await c.run("UPDATE bookings SET reminder_sent=1 WHERE id=?", bk.id);
    const addr = [bk.business_address, bk.business_city].filter(Boolean).join(", ");
    const rows = [
      { label: "Service", value: bk.service_name },
      { label: "Salon", value: bk.business_name },
      ...(addr ? [{ label: "Location", value: addr }] : []),
      { label: "Date & Time", value: `${bk.date} at ${bk.start_time}` },
    ];
    if (bk.client_id) {
      await notify(
        c,
        bk.client_id,
        "booking_reminder",
        "Appointment Reminder",
        `Friendly reminder: Your ${bk.service_name} at ${bk.business_name} starts at ${bk.start_time} today.`,
        renderTrendEmailHtml({
          title: "Your Appointment Is Coming Up Soon",
          badge: "2-Hour Reminder",
          intro: `Just a quick heads-up — your ${bk.service_name} session at ${bk.business_name} is starting soon!`,
          rows,
          ctaLabel: "View Appointment Details",
          ctaUrl: "https://trend.org.ng/bookings",
        })
      );
    }
    if (bk.staff_id) {
      await notify(
        c,
        bk.staff_id,
        "booking_reminder",
        "Upcoming Client Reminder",
        `Reminder: ${bk.client_name || "Your client"} is booked for ${bk.service_name} at ${bk.start_time}.`,
        renderTrendEmailHtml({
          title: "Upcoming Appointment Reminder",
          badge: "2-Hour Reminder",
          intro: `${bk.client_name || "Your client"} is scheduled for ${bk.service_name} at ${bk.start_time}.`,
          rows,
          ctaLabel: "Open Staff Schedule",
          ctaUrl: "https://trend.org.ng/partner/staff-appointments",
        })
      );
    }
  }
}

export default {
  async scheduled(controller, env, ctx) {
    if (controller.cron === "0 20 * * *") {
      ctx.waitUntil(
        (async () => {
          await ensureSchemaUpgrades(env.DB);
          const rule = await env.DB.prepare("SELECT enabled FROM alert_rules WHERE key='daily_summary_9pm'").first();
          if (rule?.enabled) await buildAndSendDailySummary(env);
        })()
      );
    } else {
      ctx.waitUntil(Promise.all([evaluateThresholdAlerts(env), sendUpcomingBookingReminders(env)]));
    }
  },
  async fetch(req, env, ctx = { waitUntil: () => {} }) {
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, ...buildCorsHeaders(req, env) } });
    }
    const reqStart = Date.now();
    const requestId = uid();
    const url = new URL(req.url), p = url.pathname;
    if (p === "/" || p === "/docs") {
      if (!isDevEnv(env)) return makeJson(req, env, { error: "Not found" }, 404, { "x-request-id": requestId });
      return new Response(DOCS_HTML, { headers: { "content-type": "text/html;charset=utf-8", ...SECURITY_HEADERS } });
    }
    if (p === "/api/_routes") {
      if (!isDevEnv(env)) return makeJson(req, env, { error: "Not found" }, 404, { "x-request-id": requestId });
      return makeJson(req, env, routes.map(({ method, path, auth, summary, example, file }) => ({ method, path, auth, summary, example, file: !!file })), 200, { "x-request-id": requestId });
    }
    const logTelemetry = (routePath, status, errMsg = "") => {
      if (!p.startsWith("/api/") || p === "/api/analytics/batch" || p.startsWith("/api/admin/health")) return;
      const ms = Date.now() - reqStart;
      ctx.waitUntil(
        env.DB.prepare("INSERT INTO api_telemetry(id,method,path,status,latency_ms,service,error_msg) VALUES(?,?,?,?,?,'api',?)")
          .bind(uid(), req.method, routePath || p, status, ms, String(errMsg || "").slice(0, 200))
          .run()
          .catch(() => {})
      );
    };
    let matchedPath = p;
    try {
      await ensureSchemaUpgrades(env.DB);
      for (const x of routes) {
        if (x.method !== req.method) continue; const m = p.match(x.re); if (!m) continue;
        matchedPath = x.path;
        const c = { env, ctx, req, q: url.searchParams, params: m.groups || {}, body: {}, user: null, admin: null, requestId };
        c.all = async (s, ...a) => (await env.DB.prepare(s).bind(...a).all()).results;
        c.one = (s, ...a) => env.DB.prepare(s).bind(...a).first();
        c.run = (s, ...a) => env.DB.prepare(s).bind(...a).run();
        if (x.auth !== "-") {
          c.user = await verifyJWT(env, (req.headers.get("authorization") || "").replace(/^Bearer /i, ""));
          if (!c.user) bad("Sign in required. Send Authorization: Bearer <token>", 401);
          if (c.user.jti) {
            const rev = await c.one("SELECT jti FROM revoked_tokens WHERE jti=?", c.user.jti);
            if (rev) bad("Session has been revoked. Please sign in again.", 401);
          }
          if (!can(x.auth, c.user.role)) bad("This route is for: " + x.auth, 403);
          if (c.user.role === "admin") {
            const activeAdmin = await c.one("SELECT id, name, email, is_main_admin, active, last_login_at, created_at FROM admin_accounts WHERE id=? AND active=1", c.user.sub);
            if (!activeAdmin) bad("Admin session revoked or suspended", 401);
            c.admin = activeAdmin;
          } else if (c.user.role === "staff") {
            const activeStaff = await c.one("SELECT id, token_version FROM staff WHERE id=? AND active=1", c.user.sub);
            if (!activeStaff) bad("Staff session revoked or inactive", 401);
            if (c.user.ver && activeStaff.token_version && Number(c.user.ver) !== Number(activeStaff.token_version)) {
              bad("Staff session revoked. Please sign in again.", 401);
            }
          } else {
            const activeUser = await c.one("SELECT id, token_version FROM users WHERE id=?", c.user.sub);
            if (!activeUser) bad("Account no longer exists", 401);
            if (c.user.ver && activeUser.token_version && Number(c.user.ver) !== Number(activeUser.token_version)) {
              bad("Session expired after password change. Please sign in again.", 401);
            }
          }
        }
        if (["POST", "PUT", "DELETE"].includes(req.method) && !x.file && (req.headers.get("content-type") || "").includes("json")) {
          const rawText = await req.text();
          if (rawText.trim()) {
            let parsed;
            try { parsed = JSON.parse(rawText); } catch { bad("Body must be valid JSON"); }
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) bad("Body must be a JSON object");
            c.body = parsed;
          }
        }
        const out = await x.handler(c);
        const status = out && typeof out === "object" && !Array.isArray(out) && typeof out.__status === "number" ? out.__status : 200;
        logTelemetry(matchedPath, status);
        if (out && typeof out === "object" && !Array.isArray(out) && typeof out.__status === "number") {
          return makeJson(req, env, out.data, out.__status, { "x-request-id": requestId });
        }
        return makeJson(req, env, out, 200, { "x-request-id": requestId });
      }
      return makeJson(req, env, { error: "Route not found" }, 404, { "x-request-id": requestId });
    } catch (e) {
      if (e instanceof E) {
        logTelemetry(matchedPath, e.s, e.message);
        return makeJson(req, env, { error: e.message, request_id: requestId }, e.s, { "x-request-id": requestId, ...(e.extra || {}) });
      }
      logTelemetry(matchedPath, 500, e?.message || e);
      console.error(JSON.stringify({ level: "error", request_id: requestId, path: p, method: req.method, message: String(e?.message || e) }));
      return makeJson(req, env, { error: "Internal server error", request_id: requestId }, 500, { "x-request-id": requestId });
    }
  },
};
