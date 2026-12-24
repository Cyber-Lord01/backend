import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";
import { resetSecurityTableCache } from "../src/security.js";

const SCHEMA_SQL = fs.readFileSync(path.resolve("schema.sql"), "utf8");

/**
 * Minimal Cloudflare D1-compatible adapter backed by real in-memory SQLite (node:sqlite).
 */
function createTestD1() {
  const db = new DatabaseSync(":memory:");
  db.exec(SCHEMA_SQL);

  function normalizeSql(sql, args) {
    // SQLite supports ?1, ?2 positional params natively; normalize undefined -> null
    const bound = args.map((v) => (v === undefined ? null : v));
    return { sql, bound };
  }

  return {
    raw: db,
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...a) {
          args = a;
          return stmt;
        },
        async first() {
          const { sql: q, bound } = normalizeSql(sql, args);
          return db.prepare(q).get(...bound) || null;
        },
        async all() {
          const { sql: q, bound } = normalizeSql(sql, args);
          return { results: db.prepare(q).all(...bound) };
        },
        async run() {
          const { sql: q, bound } = normalizeSql(sql, args);
          const info = db.prepare(q).run(...bound);
          return { success: true, meta: { changes: Number(info.changes || 0) } };
        },
      };
      return stmt;
    },
  };
}

function createEnv(overrides = {}) {
  resetSecurityTableCache();
  return {
    DB: createTestD1(),
    ENVIRONMENT: "prod",
    JWT_SECRET: "test-jwt-secret-32-chars-minimum-ok!",
    COMMISSION_PCT: "10",
    ALLOWED_ORIGINS: "https://trend.org.ng",
    CLOUDINARY_CLOUD_NAME: "demo",
    CLOUDINARY_API_KEY: "123",
    CLOUDINARY_API_SECRET: "secret",
    ...overrides,
  };
}

async function reqJson(env, method, pathStr, { body, token, origin, ip = "198.51.100.10" } = {}) {
  const headers = { "cf-connecting-ip": ip };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  if (origin) headers.origin = origin;
  const req = new Request(`https://backend.trend-api.workers.dev${pathStr}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const bg = [];
  const res = await worker.fetch(req, env, { waitUntil: (p) => bg.push(p) });
  await Promise.allSettled(bg);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {}
  return { status: res.status, headers: res.headers, json, text };
}

test("HIGH-02 / HIGH-03 / HIGH-04: /docs & /api/_routes blocked in prod, strict CORS, and security headers", async () => {
  const env = createEnv();
  const docsRes = await reqJson(env, "GET", "/docs");
  assert.equal(docsRes.status, 404);

  const routesRes = await reqJson(env, "GET", "/api/_routes");
  assert.equal(routesRes.status, 404);

  const evilCors = await reqJson(env, "GET", "/api/health", { origin: "https://evil.example" });
  assert.equal(evilCors.status, 200);
  assert.equal(evilCors.json.db, "connected");
  assert.equal(evilCors.headers.get("access-control-allow-origin"), null);
  assert.equal(evilCors.headers.get("x-content-type-options"), "nosniff");
  assert.equal(evilCors.headers.get("x-frame-options"), "DENY");
  assert.ok(evilCors.headers.get("strict-transport-security")?.includes("max-age="));

  const goodCors = await reqJson(env, "GET", "/api/health", { origin: "https://trend.org.ng" });
  assert.equal(goodCors.headers.get("access-control-allow-origin"), "https://trend.org.ng");
});

test("CRIT-01: OTP never discloses dev_code in prod, invalidates previous OTP, rejects reuse & short password reset", async () => {
  const env = createEnv();
  const reg = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "Ada Obi", email: "ada@example.com", password: "Password123!" },
  });
  assert.equal(reg.status, 201);
  const oldToken = reg.json.token;

  const f1 = await reqJson(env, "POST", "/api/auth/password/forgot", {
    body: { identifier: "ada@example.com" },
  });
  assert.equal(f1.status, 200);
  assert.equal(f1.json.dev_code, undefined, "OTP must NEVER be leaked in prod");

  const otp1 = env.DB.raw.prepare("SELECT code FROM otps WHERE target=? AND used=0").get("ada@example.com").code;

  // Issuing a second OTP must invalidate the first
  const f2 = await reqJson(env, "POST", "/api/auth/password/forgot", {
    body: { identifier: "ada@example.com" },
  });
  assert.equal(f2.status, 200);
  const otp2 = env.DB.raw.prepare("SELECT code FROM otps WHERE target=? AND used=0").get("ada@example.com").code;
  assert.notEqual(otp1, otp2);

  // Old OTP must fail
  const tryOld = await reqJson(env, "POST", "/api/auth/password/reset", {
    body: { identifier: "ada@example.com", code: otp1, new_password: "NewPassword123!" },
  });
  assert.equal(tryOld.status, 401);

  // Short password must fail
  const tryShort = await reqJson(env, "POST", "/api/auth/password/reset", {
    body: { identifier: "ada@example.com", code: otp2, new_password: "123" },
  });
  assert.equal(tryShort.status, 400);

  // Valid reset succeeds and revokes old JWT via token_version bump
  const okReset = await reqJson(env, "POST", "/api/auth/password/reset", {
    body: { identifier: "ada@example.com", code: otp2, new_password: "NewPassword123!" },
  });
  assert.equal(okReset.status, 200);

  // Reusing otp2 must fail
  const reuse = await reqJson(env, "POST", "/api/auth/password/reset", {
    body: { identifier: "ada@example.com", code: otp2, new_password: "AnotherPassword123!" },
  });
  assert.equal(reuse.status, 401);

  // Old JWT issued before password reset must now be rejected
  const meOld = await reqJson(env, "GET", "/api/auth/me", { token: oldToken });
  assert.equal(meOld.status, 401);
});

test("CRIT-02: Persistent D1 rate limiting blocks repeated OTP and login brute-force with 429", async () => {
  const env = createEnv();
  for (let i = 0; i < 3; i++) {
    const r = await reqJson(env, "POST", "/api/auth/otp/send", {
      body: { target: "+2348011112222" },
      ip: `198.51.100.${i + 1}`,
    });
    assert.equal(r.status, 200);
  }
  const blocked = await reqJson(env, "POST", "/api/auth/otp/send", {
    body: { target: "+2348011112222" },
    ip: "198.51.100.99",
  });
  assert.equal(blocked.status, 429);
  assert.ok(blocked.headers.get("retry-after"));
});

test("CRIT-03: Logout revokes JWT and removing staff immediately revokes staff access", async () => {
  const env = createEnv();
  const bizReg = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "business", name: "Owner", email: "owner@salon.ng", password: "Password123!" },
  });
  const bizToken = bizReg.json.token;

  const mkBiz = await reqJson(env, "POST", "/api/business", {
    token: bizToken,
    body: { name: "Glow Studio", category: "Hair" },
  });
  assert.equal(mkBiz.status, 201);

  const mkStaff = await reqJson(env, "POST", "/api/business/staff", {
    token: bizToken,
    body: { name: "Chika", title: "Stylist" },
  });
  assert.equal(mkStaff.status, 201);
  assert.ok(mkStaff.json.login_code.length >= 4);

  const staffLogin = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: mkStaff.json.login_code },
  });
  assert.equal(staffLogin.status, 200);
  const staffToken = staffLogin.json.token;

  // Staff can access /api/staff/me while active
  assert.equal((await reqJson(env, "GET", "/api/staff/me", { token: staffToken })).status, 200);

  // Business deactivates staff
  const rm = await reqJson(env, "DELETE", `/api/business/staff/${mkStaff.json.id}`, { token: bizToken });
  assert.equal(rm.status, 200);

  // Staff token is IMMEDIATELY rejected (401)
  const afterRm = await reqJson(env, "GET", "/api/staff/me", { token: staffToken });
  assert.equal(afterRm.status, 401);

  // Logout immediately revokes business token
  assert.equal((await reqJson(env, "POST", "/api/auth/logout", { token: bizToken })).status, 200);
  assert.equal((await reqJson(env, "GET", "/api/auth/me", { token: bizToken })).status, 401);
});

test("CRIT-04: Cross-tenant Cloudinary image deletion IDOR is blocked", async () => {
  const env = createEnv();
  const bizA = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "business", name: "Owner A", email: "a@salon.ng", password: "Password123!" },
  });
  await reqJson(env, "POST", "/api/business", { token: bizA.json.token, body: { name: "Salon A" } });
  const svcA = await reqJson(env, "POST", "/api/business/services", {
    token: bizA.json.token,
    body: { name: "Cut", price: 5000, duration: 30, images: ["https://res.cloudinary.com/demo/image/upload/v1/trend/a.jpg"] },
  });

  // Attempt to delete Business B's image via Business A's service endpoint
  const idorAttempt = await reqJson(env, "DELETE", `/api/business/services/${svcA.json.id}/images`, {
    token: bizA.json.token,
    body: { url: "https://res.cloudinary.com/demo/image/upload/v1/trend/victim-b.jpg" },
  });
  assert.equal(idorAttempt.status, 404);
});

test("CRIT-05: Web Push SSRF rejects private, HTTP, and non-push-provider URLs and accepts FCM", async () => {
  const env = createEnv();
  const reg = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "User", email: "u@example.com", password: "Password123!" },
  });
  const token = reg.json.token;

  const badEndpoints = [
    "http://127.0.0.1:8080/internal",
    "https://localhost/admin",
    "https://169.254.169.254/latest/meta-data",
    "https://evil.attacker.com/exfil",
    "ftp://fcm.googleapis.com/x",
  ];
  for (const endpoint of badEndpoints) {
    const r = await reqJson(env, "POST", "/api/push/subscribe", {
      token,
      body: { endpoint, keys: { p256dh: "abc", auth: "def" } },
    });
    assert.equal(r.status, 400, `Expected 400 for ${endpoint}`);
  }

  const good = await reqJson(env, "POST", "/api/push/subscribe", {
    token,
    body: { endpoint: "https://fcm.googleapis.com/fcm/send/valid-sub-123", keys: { p256dh: "abc", auth: "def" } },
  });
  assert.equal(good.status, 201);
});

test("CRIT-06 / HIGH-05 / HIGH-09 / DB Integrity: Payment validation, staff escalation block, soft-delete, double-booking, messaging", async () => {
  const env = createEnv();
  const DAY = { mon: ["09:00", "18:00"], tue: ["09:00", "18:00"], wed: ["09:00", "18:00"], thu: ["09:00", "18:00"], fri: ["09:00", "18:00"], sat: ["09:00", "18:00"], sun: ["09:00", "18:00"] };
  const owner = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "business", name: "Biz", email: "biz@ng.com", password: "Password123!" },
  });
  await reqJson(env, "POST", "/api/business", { token: owner.json.token, body: { name: "Luxe", hours: DAY } });
  const staff = await reqJson(env, "POST", "/api/business/staff", { token: owner.json.token, body: { name: "Tobi" } });
  const staffLogin = await reqJson(env, "POST", "/api/auth/staff-login", { body: { code: staff.json.login_code } });
  const svc = await reqJson(env, "POST", "/api/business/services", {
    token: owner.json.token,
    body: { name: "Fade", price: 10000, duration: 30 },
  });

  const c1 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "Client 1", email: "c1@ng.com", password: "Password123!" },
  });
  const c2 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "Client 2", email: "c2@ng.com", password: "Password123!" },
  });

  // Unrelated client cannot message client 2 (HIGH-09)
  const spamMsg = await reqJson(env, "POST", "/api/messages", {
    token: c1.json.token,
    body: { to: c2.json.user.id, body: "Spam!" },
  });
  assert.equal(spamMsg.status, 403);

  // Booking creation + duplicate slot prevention
  const bk1 = await reqJson(env, "POST", "/api/bookings", {
    token: c1.json.token,
    body: { service_id: svc.json.id, date: "2026-12-28", start: "10:00", staff_id: staff.json.id },
  });
  assert.equal(bk1.status, 201);

  const bkDup = await reqJson(env, "POST", "/api/bookings", {
    token: c2.json.token,
    body: { service_id: svc.json.id, date: "2026-12-28", start: "10:00", staff_id: staff.json.id },
  });
  assert.equal(bkDup.status, 409);

  // HIGH-05: Staff cannot accept pending booking via /status
  const esc = await reqJson(env, "POST", `/api/bookings/${bk1.json.id}/status`, {
    token: staffLogin.json.token,
    body: { status: "upcoming" },
  });
  assert.ok([400, 403].includes(esc.status));

  // CRIT-06: Negative cash payment & mismatched amount rejected
  const negCash = await reqJson(env, "POST", "/api/payments/cash", {
    token: owner.json.token,
    body: { booking_id: bk1.json.id, amount: -5000 },
  });
  assert.equal(negCash.status, 400);

  const wrongCash = await reqJson(env, "POST", "/api/payments/cash", {
    token: owner.json.token,
    body: { booking_id: bk1.json.id, amount: 500 },
  });
  assert.equal(wrongCash.status, 400);

  // Valid cash payment succeeds once, duplicate rejected (409)
  const okCash = await reqJson(env, "POST", "/api/payments/cash", {
    token: owner.json.token,
    body: { booking_id: bk1.json.id, amount: 10000 },
  });
  assert.equal(okCash.status, 201);

  const dupCash = await reqJson(env, "POST", "/api/payments/cash", {
    token: owner.json.token,
    body: { booking_id: bk1.json.id, amount: 10000 },
  });
  assert.equal(dupCash.status, 409);

  // Bank details rejects placeholder config with 503
  assert.equal((await reqJson(env, "GET", "/api/payments/bank-details")).status, 503);

  // Soft-deleting service preserves existing booking in GET /api/bookings
  const delSvc = await reqJson(env, "DELETE", `/api/business/services/${svc.json.id}`, { token: owner.json.token });
  assert.equal(delSvc.status, 200);
  const clientBookings = await reqJson(env, "GET", "/api/bookings", { token: c1.json.token });
  assert.equal(clientBookings.status, 200);
  assert.equal(clientBookings.json.length, 1);
  assert.equal(clientBookings.json[0].id, bk1.json.id);
});

test("HIGH-07: Upload endpoint rejects non-image / spoofed magic bytes", async () => {
  const env = createEnv();
  const reg = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "Uploader", email: "up@ng.com", password: "Password123!" },
  });
  const fd = new FormData();
  fd.append("file", new Blob(["<html><script>alert(1)</script></html>"], { type: "image/png" }), "evil.png");
  const req = new Request("https://backend.trend-api.workers.dev/api/uploads", {
    method: "POST",
    headers: { authorization: `Bearer ${reg.json.token}` },
    body: fd,
  });
  const res = await worker.fetch(req, env, { waitUntil: () => {} });
  assert.equal(res.status, 400);
});
