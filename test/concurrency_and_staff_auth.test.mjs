import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";
import { resetSecurityTableCache } from "../src/security.js";

const SCHEMA_SQL = fs.readFileSync(path.resolve("schema.sql"), "utf8");

function createTestD1() {
  const db = new DatabaseSync(":memory:");
  db.exec(SCHEMA_SQL);
  return {
    raw: db,
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...a) {
          args = a.map((v) => (v === undefined ? null : v));
          return stmt;
        },
        async first() {
          return db.prepare(sql).get(...args) || null;
        },
        async all() {
          return { results: db.prepare(sql).all(...args) };
        },
        async run() {
          const info = db.prepare(sql).run(...args);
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
    STAFF_CODE_TTL_HOURS: "24",
    ...overrides,
  };
}

async function reqJson(env, method, pathStr, { body, token, ip = "198.51.100.50" } = {}) {
  const headers = { "cf-connecting-ip": ip };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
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
  return { status: res.status, headers: res.headers, json };
}

const ALL_DAY = {
  mon: ["09:00", "18:00"],
  tue: ["09:00", "18:00"],
  wed: ["09:00", "18:00"],
  thu: ["09:00", "18:00"],
  fri: ["09:00", "18:00"],
  sat: ["09:00", "18:00"],
  sun: ["09:00", "18:00"],
};

async function setupFixture(env) {
  const o1 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "business", name: "Biz 1", email: "b1@ng.com", password: "Password123!" },
  });
  await reqJson(env, "POST", "/api/business", { token: o1.json.token, body: { name: "Salon 1", hours: ALL_DAY } });
  const st1 = await reqJson(env, "POST", "/api/business/staff", { token: o1.json.token, body: { name: "Staff A" } });
  const st2 = await reqJson(env, "POST", "/api/business/staff", { token: o1.json.token, body: { name: "Staff B" } });
  const svc60 = await reqJson(env, "POST", "/api/business/services", {
    token: o1.json.token,
    body: { name: "Braids 60m", price: 15000, duration: 60 },
  });
  const svc30 = await reqJson(env, "POST", "/api/business/services", {
    token: o1.json.token,
    body: { name: "Trim 30m", price: 5000, duration: 30 },
  });

  // Second independent business
  const o2 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "business", name: "Biz 2", email: "b2@ng.com", password: "Password123!" },
  });
  await reqJson(env, "POST", "/api/business", { token: o2.json.token, body: { name: "Salon 2", hours: ALL_DAY } });
  const stBiz2 = await reqJson(env, "POST", "/api/business/staff", { token: o2.json.token, body: { name: "Staff C" } });
  const svcBiz2 = await reqJson(env, "POST", "/api/business/services", {
    token: o2.json.token,
    body: { name: "Cut 60m", price: 10000, duration: 60 },
  });

  const c1 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "C1", email: "c1@ng.com", password: "Password123!" },
  });
  const c2 = await reqJson(env, "POST", "/api/auth/register", {
    body: { role: "client", name: "C2", email: "c2@ng.com", password: "Password123!" },
  });

  return {
    owner1: o1.json.token,
    staffA: st1.json,
    staffB: st2.json,
    svc60: svc60.json.id,
    svc30: svc30.json.id,
    staffBiz2: stBiz2.json,
    svcBiz2: svcBiz2.json.id,
    c1: c1.json.token,
    c2: c2.json.token,
  };
}

test("TASK 3: Overlapping durations, different staff, different businesses, and cancelled slot reuse", async () => {
  const env = createEnv();
  const f = await setupFixture(env);

  // 1. Book Staff A for 10:00–11:00 (60m)
  const b1 = await reqJson(env, "POST", "/api/bookings", {
    token: f.c1,
    body: { service_id: f.svc60, date: "2026-12-29", start: "10:00", staff_id: f.staffA.id },
  });
  assert.equal(b1.status, 201);

  // 2. Exact same start time (10:00) for Staff A -> 409
  const exactClash = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc30, date: "2026-12-29", start: "10:00", staff_id: f.staffA.id },
  });
  assert.equal(exactClash.status, 409);

  // 3. Overlapping duration (10:30–11:00 inside 10:00–11:00) for Staff A -> 409
  const midOverlap = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc30, date: "2026-12-29", start: "10:30", staff_id: f.staffA.id },
  });
  assert.equal(midOverlap.status, 409);

  // 4. Overlapping duration starting earlier (09:30–10:30 overlaps 10:00–11:00) -> 409
  const earlyOverlap = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc60, date: "2026-12-29", start: "09:30", staff_id: f.staffA.id },
  });
  assert.equal(earlyOverlap.status, 409);

  // 5. Different staff member (Staff B) at 10:00 same business -> 201 allowed
  const diffStaff = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc60, date: "2026-12-29", start: "10:00", staff_id: f.staffB.id },
  });
  assert.equal(diffStaff.status, 201);

  // 6. Different business (Salon 2) at 10:00 -> 201 allowed
  const diffBiz = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svcBiz2, date: "2026-12-29", start: "10:00", staff_id: f.staffBiz2.id },
  });
  assert.equal(diffBiz.status, 201);

  // 7. Cancel b1 -> 10:00 slot on Staff A becomes immediately reusable
  const cancel = await reqJson(env, "POST", `/api/bookings/${b1.json.id}/cancel`, {
    token: f.c1,
    body: { reason: "Can't make it" },
  });
  assert.equal(cancel.status, 200);

  const reuse = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc60, date: "2026-12-29", start: "10:00", staff_id: f.staffA.id },
  });
  assert.equal(reuse.status, 201);
});

test("TASK 3: Concurrent booking requests & concurrent rescheduling onto same overlapping slot", async () => {
  const env = createEnv();
  const f = await setupFixture(env);

  // Fire 4 concurrent booking requests for overlapping slots on Staff A
  const results = await Promise.all([
    reqJson(env, "POST", "/api/bookings", {
      token: f.c1,
      body: { service_id: f.svc60, date: "2026-12-30", start: "12:00", staff_id: f.staffA.id },
    }),
    reqJson(env, "POST", "/api/bookings", {
      token: f.c2,
      body: { service_id: f.svc60, date: "2026-12-30", start: "12:00", staff_id: f.staffA.id },
    }),
    reqJson(env, "POST", "/api/bookings", {
      token: f.c2,
      body: { service_id: f.svc30, date: "2026-12-30", start: "12:30", staff_id: f.staffA.id },
    }),
  ]);
  const created = results.filter((r) => r.status === 201);
  const rejected = results.filter((r) => r.status === 409);
  assert.equal(created.length, 1, "Exactly one overlapping booking must win");
  assert.equal(rejected.length, 2, "All competing overlapping bookings must get 409");

  // Create two separate bookings at 14:00 and 15:00, then concurrently reschedule both to 16:00
  const rA = await reqJson(env, "POST", "/api/bookings", {
    token: f.c1,
    body: { service_id: f.svc60, date: "2026-12-30", start: "14:00", staff_id: f.staffA.id },
  });
  const rB = await reqJson(env, "POST", "/api/bookings", {
    token: f.c2,
    body: { service_id: f.svc60, date: "2026-12-30", start: "15:00", staff_id: f.staffA.id },
  });
  assert.equal(rA.status, 201);
  assert.equal(rB.status, 201);

  const reschedResults = await Promise.all([
    reqJson(env, "POST", `/api/bookings/${rA.json.id}/reschedule`, {
      token: f.c1,
      body: { date: "2026-12-30", start: "16:00" },
    }),
    reqJson(env, "POST", `/api/bookings/${rB.json.id}/reschedule`, {
      token: f.c2,
      body: { date: "2026-12-30", start: "16:00" },
    }),
  ]);
  assert.equal(reschedResults.filter((r) => r.status === 200).length, 1);
  assert.equal(reschedResults.filter((r) => r.status === 409).length, 1);
});

test("TASK 4: Staff login codes are one-time, 24h-expiring, invalidated on regen, rate-limited, and revoked on deactivation", async () => {
  const env = createEnv();
  const f = await setupFixture(env);

  // 1. Code regeneration immediately invalidates the old unused code
  const oldCode = f.staffA.login_code;
  const regen = await reqJson(env, "POST", `/api/business/staff/${f.staffA.id}/new-code`, {
    token: f.owner1,
  });
  assert.equal(regen.status, 200);
  assert.ok(regen.json.expires_at);
  const newCode = regen.json.login_code;
  assert.notEqual(oldCode, newCode);

  const tryOld = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: oldCode },
    ip: "198.51.100.61",
  });
  assert.equal(tryOld.status, 401);

  // 2. First login with newCode succeeds and consumes the code atomically
  const firstLogin = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: newCode },
    ip: "198.51.100.62",
  });
  assert.equal(firstLogin.status, 200);
  const staffJwt = firstLogin.json.token;

  // 3. Reusing the exact same code a second time MUST fail (one-time consumption)
  const replay = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: newCode },
    ip: "198.51.100.63",
  });
  assert.equal(replay.status, 401);

  // 4. Expired code is rejected with 401
  const regen2 = await reqJson(env, "POST", `/api/business/staff/${f.staffA.id}/new-code`, {
    token: f.owner1,
  });
  env.DB.raw.prepare("UPDATE staff SET login_code_expires=? WHERE id=?").run(Date.now() - 1000, f.staffA.id);
  const tryExpired = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: regen2.json.login_code },
    ip: "198.51.100.64",
  });
  assert.equal(tryExpired.status, 401);

  // 5. Deactivation immediately revokes existing staff JWT
  assert.equal((await reqJson(env, "GET", "/api/staff/me", { token: staffJwt })).status, 200);
  assert.equal((await reqJson(env, "DELETE", `/api/business/staff/${f.staffA.id}`, { token: f.owner1 })).status, 200);
  assert.equal((await reqJson(env, "GET", "/api/staff/me", { token: staffJwt })).status, 401);

  // 6. Rate limiting blocks repeated invalid guesses (429)
  for (let i = 0; i < 8; i++) {
    await reqJson(env, "POST", "/api/auth/staff-login", {
      body: { code: `WRONG00${i}` },
      ip: "198.51.100.77",
    });
  }
  const throttled = await reqJson(env, "POST", "/api/auth/staff-login", {
    body: { code: "WRONG999" },
    ip: "198.51.100.77",
  });
  assert.equal(throttled.status, 429);
});
