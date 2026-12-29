// Web Push (RFC 8030 + VAPID RFC 8292 + aes128gcm RFC 8291) for Cloudflare Workers (WebCrypto only).
const te = new TextEncoder();
const b64uToBytes = (s) => {
  const p = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(p + "=".repeat((4 - (p.length % 4)) % 4));
  return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
};
const bytesToB64u = (u8) => {
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};
async function hkdf(salt, ikm, info, len) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, len * 8));
}

export async function encryptPayload(sub, payloadText) {
  if (!sub?.p256dh || !sub?.auth) {
    throw new Error("missing_subscription_keys");
  }
  const uaPub = b64uToBytes(sub.p256dh);
  const authSecret = b64uToBytes(sub.auth);
  if (uaPub.length !== 65 || authSecret.length < 16) {
    throw new Error("invalid_subscription_keys");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const prk = await hkdf(authSecret, ecdh, concat(te.encode("WebPush: info\0"), uaPub, asPub), 32);
  const cek = await hkdf(salt, prk, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, prk, te.encode("Content-Encoding: nonce\0"), 12);
  const aes = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const data = concat(te.encode(payloadText), new Uint8Array([2]));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aes, data));
  const rs = new Uint8Array([0, 0, 0x10, 0]); // record size 4096
  return concat(salt, rs, new Uint8Array([asPub.length]), asPub, cipher);
}

async function vapidJwt(env, audience) {
  const pub = b64uToBytes(env.VAPID_PUBLIC_KEY);
  const jwk = { kty: "EC", crv: "P-256", x: bytesToB64u(pub.slice(1, 33)), y: bytesToB64u(pub.slice(33, 65)), d: env.VAPID_PRIVATE_KEY, ext: true };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = bytesToB64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = bytesToB64u(te.encode(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || "mailto:support@trend.org.ng" })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(head + "." + claims)));
  return head + "." + claims + "." + bytesToB64u(sig);
}

/**
 * Detailed Web Push sender with bounded retry on transient 429/5xx/network errors.
 * Returns { status: "sent" | "gone" | "failed", httpStatus?: number, reason?: string, attempts: number }.
 */
export async function sendWebPushDetailed(env, sub, payload, fetchImpl = fetch, { maxRetries = 1 } = {}) {
  if (!env?.VAPID_PUBLIC_KEY || !env?.VAPID_PRIVATE_KEY) {
    return { status: "failed", reason: "not_configured", attempts: 0 };
  }
  if (!sub?.endpoint) {
    return { status: "failed", reason: "missing_endpoint", attempts: 0 };
  }
  let body;
  let jwt;
  try {
    body = await encryptPayload(sub, JSON.stringify(payload));
    jwt = await vapidJwt(env, new URL(sub.endpoint).origin);
  } catch (e) {
    const msg = String(e?.message || e).slice(0, 80);
    if (msg === "missing_subscription_keys" || msg === "invalid_subscription_keys") {
      return { status: "gone", reason: msg, attempts: 0 };
    }
    return { status: "failed", reason: msg, attempts: 0 };
  }

  let attempts = 0;
  let lastStatus = 0;
  let lastReason = "unknown";
  const totalTries = Math.max(1, maxRetries + 1);

  for (let i = 0; i < totalTries; i++) {
    attempts++;
    try {
      const res = await fetchImpl(sub.endpoint, {
        method: "POST",
        headers: {
          Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
          "Content-Encoding": "aes128gcm",
          "Content-Type": "application/octet-stream",
          TTL: "86400",
          Urgency: "high",
        },
        body,
      });
      lastStatus = Number(res.status || 0);
      if (lastStatus === 404 || lastStatus === 410) {
        return { status: "gone", httpStatus: lastStatus, reason: "subscription_expired", attempts };
      }
      if (res.ok) {
        return { status: "sent", httpStatus: lastStatus, attempts };
      }
      lastReason = String(lastStatus);
      // Only retry transient rate-limit or 5xx push-service errors
      if (lastStatus !== 429 && lastStatus < 500) {
        return { status: "failed", httpStatus: lastStatus, reason: lastReason, attempts };
      }
    } catch (e) {
      lastReason = String(e?.message || e).slice(0, 80);
    }
  }
  return { status: "failed", httpStatus: lastStatus || undefined, reason: lastReason, attempts };
}

/** Backward-compatible helper: returns "sent" | "gone" | "failed:<reason>" */
export async function sendWebPush(env, sub, payload, fetchImpl = fetch) {
  const res = await sendWebPushDetailed(env, sub, payload, fetchImpl);
  if (res.status === "sent") return "sent";
  if (res.status === "gone") return "gone";
  return "failed:" + (res.reason || res.httpStatus || "unknown");
}
