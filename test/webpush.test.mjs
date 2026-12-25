import test from "node:test";
import assert from "node:assert/strict";
import { encryptPayload, sendWebPush } from "../src/webpush.js";
const b64u = (u8) => Buffer.from(u8).toString("base64url");
const hk = async (salt, ikm, info, len) => new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]), len * 8));
const cat = (...a) => Buffer.concat(a.map((x) => Buffer.from(x)));

test("payload decrypts per RFC 8291 and VAPID header is sent", async () => {
  const ua = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const uaPub = new Uint8Array(await crypto.subtle.exportKey("raw", ua.publicKey));
  const auth = crypto.getRandomValues(new Uint8Array(16));
  const sub = { endpoint: "https://push.example.com/abc", p256dh: b64u(uaPub), auth: b64u(auth) };
  const msg = JSON.stringify({ title: "Hi", body: "There" });
  const body = await encryptPayload(sub, msg);
  const salt = body.slice(0, 16); const idlen = body[20]; const asPub = body.slice(21, 21 + idlen); const ct = body.slice(21 + idlen);
  const asKey = await crypto.subtle.importKey("raw", asPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: asKey }, ua.privateKey, 256));
  const prk = await hk(auth, ecdh, cat(Buffer.from("WebPush: info\0"), uaPub, asPub), 32);
  const cek = await hk(salt, prk, Buffer.from("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hk(salt, prk, Buffer.from("Content-Encoding: nonce\0"), 12);
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]), ct));
  assert.equal(Buffer.from(plain.slice(0, -1)).toString(), msg);

  const vk = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", vk.privateKey);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", vk.publicKey));
  const env = { VAPID_PUBLIC_KEY: b64u(pub), VAPID_PRIVATE_KEY: jwk.d };
  let seen;
  const ok = await sendWebPush(env, sub, { title: "x" }, async (u, o) => { seen = o; return { ok: true, status: 201 }; });
  assert.equal(ok, "sent");
  assert.match(seen.headers.Authorization, /^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=/);
  assert.equal(await sendWebPush(env, sub, {}, async () => ({ ok: false, status: 410 })), "gone");
  assert.equal(await sendWebPush({}, sub, {}), "failed:not_configured");
});
