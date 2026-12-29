import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";

import worker from "./index.mjs";

const RAW = new TextEncoder().encode(
  "From: a@example.net\r\nTo: aira@rooty.id\r\nSubject: bridge\r\n\r\nbody\r\n",
);

function fakeMessage(overrides = {}) {
  const calls = { forwarded: [], rejected: [] };
  const message = {
    from: "a@example.net",
    to: "aira@rooty.id",
    rawSize: RAW.length,
    raw: new Response(RAW).body,
    setReject(reason) { calls.rejected.push(reason); },
    async forward(dest) { calls.forwarded.push(dest); return {}; },
    ...overrides,
  };
  return { message, calls };
}

const ENV = {
  MAIL_INGEST_SECRET: "test-secret",
  INGEST_URL: "https://mailingests1.rooty.id/ingest",
  ALLOWED_DOMAIN: "rooty.id",
  FALLBACK_ADDRESS: "fallback@example.com",
  MAX_BYTES: "20971520",
};

test("valid message posts signed raw body to ingest", async () => {
  const { message, calls } = fakeMessage();
  let seen = null;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return { ok: true, status: 200 };
  };
  await worker.email(message, ENV, {}, fetchImpl);
  assert.equal(seen.url, ENV.INGEST_URL);
  assert.equal(seen.init.method, "POST");
  assert.deepEqual(new Uint8Array(seen.init.body), RAW);
  const ts = seen.init.headers["X-Ingest-Timestamp"];
  const expected = createHmac("sha256", ENV.MAIL_INGEST_SECRET)
    .update(Buffer.concat([Buffer.from(ts + "."), Buffer.from(RAW)]))
    .digest("hex");
  assert.equal(seen.init.headers["X-Ingest-Signature"], expected);
  assert.equal(seen.init.headers["X-Envelope-To"], "aira@rooty.id");
  assert.deepEqual(calls.forwarded, []);
  assert.deepEqual(calls.rejected, []);
});

test("ingest failure falls back to verified destination", async () => {
  const { message, calls } = fakeMessage();
  await worker.email(message, ENV, {}, async () => ({ ok: false, status: 502 }));
  assert.deepEqual(calls.forwarded, ["fallback@example.com"]);
});

test("fetch throw falls back too", async () => {
  const { message, calls } = fakeMessage();
  await worker.email(message, ENV, {}, async () => { throw new Error("down"); });
  assert.deepEqual(calls.forwarded, ["fallback@example.com"]);
});

test("unknown localpart is still forwarded to the server", async () => {
  const { message, calls } = fakeMessage({ to: "tidakada@rooty.id" });
  let seenTo = null;
  await worker.email(message, ENV, {}, async (_url, init) => {
    seenTo = init.headers["X-Envelope-To"];
    return { ok: true, status: 200 };
  });
  assert.equal(seenTo, "tidakada@rooty.id");
  assert.deepEqual(calls.rejected, []);
});

test("wrong-domain recipient rejected without fetch", async () => {
  const { message, calls } = fakeMessage({ to: "victim@other.example" });
  let fetched = false;
  await worker.email(message, ENV, {}, async () => { fetched = true; return { ok: true }; });
  assert.equal(fetched, false);
  assert.equal(calls.rejected.length, 1);
});

test("ingest 550 is permanent: setReject without fallback", async () => {
  const { message, calls } = fakeMessage({ to: "tidakada@rooty.id" });
  await worker.email(message, ENV, {}, async () => ({ ok: false, status: 550 }));
  assert.deepEqual(calls.forwarded, []);
  assert.equal(calls.rejected.length, 1);
});

test("oversize rejected without fetch", async () => {
  const { message, calls } = fakeMessage({ rawSize: 99_000_000 });
  let fetched = false;
  await worker.email(message, ENV, {}, async () => { fetched = true; return { ok: true }; });
  assert.equal(fetched, false);
  assert.equal(calls.rejected.length, 1);
});
