import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { newPairing } from "../pwacrypto.js";
import { startRelay } from "../relay/server.js";

/**
 * What the relay holds for others has a ceiling. Before 0.9.4 one address
 * could make it hold 1,200 requests of 64 KB a minute within every other
 * limit, and a relay in a 256 MB container ran out of memory in minutes.
 * The ceiling must never cost a request a gateway is waiting on, and a
 * full relay must say so in a way gateways already retry.
 */

const TOKEN = "t".repeat(32);
const AUTH = { authorization: `Bearer ${TOKEN}` };
const json = { "Content-Type": "application/json" };
const blob = (size: number) => ({ iv: "a", ct: "x".repeat(size) });
const id = (tag: string) => `${tag}${"x".repeat(Math.max(0, 12 - tag.length))}`;

async function withRelay(
  opts: { maxHeldBytes?: number; idleEvictMs?: number; stateDir?: string },
  fn: (url: string, relay: Awaited<ReturnType<typeof startRelay>>) => Promise<void>
) {
  const relay = await startRelay({
    port: 0,
    stateDir: opts.stateDir ?? mkdtempSync(join(tmpdir(), "sg-mem-")),
    metricsToken: TOKEN,
    maxHeldBytes: opts.maxHeldBytes,
    idleEvictMs: opts.idleEvictMs,
  });
  try {
    await fn(`http://localhost:${relay.port}`, relay);
  } finally {
    relay.close();
  }
}

const postRequest = (url: string, pairId: string, requestId: string, size: number, needed = 1) =>
  fetch(`${url}/api/request`, {
    method: "POST",
    headers: json,
    body: JSON.stringify({ pairId, requestId, payload: blob(size), needed, ttlSec: 600 }),
  });
const poll = (url: string, pairId: string, requestId: string, timeoutSec = 1) =>
  fetch(`${url}/api/decision?pairId=${pairId}&requestId=${requestId}&timeoutSec=${timeoutSec}`);
const metric = async (url: string, name: string) => {
  const text = await (await fetch(`${url}/api/metrics`, { headers: AUTH })).text();
  const m = new RegExp(`^${name} (\\d+)$`, "m").exec(text);
  return m ? Number(m[1]) : NaN;
};

test("a full relay drops the requests nobody asks for, oldest first, never one a gateway is waiting on", async () => {
  await withRelay({ maxHeldBytes: 200_000, idleEvictMs: 0 }, async (url) => {
    const a = newPairing().pairId;
    const b = newPairing().pairId;
    for (const r of ["a1", "a2", "a3"]) assert.equal((await postRequest(url, a, id(r), 60_000)).status, 200);
    // A gateway is waiting on a2, with a long-poll open.
    const waiting = poll(url, a, id("a2"), 3);
    await new Promise((r) => setTimeout(r, 500));

    // One more does not fit: the oldest request nobody asks for makes room.
    assert.equal((await postRequest(url, b, id("b1"), 60_000)).status, 200);
    assert.equal((await waiting).status, 204, "the request a gateway waits on was dropped");
    assert.equal((await poll(url, a, id("a1"))).status, 404, "the oldest forgotten request should have gone");
    assert.equal((await poll(url, a, id("a3"))).status, 204, "only as much as needed goes");
    assert.equal(await metric(url, "sandgate_relay_evicted_total"), 1);
    assert.ok((await metric(url, "sandgate_relay_held_bytes")) <= 200_000);
  });
});

test("with nothing it may drop, a full relay says so, retryable, and decisions still fit", async () => {
  // Default idle delay: requests just posted are being waited on.
  await withRelay({ maxHeldBytes: 150_000 }, async (url) => {
    const p = newPairing().pairId;
    assert.equal((await postRequest(url, p, id("r1"), 60_000)).status, 200);
    assert.equal((await postRequest(url, p, id("r2"), 60_000)).status, 200);
    const refused = await postRequest(url, p, id("r3"), 60_000);
    assert.equal(refused.status, 503, "a full relay must refuse, not grow");
    assert.equal(((await refused.json()) as { retryable?: boolean }).retryable, true);
    assert.equal(await metric(url, "sandgate_relay_full_total"), 1);

    // A phone's answer to a request already there still lands.
    const tap = await fetch(`${url}/api/decision`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ pairId: p, requestId: id("r1"), payload: blob(300) }),
    });
    assert.equal(tap.status, 200);
    assert.equal((await poll(url, p, id("r1"))).status, 200);
  });
});

test("a decision that does not fit is refused, and never drops its own request", async () => {
  await withRelay({ maxHeldBytes: 100_000, idleEvictMs: 0 }, async (url) => {
    const p = newPairing().pairId;
    assert.equal((await postRequest(url, p, id("q1"), 60_000, 2)).status, 200);
    const big = await fetch(`${url}/api/decision`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ pairId: p, requestId: id("q1"), payload: blob(50_000) }),
    });
    assert.equal(big.status, 503);
    assert.equal((await poll(url, p, id("q1"))).status, 204, "the request itself must stay");
  });
});

test("pairing claims and heartbeats have a size limit far above real ones", async () => {
  await withRelay({}, async (url) => {
    const claim = (pairId: string, size: number) =>
      fetch(`${url}/api/claim`, { method: "POST", headers: json, body: JSON.stringify({ pairId, payload: blob(size) }) });
    const beat = (pairId: string, size: number) =>
      fetch(`${url}/api/status`, {
        method: "POST",
        headers: json,
        body: JSON.stringify({ pairId, payload: blob(size), intervalSec: 300 }),
      });
    // Real sizes: a claim is a few hundred bytes; a heartbeat under 1 KB,
    // about 8 KB with every doctor finding failing.
    assert.equal((await claim(newPairing().pairId, 400)).status, 200);
    assert.equal((await claim(newPairing().pairId, 9_000)).status, 413);
    assert.equal((await beat(newPairing().pairId, 700)).status, 200);
    assert.equal((await beat(newPairing().pairId, 8_500)).status, 200);
    assert.equal((await beat(newPairing().pairId, 17_000)).status, 413);
  });
});

test("the state file is replaced whole, and a leftover temporary file changes nothing", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "sg-state-"));
  // What a crash mid-save would leave behind.
  writeFileSync(join(stateDir, "relay-state.json.tmp"), '{"vapid":{"publicKey":"tru');
  let publicKey = "";
  const pairId = newPairing().pairId;
  await withRelay({ stateDir }, async (url) => {
    publicKey = ((await (await fetch(`${url}/api/vapid`)).json()) as { publicKey: string }).publicKey;
    assert.ok(publicKey);
    const res = await fetch(`${url}/api/status`, {
      method: "POST",
      headers: json,
      body: JSON.stringify({ pairId, payload: blob(500), intervalSec: 300 }),
    });
    assert.equal(res.status, 200);
  });
  assert.ok(!existsSync(join(stateDir, "relay-state.json.tmp")), "the temporary file is swapped in, not left");
  const saved = JSON.parse(readFileSync(join(stateDir, "relay-state.json"), "utf8"));
  assert.ok(saved.statuses[pairId], "the heartbeat was saved");
  // A restart reads it back: same VAPID keys, so phones keep ringing.
  await withRelay({ stateDir }, async (url) => {
    const again = ((await (await fetch(`${url}/api/vapid`)).json()) as { publicKey: string }).publicKey;
    assert.equal(again, publicKey);
  });
});
