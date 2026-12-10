import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { newPairing, deriveKey, seal, aadForDecision } from "../pwacrypto.js";
import { startRelay } from "../relay/server.js";
import { PwaApprover } from "../pwa-approver.js";

/**
 * Requests live in the relay's memory. A restart forgets them; the
 * gateway must notice and ask again rather than fail a login or an
 * approval the human was about to give. And a request meant to wait
 * hours must not die at the relay's old 30-minute mark.
 */

async function pendingIds(relayUrl: string, pairId: string): Promise<string[]> {
  const res = await fetch(`${relayUrl}/api/pending?pairId=${pairId}`);
  if (!res.ok) return [];
  return ((await res.json()) as { requestId: string }[]).map((i) => i.requestId);
}

async function waitPending(relayUrl: string, pairId: string): Promise<string> {
  for (let i = 0; i < 200; i++) {
    const ids = await pendingIds(relayUrl, pairId).catch(() => []);
    if (ids.length) return ids[0]!;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("the request never showed up on the relay");
}

async function tap(relayUrl: string, pairId: string, secret: string, requestId: string, approved: boolean) {
  const res = await fetch(`${relayUrl}/api/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      pairId,
      requestId,
      payload: seal(deriveKey(secret), { requestId, approved, ts: Date.now() }, aadForDecision(requestId)),
    }),
  });
  assert.equal(res.status, 200);
}

test("relay restarts mid-wait: the gateway posts its request again and the approval still lands", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "sg-restart-"));
  let relay = await startRelay({ port: 0, stateDir });
  const port = relay.port;
  const relayUrl = `http://localhost:${port}`;
  try {
    const { pairId, secret } = newPairing();
    const approver = new PwaApprover({ relayUrl, pairId, secret });
    const deciding = approver.request({ title: "Survive a restart", timeoutSec: 60 });
    const first = await waitPending(relayUrl, pairId);

    relay.close();
    relay = await startRelay({ port, stateDir });
    // Same request id, posted again by the gateway on the fresh relay.
    const again = await waitPending(relayUrl, pairId);
    assert.equal(again, first);

    await tap(relayUrl, pairId, secret, again, true);
    const decision = await deciding;
    assert.equal(decision.approved, true);
  } finally {
    relay.close();
  }
});

test("a refusal after a restart is still a refusal", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "sg-restart-"));
  let relay = await startRelay({ port: 0, stateDir });
  const port = relay.port;
  const relayUrl = `http://localhost:${port}`;
  try {
    const { pairId, secret } = newPairing();
    const approver = new PwaApprover({ relayUrl, pairId, secret });
    const deciding = approver.request({ title: "No", timeoutSec: 60 });
    await waitPending(relayUrl, pairId);
    relay.close();
    relay = await startRelay({ port, stateDir });
    const id = await waitPending(relayUrl, pairId);
    await tap(relayUrl, pairId, secret, id, false);
    const decision = await deciding;
    assert.equal(decision.approved, false);
  } finally {
    relay.close();
  }
});

test("a request lives as long as its gateway waits, past the old 30 minutes", async () => {
  const relay = await startRelay({ port: 0, stateDir: mkdtempSync(join(tmpdir(), "sg-ttl-")) });
  const relayUrl = `http://localhost:${relay.port}`;
  try {
    const { pairId } = newPairing();
    const post = (requestId: string, ttlSec?: number) =>
      fetch(`${relayUrl}/api/request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pairId, requestId, payload: { iv: "a", ct: "b" }, ...(ttlSec ? { ttlSec } : {}) }),
      });
    const long = "req_long" + "x".repeat(10);
    const forgotten = "req_forgot" + "x".repeat(8);
    const legacy = "req_legacy" + "x".repeat(8);
    assert.equal((await post(long, 2 * 3600)).status, 200);
    assert.equal((await post(forgotten, 2 * 3600)).status, 200);
    assert.equal((await post(legacy)).status, 200);

    const poll = (requestId: string, timeoutSec = 1) =>
      fetch(`${relayUrl}/api/decision?pairId=${pairId}&requestId=${requestId}&timeoutSec=${timeoutSec}`);
    // A gateway waiting on `long` holds a long-poll open, as a real one
    // does all the time; nobody asks for `forgotten` any more.
    const waiting = poll(long, 3);
    await new Promise((r) => setTimeout(r, 500));

    // At 40 minutes the sweep keeps what is still awaited: the 2-hour
    // request its gateway is polling. Not the 2-hour one nobody asks for,
    // nor one from a gateway that sent no lifetime: both go at 30 minutes,
    // as every request did before 0.9.4.
    relay.sweep(Date.now() + 40 * 60_000);
    assert.equal((await waiting).status, 204);
    assert.equal((await poll(long)).status, 204, "the 2-hour request was dropped early");
    assert.equal((await poll(forgotten)).status, 404, "a request nobody waits for must not outlive 30 minutes");
    assert.equal((await poll(legacy)).status, 404);

    relay.sweep(Date.now() + 2 * 3600_000 + 3 * 60_000);
    assert.equal((await poll(long)).status, 404, "an expired request must go");
  } finally {
    relay.close();
  }
});
