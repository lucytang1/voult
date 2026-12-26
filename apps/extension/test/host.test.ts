import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";

import { Host, HostError, type PortLike } from "../src/background/host.ts";

class Port implements PortLike {
  sent: any[] = [];
  private receive: ((m: unknown) => void)[] = [];
  private gone: (() => void)[] = [];
  onMessage = { addListener: (f: (m: unknown) => void) => void this.receive.push(f) };
  onDisconnect = { addListener: (f: () => void) => void this.gone.push(f) };
  postMessage(m: unknown) {
    this.sent.push(m);
  }
  disconnect() {}
  say(m: unknown) {
    this.receive.forEach((f) => f(m));
  }
  drop() {
    this.gone.forEach((f) => f());
  }
}

function setup(t: TestContext) {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const ports: Port[] = [];
  const seen: unknown[] = [];
  const host = new Host(
    () => {
      ports.push(new Port());
      return ports.at(-1)!;
    },
    {
      opened: () => seen.push("opened"),
      closed: (installed) => seen.push(["closed", installed]),
      control: (c) => seen.push(c),
      event: (e) => seen.push(e),
    },
  );
  host.open();
  return { host, ports, seen };
}

const ok = (id: number, result: unknown) => ({ reply: { id, result: { Ok: result } } });
const code = (wanted: string) => (e: unknown) => e instanceof HostError && e.code === wanted;

test("replies are matched by id, in any order", async (t) => {
  const { host, ports } = setup(t);
  const a = host.request({ do: "folders" }, "folders");
  const b = host.request({ do: "generate", options: {} }, "secret");
  assert.deepEqual(ports[0].sent[0], { id: 1, body: { do: "folders" } });
  ports[0].say(ok(2, { is: "secret", with: "pw" }));
  ports[0].say(ok(1, { is: "folders", with: { folders: [], default: null } }));
  assert.equal(await b, "pw");
  assert.deepEqual(await a, { folders: [], default: null });
});

test("errors, unexpected kinds and events", async (t) => {
  const { host, ports, seen } = setup(t);
  const locked = host.request({ do: "folders" }, "folders");
  ports[0].say({ reply: { id: 1, result: { Err: { code: "locked", message: "Voult is locked." } } } });
  await assert.rejects(locked, code("locked"));
  const wrong = host.request({ do: "lock" }, "done");
  ports[0].say(ok(2, { is: "secret", with: "x" }));
  await assert.rejects(wrong, code("protocol"));
  ports[0].say({ event: { event: "unlocked" } });
  assert.equal(seen.at(-1), "unlocked");
});

test("a request times out; unlocking waits for the user", async (t) => {
  const { host } = setup(t);
  const slow = host.request({ do: "folders" }, "folders");
  let unlockSettled = false;
  const unlock = host.request({ do: "request_unlock" }, "done");
  unlock.catch(() => (unlockSettled = true));
  t.mock.timers.tick(10_000);
  await assert.rejects(slow, code("timeout"));
  assert.equal(unlockSettled, false);
  t.mock.timers.tick(5 * 60_000);
  await assert.rejects(unlock, code("timeout"));
});

test("daemon_down fails what is waiting", async (t) => {
  const { host, ports, seen } = setup(t);
  const waiting = host.request({ do: "folders" }, "folders");
  ports[0].say({ host: "daemon_down" });
  await assert.rejects(waiting, code("disconnected"));
  assert.equal(seen.at(-1), "daemon_down");
  host.start();
  assert.deepEqual(ports[0].sent.at(-1), { host: "start" });
});

test("reconnects with a growing delay, and says whether the host ever spoke", async (t) => {
  const { host, ports, seen } = setup(t);
  ports[0].drop();
  assert.deepEqual(seen.at(-1), ["closed", false]);
  t.mock.timers.tick(999);
  assert.equal(ports.length, 1);
  t.mock.timers.tick(1);
  assert.equal(ports.length, 2);
  ports[1].drop();
  t.mock.timers.tick(1999);
  assert.equal(ports.length, 2);
  t.mock.timers.tick(1);
  assert.equal(ports.length, 3);
  ports[2].say({ host: "connected" });
  ports[2].drop();
  assert.deepEqual(seen.at(-1), ["closed", true]);
  t.mock.timers.tick(1000);
  assert.equal(ports.length, 4);
  host.reopen();
  assert.equal(ports.length, 5);
  // The dropped port's late events are ignored.
  ports[3].drop();
  t.mock.timers.tick(60_000);
  assert.equal(ports.length, 5);
});
