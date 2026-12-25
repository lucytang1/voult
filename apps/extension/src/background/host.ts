// The one native port to `voult-browser-host`: request ids, timeouts, the
// host's control messages, and reconnecting with backoff. No Chrome globals
// here, so `node --test` can drive it.

import type { DaemonEvent, ErrorCode, HostControl, Replies, Request, ServerMessage } from "./protocol.ts";

export interface PortLike {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(f: (message: unknown) => void): void };
  onDisconnect: { addListener(f: () => void): void };
}

export class HostError extends Error {
  code: ErrorCode | "timeout" | "disconnected";
  constructor(code: ErrorCode | "timeout" | "disconnected", message: string) {
    super(message);
    this.code = code;
  }
}

export interface Handlers {
  /** A new port is open; say hello. */
  opened(): void;
  /** `installed` is false when the port closed without the host ever speaking. */
  closed(installed: boolean): void;
  control(message: HostControl["host"]): void;
  event(event: DaemonEvent): void;
}

interface Pending {
  resolve(value: unknown): void;
  reject(error: HostError): void;
  timer: ReturnType<typeof setTimeout>;
}

export const TIMEOUT = 10_000;
/** The daemon answers `request_unlock` only when the user is done. */
export const UNLOCK_TIMEOUT = 5 * 60_000;

export class Host {
  private port: PortLike | null = null;
  private pending = new Map<number, Pending>();
  private nextId = 1;
  private retry: ReturnType<typeof setTimeout> | undefined;
  private failures = 0;
  private connect: () => PortLike;
  private handlers: Handlers;

  constructor(connect: () => PortLike, handlers: Handlers) {
    this.connect = connect;
    this.handlers = handlers;
  }

  /** Opens the port now if there is none. */
  open(): void {
    if (this.port) return;
    clearTimeout(this.retry);
    let spoke = false;
    const port = this.connect();
    this.port = port;
    port.onMessage.addListener((raw) => {
      if (this.port !== port) return;
      spoke = true;
      this.failures = 0;
      this.receive(raw as ServerMessage | HostControl);
    });
    port.onDisconnect.addListener(() => {
      if (this.port !== port) return;
      this.port = null;
      this.fail("The connection to Voult closed.");
      this.handlers.closed(spoke);
      const delay = Math.min(60_000, 1000 * 2 ** this.failures++);
      this.retry = setTimeout(() => this.open(), delay);
    });
    this.handlers.opened();
  }

  /** Drops the port and opens a fresh one, so the host tries the daemon again. */
  reopen(): void {
    const port = this.port;
    this.port = null;
    port?.disconnect();
    this.fail("The connection to Voult closed.");
    this.open();
  }

  start(): void {
    this.open();
    this.port?.postMessage({ host: "start" });
  }

  /** Sends a request and returns the `with` of its reply. */
  request<K extends keyof Replies | "done">(
    body: Request,
    expect: K,
    timeout = body.do === "request_unlock" ? UNLOCK_TIMEOUT : TIMEOUT,
  ): Promise<K extends keyof Replies ? Replies[K] : undefined> {
    this.open();
    const port = this.port;
    if (!port) return Promise.reject(new HostError("disconnected", "Voult is not connected."));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new HostError("timeout", "Voult did not answer."));
      }, timeout);
      this.pending.set(id, {
        resolve: (value) => {
          const reply = value as { is: string; with?: unknown };
          if (reply.is === expect) resolve(reply.with as never);
          else reject(new HostError("protocol", "Voult sent an unexpected answer. Restart Voult."));
        },
        reject,
        timer,
      });
      port.postMessage({ id, body });
    });
  }

  private receive(message: ServerMessage | HostControl): void {
    if ("host" in message) {
      // Whatever was waiting for the daemon will never be answered.
      if (message.host === "daemon_down") this.fail("Voult is not running.");
      this.handlers.control(message.host);
    } else if ("event" in message) {
      this.handlers.event(message.event.event);
    } else if ("reply" in message) {
      const { id, result } = message.reply;
      const waiting = this.pending.get(id);
      if (!waiting) return;
      this.pending.delete(id);
      clearTimeout(waiting.timer);
      if ("Ok" in result) waiting.resolve(result.Ok);
      else waiting.reject(new HostError(result.Err.code, result.Err.message));
    }
  }

  private fail(reason: string): void {
    for (const waiting of this.pending.values()) {
      clearTimeout(waiting.timer);
      waiting.reject(new HostError("disconnected", reason));
    }
    this.pending.clear();
  }
}
