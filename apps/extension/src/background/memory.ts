// What the worker remembers per tab. Memory only: a captured password must
// never reach any storage area.

import type { ItemId, SsoProvider } from "./protocol.ts";

/**
 * Who is signing in, from a username-only page until the password step: the
 * login picked there (its id, never its password) or the name that was typed.
 */
export interface Chosen {
  item?: ItemId;
  username: string;
}

/** The related logins listed for one document: each may be filled there once. */
export interface Offered {
  documentId: string;
  items: ItemId[];
}

/** A submitted login not yet saved or refused. Outlives a lock. */
export interface Submitted {
  origin: string;
  username: string;
  password: string;
}

/** A "Continue with X" click waiting for the return trip. */
export interface SsoClick {
  origin: string;
  provider: SsoProvider;
}

interface Entries {
  chosen: Chosen;
  submitted: Submitted;
  sso: SsoClick;
  offered: Offered;
}

export const TTL: Record<keyof Entries, number> = {
  chosen: 5 * 60_000,
  submitted: 30 * 60_000,
  sso: 10 * 60_000,
  offered: 10 * 60_000,
};

export class TabMemory {
  private tabs = new Map<number, { [K in keyof Entries]?: { value: Entries[K]; until: number } }>();
  private now: () => number;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  set<K extends keyof Entries>(tab: number, key: K, value: Entries[K]): void {
    this.prune();
    const entry = this.tabs.get(tab) ?? {};
    entry[key] = { value, until: this.now() + TTL[key] } as never;
    this.tabs.set(tab, entry);
    // Expired values must leave memory even if nothing reads them again.
    const timer: unknown = setTimeout(() => this.prune(), TTL[key] + 1_000);
    (timer as { unref?(): void }).unref?.(); // Node only: tests can exit
  }

  get<K extends keyof Entries>(tab: number, key: K): Entries[K] | undefined {
    this.prune();
    return this.tabs.get(tab)?.[key]?.value as Entries[K] | undefined;
  }

  delete(tab: number, key: keyof Entries): void {
    delete this.tabs.get(tab)?.[key];
  }

  closeTab(tab: number): void {
    this.tabs.delete(tab);
  }

  /** Uses up the offer of `item` to this document, if there was one. */
  takeOffer(tab: number, documentId: string, item: ItemId): boolean {
    const offer = this.get(tab, "offered");
    const at = offer?.documentId === documentId ? offer.items.indexOf(item) : -1;
    if (at < 0) return false;
    offer!.items.splice(at, 1);
    return true;
  }

  /** On a lock: what was picked or offered no longer counts. */
  forgetChosen(): void {
    for (const entry of this.tabs.values()) {
      delete entry.chosen;
      delete entry.offered;
    }
  }

  /** Tabs with something to offer once Voult is unlocked. */
  waiting(): number[] {
    this.prune();
    return [...this.tabs].filter(([, e]) => e.submitted || e.sso).map(([tab]) => tab);
  }

  private prune(): void {
    for (const [tab, entry] of this.tabs) {
      for (const key of Object.keys(entry) as (keyof Entries)[]) {
        if (entry[key]!.until <= this.now()) delete entry[key];
      }
      if (Object.keys(entry).length === 0) this.tabs.delete(tab);
    }
  }
}
