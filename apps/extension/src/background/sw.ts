// Service worker: a thin client of the Voult daemon. It keeps no vault, no
// keys and no logins; it asks each time. Page origins come from Chrome's
// sender data, never from a page, and a password is only ever delivered to the
// document (`documentId`) that was there when the user clicked.

import { Host, HostError, type PortLike } from "./host.ts";
import { TabMemory } from "./memory.ts";
import type { DaemonEvent, HostControl, ItemId, Login } from "./protocol.ts";
import { browserName, inFolder } from "../lib/display.ts";
import { fits, MAX_ACCOUNT, MAX_FOLDER_ID, MAX_ORIGIN, MAX_PASSWORD, MAX_USERNAME } from "../lib/limits.ts";
import {
  CHANGED,
  type Card,
  type Done,
  type DocumentMessage,
  type PageMessage,
  type PopupList,
  type PopupMessage,
  type PopupStatus,
  type Status,
  type Suggestions,
} from "../lib/messages.ts";

const HOST = "app.voult.host";
const START_WAIT = 8_000;
/** 100 000 logins: only there so a faulty `more` cannot loop for ever. */
const MAX_PAGES = 1_000;

let status: Status = "connecting";
/** The daemon was greeted before it had a vault, so it could not ask to allow us. */
let askedTooEarly = false;
let clearSeconds = 30;
const tabs = new TabMemory();
/** Settles once the current port's daemon connection has been greeted. */
let greeting: Promise<void> = Promise.resolve();
let greeted: () => void = () => undefined;
let started: (() => void) | null = null;

const host = new Host(() => chrome.runtime.connectNative(HOST) as unknown as PortLike, {
  opened() {
    status = "connecting";
    // The host speaks first: `connected` or `daemon_down`.
    greeting = new Promise((resolve) => {
      greeted = resolve;
      setTimeout(resolve, START_WAIT);
    });
  },
  closed(installed) {
    // lastError must be read, or Chrome reports it as unchecked.
    const reason = chrome.runtime.lastError?.message;
    console.warn(`[voult] native port closed: ${reason ?? "no reason"}`);
    setStatus(installed ? "connecting" : "host_missing");
    greeted();
    started?.();
  },
  control: onControl,
  event: onEvent,
});

function setStatus(next: Status): void {
  if (status === next) return;
  status = next;
  console.info(`[voult] ${next}`);
  changed();
}

/** Tells an open popup to read again. */
function changed(): void {
  chrome.runtime.sendMessage(CHANGED).catch(() => undefined);
}

let secretPromise: Promise<string> | null = null;

/** Identifies this browser profile to the daemon, which stores only a hash. */
function browserSecret(): Promise<string> {
  return (secretPromise ??= (async () => {
    const { browserSecret } = await chrome.storage.local.get("browserSecret");
    if (typeof browserSecret === "string") return browserSecret;
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const secret = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    await chrome.storage.local.set({ browserSecret: secret });
    return secret;
  })());
}

/** `connect` must be the first request on every connection to the daemon. */
async function greet(): Promise<void> {
  const brands = (navigator as { userAgentData?: { brands: { brand: string }[] } }).userAgentData?.brands;
  try {
    const secret = await browserSecret();
    await host.request({ do: "connect", secret, browser: browserName(brands ?? []) }, "state").catch((e) => {
      // Either answer is fine here; `state` below says which.
      if (!(e instanceof HostError && (e.code === "needs_approval" || e.code === "protocol"))) throw e;
    });
    await readState();
    askedTooEarly = status === "no_vault";
  } catch (e) {
    note(e);
  }
}

async function readState(): Promise<void> {
  try {
    const reply = await host.request({ do: "state" }, "state");
    clearSeconds = reply.clear_clipboard_seconds;
    setStatus(reply.state);
  } catch (e) {
    note(e);
  }
}

/** Keeps `status` in step with what an error says about the daemon. */
function note(error: unknown): void {
  if (!(error instanceof HostError)) return;
  if (error.code === "locked") setStatus("locked");
  else if (error.code === "offline") setStatus("daemon_down");
  else if (error.code === "needs_approval") setStatus("needs_approval");
  else if (error.code === "no_vault") setStatus("no_vault");
  else if (error.code === "not_member") setStatus("removed");
  else if (error.code !== "disconnected") console.warn(`[voult] request failed: ${error.code}`);
}

/**
 * Connects if needed and waits for the greeting: the daemon refuses anything
 * sent before \`connect\`, as it would right after Chrome restarted the worker.
 */
async function ready(): Promise<void> {
  host.open();
  await greeting;
}

/** Connects if needed and returns a status that is current. */
async function current(): Promise<Status> {
  await ready();
  // A greeting that failed (the daemon errs or hangs) is tried again.
  if (status === "connecting") await (greeting = greet());
  // Without a greeting the daemon would only say "needs approval".
  if (status !== "daemon_down" && status !== "host_missing" && status !== "connecting") await readState();
  return status;
}

/** The host watches the daemon and says when it goes and comes back. */
function onControl(message: HostControl["host"]): void {
  if (message === "daemon_down") {
    setStatus("daemon_down");
    tabs.forgetChosen();
    closeAll();
    greeted();
    started?.();
    return;
  }
  // Every `connected` is a new daemon connection, which wants `connect` first.
  const done = greet().then(() => {
    greeted();
    started?.();
    offerWaiting();
  });
  greeting = done;
}

function onEvent(event: DaemonEvent): void {
  if (event === "locked") {
    setStatus("locked");
    tabs.forgetChosen();
    closeAll();
    void chrome.storage.session.remove("folder");
    // Removal from the vault arrives as a lock too: ask which this was.
    void readState();
  } else if (event === "unlocked" && askedTooEarly) {
    // The vault has just been made: greeting again is what raises the question.
    greeting = greet();
  } else if (event === "unlocked") {
    setStatus("unlocked");
    offerWaiting();
  } else if (event === "browser_approved") {
    void readState().then(offerWaiting);
  }
  changed();
}

/** Takes suggestions and cards, with their usernames, off every page. */
function closeAll(): void {
  void chrome.tabs.query({}).then((all) => {
    for (const { id } of all) {
      if (id !== undefined) {
        chrome.tabs.sendMessage(id, { do: "close" } satisfies DocumentMessage, { frameId: 0 }).catch(() => undefined);
      }
    }
  });
}

/** Logins submitted while locked are offered now. */
function offerWaiting(): void {
  for (const tab of tabs.waiting()) {
    chrome.tabs.sendMessage(tab, { do: "card" } satisfies DocumentMessage, { frameId: 0 }).catch(() => undefined);
  }
}

async function unlock(): Promise<boolean> {
  try {
    await host.request({ do: "request_unlock" }, "done");
  } catch (e) {
    note(e);
  }
  await readState();
  return status === "unlocked";
}

async function folderFilter(): Promise<string | null> {
  const { folder } = await chrome.storage.session.get("folder");
  return typeof folder === "string" ? folder : null;
}

async function loginsFor(origin: string): Promise<Login[]> {
  return inFolder(await host.request({ do: "logins_for", origin }, "logins"), await folderFilter());
}

/** One document of one tab, fixed at the moment of the user's click. */
interface Target {
  tab: number;
  documentId: string;
  origin: string;
}

function send(target: Target, message: DocumentMessage): Promise<unknown> {
  return chrome.tabs.sendMessage(target.tab, message, { documentId: target.documentId });
}

function isWeb(origin: string): boolean {
  return /^https?:/.test(origin) && fits(origin, MAX_ORIGIN);
}

/** The current tab's top document. Needs `activeTab`, which the popup has. */
async function activeTarget(): Promise<Target | null> {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined) return null;
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => window.origin,
    });
    const origin = result?.result;
    if (!result?.documentId || !origin || !isWeb(origin)) return null;
    return { tab: tab.id, documentId: result.documentId, origin };
  } catch {
    // A browser page, the web store, or no access.
    return null;
  }
}

/**
 * Puts one login into `target`. `link` records a "Use here?" answer first, and
 * is honoured only for a login the daemon itself ranks as related.
 */
async function fill(target: Target, item: ItemId, link: boolean, usernameOnly: boolean): Promise<Done> {
  const login = (await host.request({ do: "logins_for", origin: target.origin }, "logins")).find(
    (l) => l.item === item,
  );
  if (!login || (login.rank === "related" && !link)) {
    return { ok: false, message: "This login is not saved for this site." };
  }
  try {
    await send(target, { do: "ping" });
  } catch {
    return { ok: false, message: "The page changed. Nothing was filled." };
  }
  if (login.rank === "related") {
    await host.request({ do: "link_origin", item, origin: target.origin }, "done");
  }
  if (usernameOnly) {
    // The password is not requested until the page asks for it.
    tabs.set(target.tab, "chosen", { item, username: login.username });
    await send(target, { do: "fill", username: login.username, password: null });
  } else {
    const creds = await host.request({ do: "fill", item, origin: target.origin }, "credentials");
    // Addressed to the document: if it is gone, Chrome delivers to nothing.
    await send(target, { do: "fill", username: creds.username, password: creds.password });
    tabs.delete(target.tab, "chosen");
  }
  return { ok: true };
}

async function suggest(target: Target): Promise<Suggestions> {
  const now = await current();
  if (now === "locked") return { state: "locked" };
  if (now !== "unlocked") return { state: "none" };
  const logins = await loginsFor(target.origin);
  const chosen = tabs.get(target.tab, "chosen")?.item;
  logins.sort((a, b) => Number(b.item === chosen) - Number(a.item === chosen));
  const items = logins.filter((l) => l.rank === "related").map((l) => l.item);
  tabs.set(target.tab, "offered", { documentId: target.documentId, items });
  return { state: "ready", logins };
}

/**
 * "Use here?" from a page. Honoured only for a login offered to this very
 * document, once, while the user has that tab in front. A page process that was
 * taken over can still ask for the offer and take it with no click (plan 12);
 * it could as well be the saved site, which Chrome keeps in the same process.
 */
async function mayLink(target: Target, item: ItemId): Promise<boolean> {
  const tab = await chrome.tabs.get(target.tab).catch(() => null);
  return !!tab?.active && tabs.takeOffer(target.tab, target.documentId, item);
}

async function destinations(): Promise<Pick<Card, "folders" | "folder">> {
  const reply = await host.request({ do: "folders" }, "folders");
  const filter = await folderFilter();
  const wanted = filter === "unfiled" ? null : (filter ?? reply.default);
  return { folders: reply.folders, folder: reply.folders.some((f) => f.id === wanted) ? wanted : null };
}

/** What this document should offer to save, if anything. */
async function card(target: Target, midChoice: boolean): Promise<Card | null> {
  const submitted = tabs.get(target.tab, "submitted");
  if (submitted?.origin === target.origin) {
    const offer = await host.request({ do: "check_login", ...submitted }, "save_offer");
    if (offer.offer === "nothing") {
      tabs.delete(target.tab, "submitted");
      return null;
    }
    const where = await destinations();
    if (offer.offer === "update") {
      // An update never moves the login, so only its own folder is shown.
      const login = (await host.request({ do: "logins_for", origin: target.origin }, "logins")).find(
        (l) => l.item === offer.item,
      );
      where.folder = login?.folder ?? null;
    }
    return { kind: offer.offer, origin: target.origin, username: submitted.username, ...where };
  }
  const click = tabs.get(target.tab, "sso");
  if (click?.origin === target.origin && !midChoice) {
    const offer = await host.request({ do: "check_sso", origin: click.origin, provider: click.provider }, "sso_offer");
    if (!offer.offer) {
      tabs.delete(target.tab, "sso");
      return null;
    }
    return {
      kind: "sso",
      origin: target.origin,
      username: "",
      provider: click.provider,
      accounts: offer.accounts.slice(0, 8),
      ...(await destinations()),
    };
  }
  return null;
}

/** The tab's own icon, stored with a new login. */
function favicon(sender: chrome.runtime.MessageSender): string | null {
  const url = sender.tab?.favIconUrl;
  return url && /^https?:\/\//.test(url) && url.length <= 2048 ? url : null;
}

const PROVIDERS = ["google", "github", "apple", "microsoft", "custom"];

/**
 * The content script caps what it sends, but a page process that was taken over
 * can send anything: nothing oversized or unknown is kept or reaches the host.
 */
function acceptable(msg: PageMessage): boolean {
  switch (msg.page) {
    case "username":
      return fits(msg.username, MAX_USERNAME);
    case "submitted":
      return fits(msg.username, MAX_USERNAME) && fits(msg.password, MAX_PASSWORD);
    case "save":
      return msg.folder === null || fits(msg.folder, MAX_FOLDER_ID);
    case "sso_click":
      return PROVIDERS.includes(msg.provider);
    case "sso_save":
      return fits(msg.account, MAX_ACCOUNT) && (msg.folder === null || fits(msg.folder, MAX_FOLDER_ID));
    default:
      return true;
  }
}

async function answerPage(msg: PageMessage, target: Target, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const { tab, origin } = target;
  const submitted = tabs.get(tab, "submitted");
  const click = tabs.get(tab, "sso");
  if (!acceptable(msg)) return { ok: false, message: "That is too long to save." } satisfies Done;
  switch (msg.page) {
    case "suggest":
      return suggest(target);
    case "unlock":
      return { ok: await unlock() } satisfies Done;
    case "fill":
      if (msg.link && !(await mayLink(target, msg.item))) {
        return { ok: false, message: "This login is not saved for this site." } satisfies Done;
      }
      return fill(target, msg.item, msg.link, msg.usernameOnly);
    case "generate": {
      const password = await host.request({ do: "generate", options: {} }, "secret");
      await send(target, { do: "fill_new", password });
      return { ok: true } satisfies Done;
    }
    case "username": {
      const chosen = tabs.get(tab, "chosen");
      // The same name keeps the picked login first on the next step.
      tabs.set(tab, "chosen", chosen?.username === msg.username ? chosen : { username: msg.username });
      return { ok: true } satisfies Done;
    }
    case "submitted": {
      // A username from an earlier step names the account.
      const username = msg.username || (tabs.get(tab, "chosen")?.username ?? "");
      // The user chose a password, so a pending SSO click is stale.
      tabs.delete(tab, "sso");
      tabs.set(tab, "submitted", { origin, username, password: msg.password });
      return { ok: true } satisfies Done;
    }
    case "card":
      return (await current()) === "unlocked" ? card(target, msg.midChoice) : null;
    case "save":
      if (submitted?.origin !== origin) break;
      await host.request(
        // To the daemon `null` is the default folder and "" is Unfiled.
        { do: "save", ...submitted, title: null, folder: msg.folder ?? "", favicon: favicon(sender) },
        "id",
      );
      tabs.delete(tab, "submitted");
      return { ok: true } satisfies Done;
    case "update": {
      if (submitted?.origin !== origin) break;
      // Asked again: the item id never comes from the page.
      const offer = await host.request({ do: "check_login", ...submitted }, "save_offer");
      if (offer.offer !== "update") break;
      await host.request({ do: "update", item: offer.item, origin, password: submitted.password }, "id");
      tabs.delete(tab, "submitted");
      return { ok: true } satisfies Done;
    }
    case "sso_click":
      tabs.set(tab, "sso", { origin, provider: msg.provider });
      return { ok: true } satisfies Done;
    case "sso_save":
      if (click?.origin !== origin) break;
      await host.request(
        {
          do: "save_sso",
          origin,
          provider: click.provider,
          account: msg.account,
          folder: msg.folder ?? "",
          favicon: favicon(sender),
        },
        "id",
      );
      tabs.delete(tab, "sso");
      return { ok: true } satisfies Done;
    case "never":
      await host.request({ do: "never", origin }, "done");
      tabs.delete(tab, "submitted");
      tabs.delete(tab, "sso");
      return { ok: true } satisfies Done;
    case "dismiss":
      tabs.delete(tab, submitted?.origin === origin ? "submitted" : "sso");
      return { ok: true } satisfies Done;
    case "shortcut":
      await fillBest(target);
      return { ok: true } satisfies Done;
  }
  return { ok: false, message: "There is nothing to save any more." } satisfies Done;
}

/** The shortcut: fills the best match into the page the keys were pressed on. */
async function fillBest(target: Target): Promise<void> {
  const now = await current();
  if (now !== "unlocked" && !(now === "locked" && (await unlock()))) return;
  const logins = await loginsFor(target.origin);
  const chosen = tabs.get(target.tab, "chosen")?.item;
  const exact = logins.filter((l) => l.rank === "exact" && l.has_password);
  // Only an unambiguous exact match fills by itself.
  const pick = exact.find((l) => l.item === chosen) ?? (exact.length === 1 ? exact[0] : undefined);
  if (pick) await fill(target, pick.item, false, false);
  else if (logins.length) await send(target, { do: "choose" });
}

async function popupStatus(): Promise<PopupStatus> {
  return { status, clearSeconds, folder: await folderFilter() };
}

async function search(text: string): Promise<Login[]> {
  const items: Login[] = [];
  for (let page = 0; page < MAX_PAGES; page++) {
    const reply = await host.request({ do: "search", text, page }, "search");
    items.push(...reply.items);
    if (!reply.more) break;
  }
  return items;
}

async function answerPopup(msg: PopupMessage): Promise<unknown> {
  switch (msg.popup) {
    case "status":
      await current();
      break;
    case "read":
      break;
    case "start": {
      const done = new Promise<void>((resolve) => {
        started = resolve;
        setTimeout(resolve, START_WAIT);
      });
      host.start();
      await done;
      started = null;
      break;
    }
    case "retry":
      host.reopen();
      await greeting;
      break;
    case "unlock":
      await unlock();
      break;
    case "open_app":
      await host.request({ do: "open_app" }, "done");
      break;
    case "lock":
      await host.request({ do: "lock" }, "done");
      await readState();
      break;
    case "folder":
      if (msg.folder === null) await chrome.storage.session.remove("folder");
      else await chrome.storage.session.set({ folder: msg.folder });
      break;
    case "list": {
      const target = await activeTarget();
      const [items, folders, matches] = await Promise.all([
        search(msg.text),
        host.request({ do: "folders" }, "folders"),
        target ? host.request({ do: "logins_for", origin: target.origin }, "logins") : [],
      ]);
      return { items, folders: folders.folders, matches, origin: target?.origin ?? null } satisfies PopupList;
    }
    case "reveal":
      return { password: await host.request({ do: "reveal", item: msg.item, field: "password" }, "secret") };
    case "copied":
      await host.request({ do: "copied", text: msg.text }, "done");
      return { ok: true } satisfies Done;
    case "fill": {
      const target = await activeTarget();
      return target
        ? fill(target, msg.item, msg.link, false)
        : ({ ok: false, message: "Voult cannot fill this page." } satisfies Done);
    }
    case "highlight": {
      const target = await activeTarget();
      if (target) await send(target, { do: "highlight", provider: msg.provider });
      return { ok: true } satisfies Done;
    }
  }
  return popupStatus();
}

chrome.runtime.onMessage.addListener((msg: PageMessage | PopupMessage, sender, respond) => {
  if (sender.id !== chrome.runtime.id || typeof msg !== "object") return false;
  let answer: Promise<unknown>;
  if ("popup" in msg) {
    // Listing, revealing and searching are for our own pages only.
    if (!sender.url?.startsWith(chrome.runtime.getURL(""))) return false;
    // These report on the connection, or repair it.
    const own = msg.popup === "status" || msg.popup === "read" || msg.popup === "start" || msg.popup === "retry";
    answer = own ? answerPopup(msg) : ready().then(() => answerPopup(msg));
  } else {
    // Top documents only, with the origin Chrome reports ("null" when sandboxed).
    const tab = sender.tab?.id;
    if (tab === undefined || sender.frameId !== 0 || !sender.documentId) return false;
    if (!sender.origin || !isWeb(sender.origin)) return false;
    const target = { tab, documentId: sender.documentId, origin: sender.origin };
    answer = ready().then(() => answerPage(msg, target, sender));
  }
  answer.then(respond, (e: unknown) => {
    note(e);
    respond(
      "page" in msg && msg.page === "suggest"
        ? ({ state: "none" } satisfies Suggestions)
        : "page" in msg && msg.page === "card"
          ? null
          : { ok: false, message: e instanceof HostError ? e.message : "Something went wrong. Try again." },
    );
  });
  return true;
});

// The page answers with a message of its own, so the document and origin come
// from Chrome's sender data. Asking for them with `scripting` here can fail: the
// page may not yet know of the `activeTab` grant this key press gave.
chrome.commands.onCommand.addListener((command, tab) => {
  if (command !== "fill-best-match" || tab?.id === undefined) return;
  chrome.tabs
    .sendMessage(tab.id, { do: "shortcut" } satisfies DocumentMessage, { frameId: 0 })
    // A page Voult does not run on.
    .catch(() => undefined);
});

chrome.tabs.onRemoved.addListener((tab) => tabs.closeTab(tab));

host.open();
