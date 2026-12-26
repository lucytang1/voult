// Content script: top frame only, isolated world. It shows suggestions when a
// login field gets the focus, notices submitted logins, and writes what the
// worker sends to this very document. Nothing is filled on load, nothing is
// submitted, and only trusted events count.

import type { SsoProvider } from "../background/protocol.ts";
import type { Card, DocumentMessage, Done, PageMessage, Suggestions } from "../lib/messages.ts";
import { closeCard, showCard } from "./card.ts";
import { fits, MAX_PASSWORD, MAX_USERNAME } from "./fields.ts";
import { findLoginForms, isUsername, isVisible, newPasswordFields, usernameOnlyField } from "./detect.ts";
import { closeDropdown, dropdownFor, loginRow, showDropdown, type Row } from "./dropdown.ts";
import { setInputValue } from "./fill.ts";
import { highlightOffer, providerForClick } from "./oauth.ts";

/** An orphaned script (extension reloaded) goes quiet instead of throwing. */
async function send<T>(message: PageMessage): Promise<T | undefined> {
  try {
    return await chrome.runtime.sendMessage<PageMessage, T>(message);
  } catch {
    return undefined;
  }
}

/**
 * Whether the user has just clicked or typed here. A script can focus a field
 * or submit a form with a "trusted" event of its own, and would learn from what
 * appears whether a login (or a guessed password) is saved.
 */
function userActed(): boolean {
  return navigator.userActivation.isActive;
}

/** The field the user picked from, until the worker's fill arrives. */
let picked: HTMLInputElement | null = null;

/** The field a list is being fetched for, so one click does not build it twice. */
let asking: HTMLInputElement | null = null;

async function suggest(field: HTMLInputElement): Promise<void> {
  const isPassword = field.type === "password";
  const forms = findLoginForms();
  if (!isPassword && !forms.some((f) => f.username === field) && !isUsername(field)) return;
  if (asking === field) return;
  const before = field.value;
  asking = field;
  const result = await send<Suggestions>({ page: "suggest" });
  asking = null;
  // Too late: the user has moved on, or is typing it themselves.
  if (!result || document.activeElement !== field || field.value !== before) return;

  if (result.state === "locked") {
    showDropdown(field, [
      {
        title: "Voult",
        primary: "Unlock Voult",
        lines: ["Then pick a login here"],
        pick: () => void unlockThenSuggest(field),
      },
    ]);
    return;
  }
  if (result.state !== "ready") return;

  if (isPassword && newPasswordFields(field).includes(field)) {
    showDropdown(field, [
      {
        title: "Voult",
        primary: "Generate a password",
        lines: ["You can save it when you sign up"],
        pick: () => {
          picked = field;
          void send<Done>({ page: "generate" });
        },
      },
    ]);
    return;
  }
  // With no password field yet, this is the first step of a two-step sign-in.
  const usernameOnly = forms.length === 0;
  const rows: Row[] = result.logins.map((login) =>
    loginRow(login, () => {
      // A login with no password points at the site's own button instead.
      if (!login.has_password && login.sso.length && highlightOffer(login.sso[0].provider)) return;
      picked = field;
      void send<Done>({ page: "fill", item: login.item, link: login.rank === "related", usernameOnly });
    }),
  );
  showDropdown(field, rows);
}

async function unlockThenSuggest(field: HTMLInputElement): Promise<void> {
  const result = await send<Done>({ page: "unlock" });
  if (!result?.ok || !field.isConnected) return;
  field.focus();
  await suggest(field);
}

/** The first login field, for the shortcut. */
function firstField(): HTMLInputElement | null {
  const form = findLoginForms()[0];
  return form ? (form.username ?? form.password) : usernameOnlyField();
}

function fill(username: string, password: string | null): void {
  // Fields are looked up again: the page may have changed them since the click.
  const forms = findLoginForms();
  const form = forms.find((f) => f.password === picked || f.username === picked) ?? forms[0];
  const nameField = form ? form.username : picked && isVisible(picked) ? picked : usernameOnlyField();
  picked = null;
  if (nameField && username) setInputValue(nameField, username);
  if (password !== null && form?.password.type === "password") setInputValue(form.password, password);
}

// --- Saving ------------------------------------------------------------------

async function refreshCard(): Promise<void> {
  const midChoice =
    findLoginForms().length > 0 && /\/(login|signin|sign-in|auth|oauth|authorize)/i.test(location.pathname);
  const card = await send<Card | null>({ page: "card", midChoice });
  if (!card || !("kind" in card)) return;
  showCard(card, {
    confirm: async (folder, account) => {
      const message: PageMessage =
        card.kind === "sso"
          ? { page: "sso_save", account, folder }
          : card.kind === "update"
            ? { page: "update" }
            : { page: "save", folder };
      return (await send<Done>(message)) ?? { ok: false };
    },
    never: () => void send({ page: "never" }),
    dismiss: () => void send({ page: "dismiss" }),
  });
}

let lastSent = "";

/** Reads a submitted form once and hands it to the worker. */
async function capture(form: HTMLFormElement | null): Promise<void> {
  const login = findLoginForms().find((f) => !form || f.password.form === form);
  if (!login) {
    const name = form && [...form.querySelectorAll("input")].find((i) => isUsername(i) && isVisible(i));
    if (name?.value && fits(name.value, MAX_USERNAME)) await send({ page: "username", username: name.value });
    return;
  }
  // A change-password form saves the new one.
  const password = newPasswordFields(login.password)[0]?.value || login.password.value;
  const username = login.username?.value ?? "";
  // Too long for the daemon: not offered at all.
  if (password.length < 4 || !fits(password, MAX_PASSWORD) || !fits(username, MAX_USERNAME)) return;
  const key = `${username}\n${password}`;
  if (key === lastSent) return;
  lastSent = key;
  await send({ page: "submitted", username, password });
  await refreshCard();
}

addEventListener(
  "submit",
  (e) => {
    if (e.isTrusted && userActed() && e.target instanceof HTMLFormElement) void capture(e.target);
  },
  true,
);
// Sign-ins that navigate without a submit event.
addEventListener("beforeunload", (e) => {
  if (e.isTrusted && userActed() && findLoginForms().some((f) => f.password.value)) void capture(null);
});

// --- Page events -------------------------------------------------------------

document.addEventListener("focusin", (e) => {
  const field = e.target;
  if (!e.isTrusted || !(field instanceof HTMLInputElement) || dropdownFor(field)) return;
  closeDropdown();
  if (userActed() && isVisible(field)) void suggest(field);
});

document.addEventListener(
  "click",
  (e) => {
    if (!e.isTrusted) return;
    // A field that was focused without the user (autofocus) fires nothing more.
    const field = e.target;
    if (field instanceof HTMLInputElement && field === document.activeElement && !dropdownFor(field)) {
      if (isVisible(field)) void suggest(field);
    }
    const provider: SsoProvider | null = providerForClick(e.target);
    if (provider) void send({ page: "sso_click", provider });
  },
  true,
);

chrome.runtime.onMessage.addListener((message: DocumentMessage, sender, respond) => {
  if (sender.id !== chrome.runtime.id) return false;
  switch (message.do) {
    case "ping":
      break;
    case "fill":
      fill(message.username, message.password);
      break;
    case "fill_new": {
      const field = picked?.isConnected ? picked : firstField();
      if (field?.type === "password") {
        for (const input of newPasswordFields(field)) setInputValue(input, message.password);
      }
      picked = null;
      break;
    }
    case "highlight":
      highlightOffer(message.provider);
      break;
    case "choose": {
      const field = firstField();
      if (!field) break;
      closeDropdown();
      field.focus();
      // The keys were pressed in Chrome, not in the page: no page activation.
      if (!dropdownFor(field)) void suggest(field);
      break;
    }
    case "shortcut":
      void send({ page: "shortcut" });
      break;
    case "card":
      void refreshCard();
      break;
    case "close":
      closeDropdown();
      closeCard();
      break;
  }
  respond(true);
  return false;
});

// A sign-in that returns by way of the history API.
(window as { navigation?: EventTarget }).navigation?.addEventListener("currententrychange", () => {
  closeDropdown();
  closeCard();
  void refreshCard();
});

void refreshCard();
// The user may have clicked into a field before this script ran.
if (userActed() && document.activeElement instanceof HTMLInputElement) void suggest(document.activeElement);
