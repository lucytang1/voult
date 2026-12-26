// Login-form discovery. Only visible, enabled fields count: hidden inputs are
// a credential-harvesting pattern and are never filled.

import { looksLikeUsername, newPasswordIndexes } from "./fields.ts";

export interface LoginForm {
  password: HTMLInputElement;
  username: HTMLInputElement | null;
}

export function isVisible(el: HTMLElement): boolean {
  if (el instanceof HTMLInputElement && (el.disabled || el.readOnly)) return false;
  const rect = el.getBoundingClientRect();
  if (rect.width < 2 || rect.height < 2) return false;
  if (rect.right + window.scrollX <= 0 || rect.bottom + window.scrollY <= 0) return false;
  return el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
}

function visibleInputs(root: ParentNode, selector: string): HTMLInputElement[] {
  return [...root.querySelectorAll<HTMLInputElement>(selector)].filter(isVisible);
}

function usernamePeer(password: HTMLInputElement): HTMLInputElement | null {
  const form = password.form;
  const scope: ParentNode = form ?? document;
  const hinted = visibleInputs(scope, 'input[autocomplete~="username"], input[autocomplete~="email"]');
  if (hinted[0]) return hinted[0];
  if (form) {
    const typed = visibleInputs(form, 'input[type="text"], input[type="email"], input:not([type])');
    if (typed[0]) return typed[0];
  }
  // The nearest text field before the password, for fields outside a form.
  const before = visibleInputs(document, 'input[type="text"], input[type="email"]').filter(
    (el) => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
  );
  return before.at(-1) ?? null;
}

export function findLoginForms(): LoginForm[] {
  return visibleInputs(document, 'input[type="password"]').map((password) => ({
    password,
    username: usernamePeer(password),
  }));
}

/** The password fields around `field` that expect a new password. */
export function newPasswordFields(field: HTMLInputElement): HTMLInputElement[] {
  const all = visibleInputs(field.form ?? document, 'input[type="password"]');
  return newPasswordIndexes(all.map((el) => el.getAttribute("autocomplete") ?? "")).map((i) => all[i]);
}

/** The username field of a page that asks for it before the password. */
export function usernameOnlyField(): HTMLInputElement | null {
  return visibleInputs(document, "input").find(isUsername) ?? null;
}

export function isUsername(el: HTMLInputElement): boolean {
  return looksLikeUsername({
    type: el.type,
    autocomplete: el.getAttribute("autocomplete") ?? "",
    name: el.name,
    id: el.id,
  });
}
