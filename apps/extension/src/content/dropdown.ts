// The suggestion list under a login field.

import type { Login } from "../background/protocol.ts";
import { el, hostOf, layer, tile, type Layer } from "./ui.ts";

const STYLE = `
.surface { width: 320px; max-height: 320px; overflow-y: auto; padding: 4px 0; }
.head { display: flex; justify-content: space-between; gap: 8px; padding: 4px 12px; }
.row {
  display: flex; align-items: center; gap: 8px; width: 100%; min-height: 48px;
  padding: 6px 12px 6px 10px; text-align: left; background: none; border: 0;
  border-left: 2px solid transparent;
}
.row:hover, .row:focus-visible { background: #3f072c; border-left-color: #d89ac6; }
.row:hover .muted { color: #f2f4f7; }
.text { flex: 1; min-width: 0; display: flex; flex-direction: column; }
/* Both addresses of a related login are always readable in full. */
.wrap { white-space: normal; overflow-wrap: anywhere; }
.use {
  flex: none; border: 1px solid #7c2a63; border-radius: 6px; padding: 2px 8px; font-size: 12px;
  background: #3f072c;
}
`;

export interface Row {
  title: string;
  primary: string;
  lines: string[];
  /** A short label for what the click does, when it is more than filling. */
  action?: string;
  pick(): void;
}

let open: { layer: Layer; anchor: HTMLInputElement } | null = null;

export function closeDropdown(): void {
  if (!open) return;
  open.layer.remove();
  open = null;
  removeEventListener("scroll", follow, true);
  removeEventListener("resize", follow);
  removeEventListener("pointerdown", onOutside, true);
  removeEventListener("keydown", onKey, true);
  removeEventListener("input", onInput, true);
}

export function dropdownFor(anchor: HTMLInputElement): boolean {
  return open?.anchor === anchor;
}

function onOutside(e: Event): void {
  if (e.isTrusted && open && e.target !== open.layer.host && e.target !== open.anchor) closeDropdown();
}

function onKey(e: KeyboardEvent): void {
  if (e.isTrusted && e.key === "Escape") closeDropdown();
}

/** Someone typing wants neither the list nor what it covers hidden. */
function onInput(e: Event): void {
  if (e.isTrusted && e.target === open?.anchor) closeDropdown();
}

function place(): void {
  if (!open) return;
  const { layer: ui, anchor } = open;
  const rect = anchor.getBoundingClientRect();
  const { offsetHeight: height, offsetWidth: width } = ui.host;
  // Above the field when there is no room below.
  const below = rect.bottom + 4 + height <= innerHeight || rect.top - 4 < height;
  ui.place(below ? rect.bottom + 4 : rect.top - 4 - height, Math.max(4, Math.min(rect.left, innerWidth - width - 4)));
  ui.settle();
}

/** Follows the field. A page's own \`resize\` or \`scroll\` events move nothing. */
function follow(e: Event): void {
  if (e.isTrusted) place();
}

export function showDropdown(anchor: HTMLInputElement, rows: Row[]): void {
  closeDropdown();
  if (!rows.length) return;
  const ui = layer(STYLE);
  const box = el("div", "surface");
  box.setAttribute("role", "group");
  box.setAttribute("aria-label", "Voult suggestions");
  const head = el("div", "head muted", "Voult");
  if (location.protocol === "http:") head.append(el("span", "", "This page is not encrypted"));
  box.append(head);
  for (const row of rows) {
    const button = ui.button("row", () => {
      closeDropdown();
      row.pick();
    });
    const text = el("span", "text");
    text.append(el("span", "ellipsis", row.primary));
    for (const line of row.lines) text.append(el("span", row.action ? "muted wrap" : "muted ellipsis", line));
    button.append(tile(row.title), text);
    if (row.action) button.append(el("span", "use", row.action));
    box.append(button);
  }
  ui.root.append(box);
  ui.show();
  open = { layer: ui, anchor };
  place();
  addEventListener("scroll", follow, true);
  addEventListener("resize", follow);
  addEventListener("pointerdown", onOutside, true);
  addEventListener("keydown", onKey, true);
  addEventListener("input", onInput, true);
}

const LABELS = { google: "Google", github: "GitHub", apple: "Apple", microsoft: "Microsoft", custom: "SSO" };

export function loginRow(login: Login, pick: () => void): Row {
  const sso = login.sso.map((s) => LABELS[s.provider]).join(", ");
  const account = login.username || login.sso.map((s) => s.account).filter(Boolean).join(", ");
  const saved = hostOf(login.address);
  const row: Row = {
    title: login.title,
    primary: account || (sso ? `Sign in with ${sso}` : login.title),
    lines: [sso && account ? `${saved}, ${sso}` : saved],
    pick,
  };
  if (login.rank === "related") {
    row.lines = [`Saved for ${saved}. Use here?`, `This page: ${location.host}`];
    row.action = "Use here";
  }
  return row;
}
