// The save card: "Save this login?", "Update the password?", "Signed in with
// Google?". It never saves by itself, and never shows or holds a password.

import type { Card, Done } from "../lib/messages.ts";
import { el, hostOf, layer, shown, tile, type Layer } from "./ui.ts";

const STYLE = `
:host { top: 16px !important; right: 16px !important; left: auto !important; bottom: auto !important; }
.surface { width: 320px; }
.head { display: flex; align-items: center; gap: 8px; padding: 8px 8px 8px 16px; border-bottom: 1px solid #34343a; }
.head h2 { flex: 1; margin: 0; font-size: 15px; font-weight: 600; }
.icon { width: 32px; height: 32px; border: 0; border-radius: 6px; background: none; font-size: 16px; }
.icon:hover, .option:hover { background: #3f072c; }
.line { display: flex; align-items: center; gap: 12px; padding: 8px 16px; min-height: 48px; }
.line + .line { border-top: 1px solid #34343a; }
.line .text { flex: 1; min-width: 0; display: flex; flex-direction: column; }
.option {
  display: flex; align-items: center; gap: 8px; width: 100%; min-height: 32px; padding: 4px 14px;
  text-align: left; background: none; border: 0; border-left: 2px solid transparent;
}
.option[aria-checked="true"], .option[aria-selected="true"] { background: #3f072c; border-left-color: #d89ac6; }
.pill { min-width: 0; max-width: 160px; height: 32px; padding: 0 12px; border: 1px solid #7c2a63; border-radius: 6px; background: #1a1a1b; }
.foot { display: flex; justify-content: flex-end; gap: 8px; padding: 12px 16px; border-top: 1px solid #34343a; }
.button { height: 32px; padding: 0 16px; border: 1px solid #34343a; border-radius: 6px; background: none; }
.primary { background: #3f072c; border-color: #7c2a63; font-weight: 600; }
.error { padding: 0 16px 8px; color: #ff8f8f; font-size: 12px; }
`;

const LABELS = { google: "Google", github: "GitHub", apple: "Apple", microsoft: "Microsoft", custom: "SSO" };

export interface CardActions {
  confirm(folder: string | null, account: string): Promise<Done>;
  never(): void;
  dismiss(): void;
}

let open: Layer | null = null;

export function closeCard(): void {
  open?.remove();
  open = null;
}

export function showCard(card: Card, actions: CardActions): void {
  closeCard();
  const ui = layer(STYLE);
  open = ui;
  const provider = card.provider ? LABELS[card.provider] : "";
  const heading = { save: "Save this login?", update: "Update the password?", sso: `Signed in with ${provider}?` }[
    card.kind
  ];
  const box = el("div", "surface");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-label", heading);

  // The part under the header that the menus replace.
  const body = el("div");
  const menu = el("div");
  const toggle = (build: () => HTMLElement[]) => {
    const opening = !menu.childElementCount;
    menu.replaceChildren(...(opening ? build() : []));
    body.hidden = opening;
  };
  const done = () => toggle(() => []);

  const head = el("div", "head");
  const title = el("h2", "", heading);
  const more = ui.button("icon", () =>
    toggle(() => {
      const never = ui.button("option", () => {
        closeCard();
        actions.never();
      });
      never.textContent = "Never for this site";
      return [never];
    }),
  );
  more.textContent = "\u22ee";
  more.setAttribute("aria-label", "More options");
  const dismiss = () => {
    closeCard();
    actions.dismiss();
  };
  const close = ui.button("icon", dismiss);
  close.textContent = "\u00d7";
  close.setAttribute("aria-label", "Not now");
  head.append(title, more, close);

  const site = hostOf(card.origin);
  const what = el("div", "line");
  const text = el("span", "text");
  text.append(el("span", "ellipsis", site));
  text.append(el("span", "muted ellipsis", card.kind === "sso" ? `Sign in with ${provider}` : card.username || "No username"));
  what.append(tile(site), text);
  body.append(what);

  let account = card.accounts?.[0] ?? "";
  if (card.accounts?.length) {
    const group = el("div");
    group.setAttribute("role", "radiogroup");
    group.setAttribute("aria-label", `Which ${provider} account?`);
    group.append(el("div", "line muted", `Which ${provider} account?`));
    for (const name of card.accounts) {
      const option = ui.button("option", () => {
        account = name;
        for (const other of group.querySelectorAll("button")) other.setAttribute("aria-checked", String(other === option));
      });
      option.setAttribute("role", "radio");
      option.setAttribute("aria-checked", String(name === account));
      option.append(el("span", "ellipsis", name));
      group.append(option);
    }
    body.append(group);
  }

  let folder = card.folder;
  const folderName = () => card.folders.find((f) => f.id === folder)?.name ?? "Unfiled";
  const where = el("div", "line");
  where.append(el("span", "text muted", "Folder"));
  if (card.kind === "update") {
    where.append(el("span", "ellipsis", folderName()));
  } else {
    const pill = ui.button("pill ellipsis", () =>
      toggle(() =>
        [...card.folders, { id: null, name: "Unfiled" }].map(({ id, name }) => {
          const option = ui.button("option", () => {
            folder = id;
            pill.textContent = shown(folderName());
            done();
          });
          option.setAttribute("role", "option");
          option.setAttribute("aria-selected", String(id === folder));
          option.append(el("span", "ellipsis", name));
          return option;
        }),
      ),
    );
    pill.textContent = shown(folderName());
    pill.setAttribute("aria-label", "Choose folder");
    where.append(pill);
  }
  body.append(where);

  const error = el("div", "error");
  error.setAttribute("role", "alert");
  const foot = el("div", "foot");
  const later = ui.button("button", dismiss);
  later.textContent = "Not now";
  const confirm = ui.button("button primary", () => {
    void actions.confirm(folder, account).then((result) => {
      if (open !== ui) return;
      if (result.ok) closeCard();
      else error.textContent = result.message ?? "Could not save. Try again.";
    });
  });
  confirm.textContent = card.kind === "update" ? "Update" : "Save";
  foot.append(later, confirm);
  body.append(error, foot);

  box.append(head, menu, body);
  ui.root.append(box);
  ui.show();
  ui.settle();
}
