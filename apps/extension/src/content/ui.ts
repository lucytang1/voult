// Our own UI inside a hostile page. It lives in a closed shadow root in the
// top layer, and a button acts only on a real click that landed on it while it
// was actually visible. The page can still remove or move it; it cannot press
// it, or get a press out of a click meant for something else.

const BASE = `
:host {
  all: initial !important; display: block !important; position: fixed !important;
  top: auto !important; left: auto !important; right: auto !important; bottom: auto !important; margin: 0 !important; padding: 0 !important; border: 0 !important;
  width: max-content !important; height: max-content !important; overflow: visible !important;
  background: transparent !important; opacity: 1 !important; visibility: visible !important;
  filter: none !important; transform: none !important; translate: none !important;
  scale: none !important; rotate: none !important; clip-path: none !important; mask: none !important;
  mix-blend-mode: normal !important; zoom: 1 !important; pointer-events: auto !important;
  content-visibility: visible !important; z-index: 2147483647 !important;
}
* { box-sizing: border-box; }
.surface {
  background: #160d1b; color: #f2f4f7; border: 1px solid #7c2a63; border-radius: 10px;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45); overflow: hidden;
  font: 13px/1.45 Inter, system-ui, sans-serif; text-align: left; letter-spacing: normal;
}
button { font: inherit; color: inherit; cursor: pointer; margin: 0; }
button:focus { outline: none; }
button:focus-visible { outline: 2px solid #d89ac6; outline-offset: -2px; }
.ellipsis { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.muted { color: #7e8590; font-size: 12px; }
.tile {
  flex: none; display: inline-flex; align-items: center; justify-content: center;
  width: 24px; height: 24px; border-radius: 6px; font-size: 12px; font-weight: 600;
}
`;

/** Shown, and unmoved, this long before a click counts, so nothing can jump under it. */
const SETTLE_MS = 300;

export interface Layer {
  host: HTMLElement;
  root: ShadowRoot;
  /** A guarded button: `act` runs only for a genuine press. */
  button(className: string, act: () => void): HTMLButtonElement;
  /** Shows it. Position it in the same task, then call \`settle\`. */
  show(): void;
  /**
   * Puts the top left corner here. The rule lives inside the closed root: the
   * page cannot reach it, unlike anything set on the host element.
   */
  place(top: number, left: number): void;
  /** Remembers where we are. Clicks count only there, and only after a moment. */
  settle(): void;
  remove(): void;
}

export function layer(style: string): Layer {
  const host = document.createElement("div");
  host.popover = "manual";
  const root = host.attachShadow({ mode: "closed" });
  const sheet = document.createElement("style");
  sheet.textContent = BASE + style;
  const position = document.createElement("style");
  root.append(sheet, position);

  // Where we put ourselves, and since when.
  let at = { x: 0, y: 0 };
  let movedAt = 0;
  const settle = () => {
    const { x, y } = host.getBoundingClientRect();
    if (x !== at.x || y !== at.y) movedAt = performance.now();
    at = { x, y };
  };

  // IntersectionObserver v2 reports covering, opacity, filters and transforms,
  // including overlays that let hit testing pass through them.
  const visibleSince = new Map<Element, number>();
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries as (IntersectionObserverEntry & { isVisible?: boolean })[]) {
        if (!entry.isVisible) visibleSince.delete(entry.target);
        else if (!visibleSince.has(entry.target)) visibleSince.set(entry.target, performance.now());
      }
    },
    { threshold: [0, 0.5, 1], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
  );

  return {
    host,
    root,
    button(className, act) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = className;
      // Keep the focus in the page's field.
      button.addEventListener("mousedown", (e) => e.preventDefault());
      button.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        const since = visibleSince.get(button);
        if (!e.isTrusted || since === undefined || performance.now() - since < SETTLE_MS) return;
        // Something other than us moved it (zoom, a changed containing block),
        // or it moved so recently that the click was meant for what was there.
        const { x, y } = host.getBoundingClientRect();
        if (x !== at.x || y !== at.y || performance.now() - movedAt < SETTLE_MS) return;
        // A keyboard press has no position to check.
        if (e.detail > 0) {
          if (document.elementFromPoint(e.clientX, e.clientY) !== host) return;
          if (!button.contains(root.elementFromPoint(e.clientX, e.clientY))) return;
        }
        act();
      });
      observer.observe(button);
      return button;
    },
    show() {
      document.documentElement.append(host);
      host.showPopover();
    },
    place(top, left) {
      position.textContent = `:host { top: ${top}px !important; left: ${left}px !important; }`;
    },
    settle,
    remove() {
      observer.disconnect();
      host.remove();
    },
  };
}

/** Without the bidi controls: the content scripts' copy of `lib/display.ts`. */
export function shown(text: string): string {
  return text.replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, "");
}

export function el(tag: string, className = "", text?: string): HTMLElement {
  const node = document.createElement(tag);
  node.className = className;
  // Titles, usernames and folder names: values stay as they are, shown ones do not reorder.
  if (text !== undefined) node.textContent = shown(text);
  return node;
}

/** A letter tile in a muted colour from the title. No images, no requests. */
export function tile(title: string): HTMLElement {
  let hash = 0;
  for (const c of title) hash = (hash * 31 + c.codePointAt(0)!) >>> 0;
  const node = el("span", "tile", (title.trim()[0] ?? "?").toUpperCase());
  node.setAttribute("aria-hidden", "true");
  node.style.background = `hsl(${hash % 360} 30% 28%)`;
  return node;
}

export function hostOf(address: string): string {
  try {
    return new URL(address).host.replace(/^www\./, "");
  } catch {
    return shown(address);
  }
}
