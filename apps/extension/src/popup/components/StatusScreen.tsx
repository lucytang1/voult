import { Lock } from "lucide-react";
import type { PopupMessage, Status } from "../../lib/messages.ts";
import { openTab } from "../api.ts";

const DOWNLOAD = "https://github.com/lucytang1/voult#readme";

interface Screen {
  title: string;
  text: string;
  action?: { label: string; message: PopupMessage | "download" };
}

const SCREENS: Record<Exclude<Status, "unlocked">, Screen> = {
  connecting: {
    title: "Connecting to Voult",
    text: "One moment.",
    action: { label: "Try again", message: { popup: "retry" } },
  },
  host_missing: {
    title: "Voult isn't connected to this browser",
    text: "Install the Voult app, then open this again. A browser installed as a Snap or Flatpak package cannot connect to it.",
    action: { label: "Get Voult", message: "download" },
  },
  daemon_down: {
    title: "Voult isn't running",
    text: "Start it to use your logins.",
    action: { label: "Open Voult", message: { popup: "start" } },
  },
  needs_approval: {
    title: "Approve this browser in Voult",
    text: "Unlock Voult and click Allow. If you don't see the request, ask again.",
    action: { label: "Ask again", message: { popup: "retry" } },
  },
  no_vault: {
    title: "Set up Voult first",
    text: "Choose a master password in the Voult app.",
    action: { label: "Open Voult", message: { popup: "open_app" } },
  },
  removed: {
    title: "This computer was removed",
    text: "Another computer removed it from your vault. Voult shows what you can still do.",
    action: { label: "Open Voult", message: { popup: "open_app" } },
  },
  locked: {
    title: "Voult is locked",
    text: "You type your master password in Voult, never here.",
    action: { label: "Unlock", message: { popup: "unlock" } },
  },
};

export function StatusScreen({
  status,
  busy,
  error,
  run,
}: {
  status: Exclude<Status, "unlocked">;
  busy: boolean;
  error: string | null;
  run: (message: PopupMessage) => void;
}) {
  const { title, text, action } = SCREENS[status];
  return (
    <main className="status">
      <Lock size={24} aria-hidden="true" />
      <h1>{title}</h1>
      <p>{text}</p>
      {action && (
        <button
          type="button"
          className="button button--primary"
          disabled={busy}
          autoFocus
          onClick={() => (action.message === "download" ? openTab(DOWNLOAD) : run(action.message))}
        >
          {action.label}
        </button>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </main>
  );
}
