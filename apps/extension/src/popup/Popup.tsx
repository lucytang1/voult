import { useCallback, useEffect, useRef, useState } from "react";
import { Lock, Menu, Search } from "lucide-react";
import { copiedMessage, inFolder, UNFILED } from "../lib/display.ts";
import { CHANGED, type PopupList, type PopupMessage, type PopupStatus } from "../lib/messages.ts";
import { call } from "./api.ts";
import { FolderSelect } from "./components/FolderSelect.tsx";
import { ItemDetails } from "./components/ItemDetails.tsx";
import { ItemList } from "./components/ItemList.tsx";
import { StatusScreen } from "./components/StatusScreen.tsx";

export function Popup() {
  const [state, setState] = useState<PopupStatus | null>(null);
  const [list, setList] = useState<PopupList | null>(null);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [menu, setMenu] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState("");
  const [revision, setRevision] = useState(0);
  const toastTimer = useRef<number>(undefined);

  const fail = useCallback((e: unknown) => setError(e instanceof Error ? e.message : "Something went wrong."), []);

  const run = useCallback(
    (message: PopupMessage) => {
      setBusy(true);
      setError(null);
      setMenu(false);
      call<PopupStatus>(message)
        .then((next) => next?.status && setState(next), fail)
        .finally(() => setBusy(false));
    },
    [fail],
  );

  useEffect(() => run({ popup: "status" }), [run]);

  // The worker says when something changed; the status is read again without
  // reconnecting, so this cannot loop.
  useEffect(() => {
    const listener = (message: unknown) => {
      if (message !== CHANGED) return;
      setRevision((r) => r + 1);
      call<PopupStatus>({ popup: "read" }).then(setState, fail);
    };
    chrome.runtime.onMessage.addListener(listener);
    return () => chrome.runtime.onMessage.removeListener(listener);
  }, [fail]);

  const unlocked = state?.status === "unlocked";
  // An error about one state says nothing about the next.
  useEffect(() => setError(null), [state?.status]);

  useEffect(() => {
    // Nothing from the vault stays on screen once it is locked.
    if (!unlocked) {
      setList(null);
      return;
    }
    let stale = false;
    const timer = window.setTimeout(() => {
      // A list asked for just before a lock fails: that is not news.
      call<PopupList>({ popup: "list", text: query }).then(
        (next) => !stale && setList(next),
        (e) => !stale && fail(e),
      );
    }, query ? 150 : 0);
    return () => {
      stale = true;
      window.clearTimeout(timer);
    };
  }, [unlocked, query, revision, fail]);

  const copy = (value: () => Promise<string>) => {
    setError(null);
    value()
      .then(async (text) => {
        await navigator.clipboard.writeText(text);
        // The daemon clears it later; this popup may be long gone by then.
        await call({ popup: "copied", text }).catch(async (e: unknown) => {
          // Nothing would clear it later, so it does not stay.
          await navigator.clipboard.writeText("");
          throw e;
        });
        setToast(copiedMessage(state!.clearSeconds));
        window.clearTimeout(toastTimer.current);
        toastTimer.current = window.setTimeout(() => setToast(""), 4000);
      })
      .catch(fail);
  };

  if (!state) return <div className="shell" />;
  if (!unlocked) {
    return (
      <div className="shell">
        <StatusScreen status={state.status as Exclude<PopupStatus["status"], "unlocked">} busy={busy} error={error} run={run} />
      </div>
    );
  }

  const folder = state.folder;
  const items = inFolder(list?.items ?? [], folder);
  const shown = new Set(items.map((i) => i.item));
  const matches = (list?.matches ?? []).filter((m) => shown.has(m.item));
  const matched = new Set(matches.map((m) => m.item));
  const others = items.filter((i) => !matched.has(i.item));
  const current = items.find((i) => i.item === selected) ?? items.find((i) => i.item === matches[0]?.item) ?? others[0];
  const folderName = (id: string | null) => list?.folders.find((f) => f.id === id)?.name ?? "Unfiled";

  return (
    <div className="shell">
      <header className="topbar">
        <button type="button" className="icon" aria-label="Menu" aria-haspopup="menu" aria-expanded={menu} onClick={() => setMenu(!menu)}>
          <Menu size={16} />
        </button>
        <label className="search">
          <Search size={16} aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search logins"
            aria-label="Search logins"
            autoComplete="off"
            spellCheck={false}
            autoFocus
          />
        </label>
        <FolderSelect
          folders={list?.folders ?? []}
          selected={folder}
          onSelect={(value) => {
            setState({ ...state, folder: value });
            run({ popup: "folder", folder: value });
          }}
        />
        <button type="button" className="icon" aria-label="Lock Voult" title="Lock" onClick={() => run({ popup: "lock" })}>
          <Lock size={16} />
        </button>
      </header>

      {menu && (
        <>
          <button type="button" className="backdrop" aria-label="Close menu" tabIndex={-1} onClick={() => setMenu(false)} />
          <div className="menu menu--main" role="menu">
            <button type="button" role="menuitem" className="menu__item" onClick={() => run({ popup: "open_app" })}>
              Open Voult
            </button>
            <button type="button" role="menuitem" className="menu__item" onClick={() => run({ popup: "lock" })}>
              Lock
            </button>
          </div>
        </>
      )}

      {list?.origin?.startsWith("http:") && <p className="warning">This page is not encrypted. Fill only if you trust it.</p>}
      {error && (
        <p className="error error--strip" role="alert">
          {error}
        </p>
      )}

      <div className="panes">
        <ItemList
          matches={matches}
          others={others}
          selected={current?.item ?? null}
          onSelect={setSelected}
          empty={
            !list
              ? "Loading"
              : query || (folder && folder !== UNFILED) || list.items.length
                ? "No logins match."
                : "No logins yet. Sign in to a site and Voult offers to save it."
          }
        />
        {current ? (
          <ItemDetails
            // A new login starts masked, from its very first frame.
            key={current.item}
            login={current}
            match={matches.find((m) => m.item === current.item)}
            origin={list?.origin ?? null}
            folder={folderName(current.folder)}
            onCopy={copy}
            onError={fail}
          />
        ) : (
          <section className="details" />
        )}
      </div>
      <p className="toast" role="status" aria-live="polite">
        {toast}
      </p>
    </div>
  );
}
