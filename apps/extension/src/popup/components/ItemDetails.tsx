import { useState } from "react";
import { Copy, ExternalLink, Eye, EyeOff } from "lucide-react";
import type { Login } from "../../background/protocol.ts";
import { hostOf, providerLabel, shown } from "../../lib/display.ts";
import { call, openTab } from "../api.ts";
import { Tile } from "./Tile.tsx";

export function ItemDetails({
  login,
  match,
  origin,
  folder,
  onCopy,
  onError,
}: {
  login: Login;
  /** The same login as ranked for the current page, if it applies there. */
  match: Login | undefined;
  origin: string | null;
  folder: string;
  onCopy: (value: () => Promise<string>) => void;
  onError: (error: unknown) => void;
}) {
  const [password, setPassword] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const reveal = () => call<{ password: string }>({ popup: "reveal", item: login.item }).then((r) => r.password);
  const related = match?.rank === "related";

  const fill = (link: boolean) =>
    call({ popup: "fill", item: login.item, link }).then(() => window.close(), onError);

  return (
    <section className="details" aria-label={shown(login.title)}>
      <header className="details__head">
        <Tile title={login.title} />
        <div className="details__title">
          <h1 className="ellipsis">{shown(login.title)}</h1>
          <span className="muted ellipsis">{shown(folder)}</span>
        </div>
      </header>

      <div className="details__body">
        {login.address && (
          <div className="field">
            <span className="field__label">Website</span>
            <span className="field__value ellipsis">{hostOf(login.address)}</span>
            <button type="button" className="icon" aria-label="Open website" onClick={() => openTab(login.address)}>
              <ExternalLink size={16} />
            </button>
          </div>
        )}
        {login.username && (
          <div className="field">
            <span className="field__label">Username</span>
            <span className="field__value ellipsis">{shown(login.username)}</span>
            <button type="button" className="icon" aria-label="Copy username" onClick={() => onCopy(async () => login.username)}>
              <Copy size={16} />
            </button>
          </div>
        )}
        {login.has_password && (
          <div className="field">
            <span className="field__label">Password</span>
            <span className="field__value field__value--secret ellipsis">{password ?? "\u2022".repeat(10)}</span>
            <button
              type="button"
              className="icon"
              aria-label={password === null ? "Reveal password" : "Hide password"}
              onClick={() => (password === null ? void reveal().then(setPassword, onError) : setPassword(null))}
            >
              {password === null ? <Eye size={16} /> : <EyeOff size={16} />}
            </button>
            <button type="button" className="icon" aria-label="Copy password" onClick={() => onCopy(reveal)}>
              <Copy size={16} />
            </button>
          </div>
        )}
        {login.sso.map((s) => (
          <div className="field" key={`${s.provider}:${s.account}`}>
            <span className="field__label">Sign in with</span>
            <span className="field__value ellipsis">
              {providerLabel(s.provider)}
              {s.account && `, ${shown(s.account)}`}
            </span>
          </div>
        ))}
      </div>

      <footer className="details__foot">
        {!match ? (
          <p className="muted">Voult fills a login only on the site it is saved for.</p>
        ) : asking ? (
          <div className="ask">
            <p>
              Saved for <strong>{hostOf(login.address)}</strong>. Use here?
              <br />
              <span className="muted">This page: {origin ? hostOf(origin) : ""}</span>
            </p>
            <button type="button" className="button" onClick={() => setAsking(false)}>
              Cancel
            </button>
            <button type="button" className="button button--primary" onClick={() => void fill(true)}>
              Use here
            </button>
          </div>
        ) : login.has_password ? (
          <button
            type="button"
            className="button button--primary button--wide"
            onClick={() => (related ? setAsking(true) : void fill(false))}
          >
            {related ? "Use here?" : "Fill"}
          </button>
        ) : (
          login.sso.length > 0 && (
            <button
              type="button"
              className="button button--primary button--wide"
              onClick={() =>
                void call({ popup: "highlight", provider: login.sso[0].provider }).then(() => window.close(), onError)
              }
            >
              Show the {providerLabel(login.sso[0].provider)} button
            </button>
          )
        )}
      </footer>
    </section>
  );
}
