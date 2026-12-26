import type { Login } from "../../background/protocol.ts";
import { accountOf, shown } from "../../lib/display.ts";
import { Tile } from "./Tile.tsx";

function Row({ login, selected, badge, onSelect }: { login: Login; selected: boolean; badge?: string; onSelect: () => void }) {
  return (
    <button type="button" className="row" aria-current={selected} onClick={onSelect}>
      <Tile title={login.title} />
      <span className="row__text">
        <span className="ellipsis">{shown(login.title)}</span>
        <span className="row__sub ellipsis">{accountOf(login)}</span>
      </span>
      {badge && <span className="badge">{badge}</span>}
    </button>
  );
}

export function ItemList({
  matches,
  others,
  selected,
  onSelect,
  empty,
}: {
  matches: Login[];
  others: Login[];
  selected: string | null;
  onSelect: (item: string) => void;
  empty: string;
}) {
  const rows = (logins: Login[], here: boolean) =>
    logins.map((login) => (
      <Row
        key={login.item}
        login={login}
        selected={login.item === selected}
        badge={here ? (login.rank === "related" ? "Related" : "This site") : undefined}
        onSelect={() => onSelect(login.item)}
      />
    ));
  return (
    <nav className="list" aria-label="Logins">
      {matches.length > 0 && <h2 className="list__group">For this page</h2>}
      {rows(matches, true)}
      {matches.length > 0 && others.length > 0 && <h2 className="list__group">Everything else</h2>}
      {rows(others, false)}
      {matches.length + others.length === 0 && <p className="list__empty">{empty}</p>}
    </nav>
  );
}
