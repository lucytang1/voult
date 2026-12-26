import { hueOf } from "../../lib/display.ts";

/** A letter tile in a muted colour from the title. No network requests. */
export function Tile({ title }: { title: string }) {
  return (
    <span className="tile" style={{ background: `hsl(${hueOf(title)} 30% 28%)` }} aria-hidden="true">
      {(title.trim()[0] ?? "?").toUpperCase()}
    </span>
  );
}
