import { useEffect, useRef, useState } from "react";
import { ChevronDown, Folder } from "lucide-react";
import type { FolderRow } from "../../background/protocol.ts";
import { shown, UNFILED } from "../../lib/display.ts";

/**
 * Folder filter. A native `<select>` cannot take the palette, so this is a
 * small listbox: arrows move, Enter picks, Escape returns to the button.
 */
export function FolderSelect({
  folders,
  selected,
  onSelect,
}: {
  folders: FolderRow[];
  selected: string | null;
  onSelect: (folder: string | null) => void;
}) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const options: { value: string | null; label: string }[] = [
    { value: null, label: "All folders" },
    ...folders.map((f) => ({ value: f.id, label: shown(f.name) })),
    { value: UNFILED, label: "Unfiled" },
  ];
  const label = options.find((o) => o.value === selected)?.label ?? "All folders";

  useEffect(() => {
    if (open) list.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.focus();
  }, [open]);

  const close = () => {
    setOpen(false);
    trigger.current?.focus();
  };

  return (
    <div
      className="folders"
      onKeyDown={(e) => {
        if (!open) return;
        if (e.key === "Escape") {
          e.preventDefault();
          close();
        } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          const rows = [...list.current!.querySelectorAll("button")];
          const next = rows.indexOf(document.activeElement as HTMLButtonElement) + (e.key === "ArrowDown" ? 1 : -1);
          rows[Math.max(0, Math.min(rows.length - 1, next))].focus();
        }
      }}
    >
      <button
        ref={trigger}
        type="button"
        className="folders__button"
        aria-label={`Folder: ${label}`}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <Folder size={16} aria-hidden="true" />
        <span className="ellipsis">{label}</span>
        <ChevronDown size={16} aria-hidden="true" />
      </button>
      {open && (
        <>
          <button type="button" className="backdrop" aria-label="Close" tabIndex={-1} onClick={close} />
          <div ref={list} className="menu menu--folders" role="listbox" aria-label="Folders">
            {options.map((option) => (
              <button
                key={option.value ?? ""}
                type="button"
                role="option"
                aria-selected={option.value === selected}
                className="menu__item"
                onClick={() => {
                  onSelect(option.value);
                  close();
                }}
              >
                <span className="ellipsis">{option.label}</span>
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
