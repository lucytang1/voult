// The wire format, mirroring `crates/voult-proto` (browser.rs, lib.rs) as serde
// writes it. Change the Rust first; nothing here may invent a field.

export type ItemId = string; // lowercase hex
export type Rank = "exact" | "related";
export type SsoProvider = "google" | "github" | "apple" | "microsoft" | "custom";

export interface SsoSignIn {
  provider: SsoProvider;
  account: string;
}

export interface Login {
  item: ItemId;
  title: string;
  username: string;
  rank: Rank | null;
  address: string;
  has_password: boolean;
  sso: SsoSignIn[];
  favicon: string | null;
  folder: string | null;
}

export interface FolderRow {
  id: string;
  name: string;
  count: number;
}

export type Request =
  | { do: "connect"; secret: string; browser: string }
  | { do: "state" }
  | { do: "request_unlock" }
  | { do: "logins_for"; origin: string }
  | { do: "fill"; item: ItemId; origin: string }
  | { do: "link_origin"; item: ItemId; origin: string }
  | { do: "search"; text: string; page: number }
  | { do: "reveal"; item: ItemId; field: string }
  | { do: "check_login"; origin: string; username: string; password: string }
  | {
      do: "save";
      origin: string;
      username: string;
      password: string;
      title: string | null;
      folder: string | null;
      favicon: string | null;
    }
  | { do: "update"; item: ItemId; origin: string; password: string }
  | { do: "check_sso"; origin: string; provider: SsoProvider }
  | {
      do: "save_sso";
      origin: string;
      provider: SsoProvider;
      account: string;
      folder: string | null;
      favicon: string | null;
    }
  | { do: "never"; origin: string }
  | { do: "folders" }
  | { do: "generate"; options: Record<string, never> }
  | { do: "copied"; text: string }
  | { do: "open_app" }
  | { do: "lock" };

export type DaemonState = "needs_approval" | "no_vault" | "removed" | "locked" | "unlocked";

export type SaveOffer =
  | { offer: "nothing" }
  | { offer: "save" }
  | { offer: "update"; item: ItemId; title: string };

/** The `with` of each reply, by the request that earns it. */
export interface Replies {
  state: { state: DaemonState; clear_clipboard_seconds: number };
  logins: Login[];
  credentials: { username: string; password: string };
  search: { items: Login[]; more: boolean };
  secret: string;
  save_offer: SaveOffer;
  sso_offer: { offer: boolean; accounts: string[] };
  folders: { folders: FolderRow[]; default: string | null };
  id: ItemId;
}

export type Reply = { is: "done" } | { [K in keyof Replies]: { is: K; with: Replies[K] } }[keyof Replies];

export type ErrorCode =
  | "protocol" | "forbidden" | "no_vault" | "vault_exists" | "locked" | "wrong_password"
  | "not_member" | "not_found" | "invalid" | "needs_approval" | "recovery_file"
  | "sign_in" | "offline" | "busy" | "storage" | "internal";

export type DaemonEvent = "locked" | "unlocked" | "vault_changed" | "browser_approved";

export type ServerMessage =
  | { reply: { id: number; result: { Ok: Reply } | { Err: { code: ErrorCode; message: string } } } }
  | { event: { event: DaemonEvent } };

/** Messages of the native host itself, not of the daemon. */
export type HostControl = { host: "daemon_down" } | { host: "connected" };
