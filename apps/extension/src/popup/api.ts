import type { Done, PopupMessage } from "../lib/messages.ts";

/** One round trip with the worker. A refusal is thrown with its message. */
export async function call<T>(message: PopupMessage): Promise<T> {
  const result = (await chrome.runtime.sendMessage(message)) as T & Partial<Done>;
  if (result && result.ok === false) throw new Error(result.message ?? "Something went wrong. Try again.");
  return result;
}

export function openTab(address: string): void {
  // Saved addresses are data: only web ones become a tab.
  if (/^https?:\/\//i.test(address)) void chrome.tabs.create({ url: address });
}
