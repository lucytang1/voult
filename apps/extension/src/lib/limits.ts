// What the daemon accepts, for the worker. `content/fields.ts` has its own copy,
// because content.js must stay one import-free file; a test holds both to the
// Rust constants. A longer value is refused, never cut: a cut password would be
// saved as a wrong one.

export const MAX_USERNAME = 1_000;
export const MAX_PASSWORD = 10_000;
export const MAX_ACCOUNT = 320;
/** Folder ids are 32 characters. */
export const MAX_FOLDER_ID = 64;
/** No real origin is near this; a longer one is not served. */
export const MAX_ORIGIN = 2_048;

/** A string of at most `max` characters, counted as the daemon counts them. */
export function fits(text: unknown, max: number): text is string {
  if (typeof text !== "string") return false;
  // The first test spares spreading a huge string.
  return text.length <= max || (text.length <= 2 * max && [...text].length <= max);
}
