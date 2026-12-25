// Pure rules about which field is which, from attributes only.

/**
 * Which of a form's password fields (by their `autocomplete`) take a new
 * password: signup and change-password forms.
 */
export function newPasswordIndexes(autocomplete: string[]): number[] {
  const tokens = autocomplete.map((a) => a.toLowerCase().split(/\s+/));
  const marked = tokens.flatMap((t, i) => (t.includes("new-password") ? [i] : []));
  if (marked.length) return marked;
  const rest = tokens.flatMap((t, i) => (t.includes("current-password") ? [] : [i]));
  // "Password, confirm" or "current, new, confirm".
  if (tokens.length === 2) return rest;
  if (tokens.length >= 3) return rest.filter((i) => i > 0);
  return [];
}

/** Whether a text or email input asks for who is signing in. */
export function looksLikeUsername(attrs: { type: string; autocomplete: string; name: string; id: string }): boolean {
  if (attrs.type !== "text" && attrs.type !== "email") return false;
  if (/\b(username|email)\b/i.test(attrs.autocomplete)) return true;
  if (attrs.type === "email") return true;
  return /user|e-?mail|login|identifier/i.test(`${attrs.name} ${attrs.id}`);
}
