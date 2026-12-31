/** Shared validation for group names used by forms and API handlers. */
export const GROUP_NAME_MAX_LENGTH = 80;

export type GroupNameResult =
  | { ok: true; value: string }
  | { ok: false; reason: "INVALID_TYPE" | "EMPTY" | "TOO_LONG" | "CONTROL_CHARACTER" };

/** Normalize human text for persistence. Rendering must still use text nodes. */
export function normalizeGroupName(input: unknown): GroupNameResult {
  if (typeof input !== "string") return { ok: false, reason: "INVALID_TYPE" };
  const value = input.normalize("NFKC").trim();
  if (!value) return { ok: false, reason: "EMPTY" };
  if (Array.from(value).length > GROUP_NAME_MAX_LENGTH) return { ok: false, reason: "TOO_LONG" };
  if (/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/u.test(value)) {
    return { ok: false, reason: "CONTROL_CHARACTER" };
  }
  return { ok: true, value };
}
