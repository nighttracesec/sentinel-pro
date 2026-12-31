import { describe, expect, it } from "vitest";
import { normalizeGroupName } from "@/lib/groups/group-name";

describe("normalizeGroupName", () => {
  it("trims and normalizes Unicode compatibility forms", () => {
    expect(normalizeGroupName("  Ｓｅｎｔｉｎｅｌ　Team  ")).toEqual({ ok: true, value: "Sentinel Team" });
  });
  it.each(["<script>alert(1)</script>", "O'Reilly \"team\"", "%3Cimg%20src=x%3E"])(
    "keeps markup-like and quoted values as inert text: %s",
    (input) => expect(normalizeGroupName(input)).toEqual({ ok: true, value: input }),
  );
  it.each(["\u0000team", "team\u202Etxt", "team\u200Bname", "a\u2028b"])(
    "rejects hidden/control characters",
    (input) => expect(normalizeGroupName(input)).toMatchObject({ ok: false, reason: "CONTROL_CHARACTER" }),
  );
  it("rejects empty, non-string, and overlong names", () => {
    expect(normalizeGroupName("   ")).toMatchObject({ ok: false, reason: "EMPTY" });
    expect(normalizeGroupName({})).toMatchObject({ ok: false, reason: "INVALID_TYPE" });
    expect(normalizeGroupName("x".repeat(81))).toMatchObject({ ok: false, reason: "TOO_LONG" });
  });
});
