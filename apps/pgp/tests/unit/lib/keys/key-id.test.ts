import { describe, expect, it } from "vitest";

import {
  fingerprintLines,
  longIdLines,
} from "~/components/keys/fingerprint-lines";
import { isV6Fingerprint, keyIdMatches, shortKeyId } from "~/lib/keys/key-id";

const V4 = "0123456789ABCDEF0123456789ABCDEF01234567";
const V6 = "CEE59FC034A3104D9CD23274E1362C979814B6E1F2DB3BC6B482D8D432CFD7F2";

describe("shortKeyId", () => {
  it("is the last 16 hex of a v4 fingerprint", () => {
    expect(shortKeyId(V4)).toBe("89ABCDEF01234567");
  });

  it("is the first 16 hex of a v6 fingerprint (RFC 9580)", () => {
    expect(shortKeyId(V6)).toBe("CEE59FC034A3104D");
    expect(isV6Fingerprint(V6)).toBe(true);
    expect(isV6Fingerprint(V4)).toBe(false);
  });

  it("only treats 64 hex as v6", () => {
    expect(isV6Fingerprint("SHA256:" + "A".repeat(57))).toBe(false);
    expect(isV6Fingerprint("G".repeat(64))).toBe(false);
  });
});

describe("fingerprint layout", () => {
  it("lays a v6 fingerprint out as four rows of four groups", () => {
    const lines = fingerprintLines(V6);
    expect(lines).toHaveLength(4);
    expect(lines.every((l) => l.split(" ").length === 4)).toBe(true);
    expect(lines.join(" ").replaceAll(" ", "")).toBe(V6);
  });

  it("keeps v4's two rows of five", () => {
    expect(fingerprintLines(V4)).toHaveLength(2);
  });

  it("shows the v6 key ID from the front", () => {
    expect(longIdLines(V6)).toEqual(["CEE5 9FC0", "34A3 104D"]);
  });
});

describe("keyIdMatches", () => {
  it("matches a v4 key by fingerprint, long or short ID (its tail)", () => {
    expect(keyIdMatches(V4, V4)).toBe(true);
    expect(keyIdMatches(V4, "89abcdef01234567")).toBe(true);
    expect(keyIdMatches(V4, "01234567")).toBe(true);
    expect(keyIdMatches(V4, "0123456789ABCDEF")).toBe(false);
  });

  it("matches a v6 key by its head, never its tail", () => {
    expect(keyIdMatches(V6, V6.toLowerCase())).toBe(true);
    expect(keyIdMatches(V6, "CEE59FC034A3104D")).toBe(true);
    expect(keyIdMatches(V6, "34A3104D")).toBe(true);
    expect(keyIdMatches(V6, V6.slice(-16))).toBe(false);
  });

  it("never matches an empty ID", () => {
    expect(keyIdMatches(V4, "")).toBe(false);
    expect(keyIdMatches(V6, "")).toBe(false);
  });
});
