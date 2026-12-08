import { describe, expect, it } from "vitest";

import { keyEndFor } from "~/components/keys/KeyIdentityFields";
import {
  defaultPlan,
  effectiveExpiry,
  isDefaultPlan,
  missingPurpose,
  plannedSubkey,
  planToOptions,
} from "~/components/keys/subkey-plan";

const shape = (algorithm: "ecc" | "rsa" | "pqc") =>
  defaultPlan(algorithm).map((p) => `${p.purpose}:${p.algorithm}`);

describe("defaultPlan", () => {
  it("is what each key type is made of", () => {
    expect(shape("ecc")).toEqual([
      "sign:p384",
      "encrypt:mlkem768",
      "encrypt:p384",
    ]);
    expect(shape("pqc")).toEqual(["sign:mldsa65", "encrypt:mlkem768"]);
    expect(shape("rsa")).toEqual(["sign:rsa4096", "encrypt:rsa4096"]);
  });

  it("gives every subkey its own id", () => {
    const ids = [...defaultPlan("ecc"), ...defaultPlan("ecc")].map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("can sign and be encrypted to", () => {
    for (const a of ["ecc", "rsa", "pqc"] as const)
      expect(missingPurpose(defaultPlan(a))).toBeNull();
  });
});

describe("missingPurpose", () => {
  it("names what the key couldn't do", () => {
    expect(missingPurpose([plannedSubkey("encrypt", "p384")])).toBe("sign");
    expect(missingPurpose([plannedSubkey("sign", "p384")])).toBe("encrypt");
    expect(missingPurpose([])).toBe("sign");
  });
});

describe("planToOptions", () => {
  const now = new Date(2026, 0, 1, 12).getTime();

  it("leaves 'as long as the key' and 'never' to the key", () => {
    const plan = [
      plannedSubkey("sign", "p384"),
      { ...plannedSubkey("encrypt", "p384"), expiry: null },
    ];
    expect(planToOptions(plan, { keyEnd: null, now })).toEqual([
      { purpose: "sign", algorithm: "p384" },
      { purpose: "encrypt", algorithm: "p384" },
    ]);
  });

  it("turns a date into seconds from now, to the end of that day", () => {
    const day = new Date(2027, 0, 1);
    const [opt] = planToOptions(
      [{ ...plannedSubkey("sign", "ed25519"), expiry: day }],
      { keyEnd: null, now },
    );
    const end = new Date(2027, 0, 1, 23, 59, 59).getTime();
    expect(opt.expiresIn).toBe(Math.floor((end - now) / 1000));
  });
});

describe("effectiveExpiry", () => {
  const keyEnd = new Date(2028, 5, 15, 9).getTime();
  const on = (d: Date | null) => ({
    ...plannedSubkey("sign", "p384"),
    expiry: d,
  });

  it("keeps a date before the key's end", () => {
    const d = new Date(2027, 0, 1);
    expect(effectiveExpiry(on(d), keyEnd)).toBe(d);
  });

  it("makes the key's last day, or later, 'with the key'", () => {
    expect(effectiveExpiry(on(new Date(2028, 5, 15)), keyEnd)).toBe("key");
    // The key's expiry was shortened after this date was picked.
    expect(effectiveExpiry(on(new Date(2030, 0, 1)), keyEnd)).toBe("key");
  });

  it("makes 'never' on a key that expires 'with the key'", () => {
    expect(effectiveExpiry(on(null), keyEnd)).toBe("key");
    expect(effectiveExpiry(on(null), null)).toBeNull();
  });

  it("leaves it alone while the key's date isn't picked yet", () => {
    const d = new Date(2030, 0, 1);
    expect(effectiveExpiry(on(d), undefined)).toBe(d);
  });

  it("never sends the engine a subkey date past the key's end", () => {
    const now = new Date(2026, 0, 1).getTime();
    expect(planToOptions([on(new Date(2030, 0, 1))], { keyEnd, now })).toEqual([
      { purpose: "sign", algorithm: "p384" },
    ]);
  });
});

describe("keyEndFor", () => {
  const now = new Date(2026, 0, 1).getTime();

  it("is unknown for a custom date not picked yet, then that date", () => {
    expect(keyEndFor("custom", undefined, now)).toBeUndefined();
    const d = new Date(2027, 2, 3);
    expect(keyEndFor("custom", d, now)).toBe(d.getTime());
  });

  it("is null for a key that never expires", () => {
    expect(keyEndFor("never", undefined, now)).toBeNull();
  });
});

describe("isDefaultPlan", () => {
  it("tells an untouched plan from one the user changed", () => {
    expect(isDefaultPlan(defaultPlan("ecc"), "ecc")).toBe(true);
    expect(isDefaultPlan(defaultPlan("ecc").slice(1), "ecc")).toBe(false);
    const dated = defaultPlan("rsa").map((p) => ({
      ...p,
      expiry: new Date(2027, 0, 1),
    }));
    expect(isDefaultPlan(dated, "rsa")).toBe(false);
  });
});
