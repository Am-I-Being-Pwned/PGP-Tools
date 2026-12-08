import { describe, expect, it } from "vitest";

import {
  defaultPlan,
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
    expect(planToOptions(plan, now)).toEqual([
      { purpose: "sign", algorithm: "p384" },
      { purpose: "encrypt", algorithm: "p384" },
    ]);
  });

  it("turns a date into seconds from now, to the end of that day", () => {
    const day = new Date(2027, 0, 1);
    const [opt] = planToOptions(
      [{ ...plannedSubkey("sign", "ed25519"), expiry: day }],
      now,
    );
    const end = new Date(2027, 0, 1, 23, 59, 59).getTime();
    expect(opt.expiresIn).toBe(Math.floor((end - now) / 1000));
  });
});
