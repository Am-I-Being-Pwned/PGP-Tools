// Every locale, at the narrowest side panel: no button label overflows,
// spills off screen or wraps. Long translations must fall back (icons,
// compact layouts) instead. An ellipsized NAME is fine; that's intended.
//
// Locale follows Chrome's UI, so each run swaps `chrome.i18n` for that
// locale's bundled messages before the app loads.
import { readFileSync } from "node:fs";
import path from "node:path";
import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";

const LOCALES = [
  "en",
  "de",
  "es",
  "fr",
  "hi",
  "it",
  "ja",
  "pt_BR",
  "ru",
  "zh_CN",
];
const PW = "correct horse battery staple";
/** Chrome's side panel can't be narrower than this. */
const PANEL_WIDTH = 360;

interface Entry {
  message: string;
  placeholders?: Record<string, { content: string }>;
}
type Messages = Record<string, Entry | undefined>;

interface Misfit {
  screen: string;
  kind: string;
  text: string;
}

function messages(loc: string): Messages {
  const file = path.resolve(
    import.meta.dirname,
    "../../public/_locales",
    loc,
    "messages.json",
  );
  return JSON.parse(readFileSync(file, "utf8")) as Messages;
}

/** Runs in the page, before the app: `chrome.i18n` answers in `loc`. */
function installLocale({ msgs, loc }: { msgs: Messages; loc: string }) {
  const i18n = (globalThis as { chrome?: { i18n?: object } }).chrome?.i18n;
  if (!i18n) return;
  const getMessage = (key: string, subs?: string[] | string) => {
    const e = msgs[key];
    if (e === undefined) return "";
    const list = subs === undefined ? [] : Array.isArray(subs) ? subs : [subs];
    return e.message
      .replace(
        /\$([a-zA-Z0-9_]+)\$/g,
        (_, n: string) => e.placeholders?.[n.toLowerCase()]?.content ?? "",
      )
      .replace(/\$(\d)/g, (_, d: string) => list[Number(d) - 1] ?? "")
      .replace(/\$\$/g, "$");
  };
  Object.defineProperty(i18n, "getMessage", {
    value: getMessage,
    configurable: true,
  });
  Object.defineProperty(i18n, "getUILanguage", {
    value: () => loc.replace("_", "-"),
    configurable: true,
  });
}

/** Buttons, tabs, radios and links whose label doesn't fit. */
async function misfits(panel: Page, screen: string): Promise<Misfit[]> {
  // Let slide-overs finish moving: mid-slide, a sheet is "off screen". A
  // fixed delay or `getAnimations()` races a slow runner (the slide may not
  // have started yet), so wait until every panel is fully in and nothing
  // has moved across a few frames.
  await panel.waitForFunction(
    () => {
      const w = window as unknown as { __fitLast?: string; __fitSame?: number };
      const panels = [
        ...document.querySelectorAll<HTMLElement>('[role="region"]'),
      ].filter((el) => el.closest(".fixed"));
      const inPlace = panels.every(
        (el) => el.getBoundingClientRect().right <= window.innerWidth + 0.5,
      );
      const pos = [...document.querySelectorAll("button")]
        .map((b) => {
          const r = b.getBoundingClientRect();
          return `${Math.round(r.x)},${Math.round(r.y)}`;
        })
        .join(";");
      w.__fitSame = pos === w.__fitLast ? (w.__fitSame ?? 0) + 1 : 0;
      w.__fitLast = pos;
      return inPlace && w.__fitSame >= 3;
    },
    undefined,
    { polling: 50, timeout: 10_000 },
  );
  return panel.evaluate((screen) => {
    const out: Misfit[] = [];
    const els = document.querySelectorAll<HTMLElement>(
      'button, [role="tab"], [role="radio"], [role="menuitem"], a',
    );
    for (const b of els) {
      const r = b.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      if (b.closest('[aria-hidden="true"], [inert]')) continue;
      const text = b.innerText.trim().replace(/\s+/g, " ");
      if (!text) continue;
      let kind = "";
      const cs = getComputedStyle(b);
      if (b.scrollWidth > b.clientWidth + 1) kind = "overflows";
      else if (cs.overflow !== "visible" && b.scrollHeight > b.clientHeight + 1)
        kind = "overflows down";
      else if (r.right > innerWidth + 1) kind = "off screen";
      // A one-line control whose text wrapped.
      else if (r.height <= 44)
        for (const n of b.querySelectorAll<HTMLElement>("span, p, div")) {
          if (n.children.length) continue;
          const s = getComputedStyle(n);
          if (s.textOverflow === "ellipsis") continue;
          const lh = parseFloat(s.lineHeight) || 16;
          if (n.getBoundingClientRect().height > lh * 1.6) kind = "wraps";
        }
      if (kind) out.push({ screen, kind, text: text.slice(0, 80) });
    }
    return out;
  }, screen);
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// In order in one worker (a failure doesn't skip the rest): run in
// parallel, ten onboardings starve the rest of the suite.
test.describe.configure({ mode: "default" });

for (const loc of LOCALES) {
  test(`buttons fit in ${loc}`, async ({ context, extensionId }) => {
    test.setTimeout(120_000);
    const msgs = messages(loc);
    const L = (key: string): string => {
      const e = msgs[key];
      if (e === undefined) throw new Error(`no ${key} in ${loc}`);
      return e.message;
    };
    await context.addInitScript(installLocale, { msgs, loc });
    const panel = await context.newPage();
    await panel.setViewportSize({ width: PANEL_WIDTH, height: 760 });
    await panel.goto(`chrome-extension://${extensionId}/sidepanel.html`);
    const found: Misfit[] = [];
    const check = async (screen: string) => {
      found.push(...(await misfits(panel, screen)));
    };

    await check("onboarding: storage");
    await panel.getByRole("button", { name: L("app_onboarding_next") }).click();
    await check("onboarding: protection");
    await panel.locator('input[name="protection"]').nth(1).check();
    await panel
      .getByLabel(L("keygen_protection_password"), { exact: true })
      .fill(PW);
    await panel.getByLabel(L("keygen_confirm_password")).fill(PW);
    await panel
      .getByRole("button", { name: L("app_onboarding_set_password") })
      .click();
    await panel.getByPlaceholder(L("keygen_name_placeholder")).fill("E2E Test");
    await panel
      .getByPlaceholder(L("keygen_email_placeholder"))
      .fill("e2e@test.local");
    await check("onboarding: identity");
    await panel
      .getByRole("button", { name: L("app_onboarding_create_key") })
      .click();
    const keep = panel.getByRole("button", {
      name: L("app_onboarding_keep_defaults"),
    });
    await keep.waitFor({ timeout: 30_000 });
    await check("onboarding: presets");
    await keep.click();
    await expect(
      panel.getByRole("tab", { name: L("common_keys") }),
    ).toBeVisible({ timeout: 30_000 });

    for (const mode of [
      "common_encrypt",
      "common_decrypt",
      "common_sign",
      "common_verify",
    ]) {
      await panel.getByRole("radio", { name: L(mode), exact: true }).click();
      await panel.locator("textarea").first().fill("hello there");
      await check(`main: ${mode}`);
    }

    await panel.getByRole("tab", { name: L("common_keys") }).click();
    await check("keys");
    await panel
      .getByRole("button", { name: L("keys_key_details") })
      .first()
      .click();
    await check("key details");
    for (const row of [
      "subkeys_add_row",
      "keyedit_add_uid_row",
      "keyedit_protection_row",
      "keyedit_revoke_key_row",
    ]) {
      await panel
        .getByRole("button", { name: new RegExp(escape(L(row))) })
        .first()
        .click();
      await check(row);
      await panel
        .getByRole("button", { name: L("common_cancel"), exact: true })
        .last()
        .click();
      await panel.waitForTimeout(300);
    }

    expect(found).toEqual([]);
  });
}
