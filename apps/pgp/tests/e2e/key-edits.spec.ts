import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";
import {
  decryptInWorkspace,
  encryptToSelfInWorkspace,
  goToKeys,
  lockOnlyKey,
  onboardWithPassword,
} from "./helpers";
import { addPrfAuthenticator } from "./webauthn";

const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "a brand new passphrase";
const ORIGINAL_UID = "E2E Test <e2e@test.local>";

async function openOnlyKeyDetails(panel: Page) {
  await goToKeys(panel);
  await panel.getByRole("button", { name: "Key details" }).first().click();
  await expect(panel.getByText("Names and emails")).toBeVisible();
}

async function closeDetails(panel: Page) {
  await panel
    .getByRole("region", { name: /^Key details for/ })
    .getByRole("button", { name: "Back" })
    .click();
}

async function confirm(panel: Page, page: string, action: string) {
  const region = panel.getByRole("region", { name: page });
  await region.getByPlaceholder("Key password").fill(PASSWORD);
  await region.getByRole("button", { name: action, exact: true }).click();
  await expect(region).toBeHidden({ timeout: 30_000 });
}

test("add an email as the main one, then remove the old one", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  const details = panel.getByRole("region", { name: /^Key details for/ });
  await expect(details.getByText(ORIGINAL_UID)).toBeVisible();
  // One identity: nothing to promote or remove.
  await expect(
    details.getByRole("button", { name: /^Actions for/ }),
  ).toHaveCount(0);

  await details.getByRole("button", { name: "Add name or email" }).click();
  const add = panel.getByRole("region", { name: "Add name or email" });
  // Starts from the key's own name.
  await expect(add.getByPlaceholder("Your full name")).toHaveValue("E2E Test");
  await add.getByPlaceholder("you@example.com").fill("new@test.local");
  await add.getByRole("switch", { name: /Make it the main one/ }).click();
  await confirm(panel, "Add name or email", "Add");
  await expect(panel.getByText("Name and email added").first()).toBeVisible();

  const newUid = details.getByText("E2E Test <new@test.local>");
  await expect(newUid).toBeVisible();
  await expect(details.getByText("Main", { exact: true })).toBeVisible();
  // A change to share: the reminder is up.
  await expect(
    details.getByRole("status", { name: "Send people your updated key" }),
  ).toBeVisible();

  await details
    .getByRole("button", { name: `Actions for ${ORIGINAL_UID}` })
    .click();
  // The old one isn't main any more, so it can only be removed... or
  // promoted back.
  await expect(panel.getByRole("menuitem")).toHaveText([
    "Make main",
    "Remove…",
  ]);
  await panel.getByRole("menuitem", { name: "Remove…" }).click();
  await confirm(panel, "Remove name or email", "Remove");
  // The result, not the 4s toast: under a full parallel run the toast can
  // come and go before this looks.
  await expect(details.getByText(ORIGINAL_UID)).toHaveCount(0, {
    timeout: 30_000,
  });
  await expect(newUid).toBeVisible();

  // The key list follows: the card shows the new address.
  await closeDetails(panel);
  await goToKeys(panel);
  await expect(panel.getByText("new@test.local").first()).toBeVisible();
});

test("change the key's password", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  await panel.getByRole("button", { name: /Change protection/ }).click();
  const page = panel.getByRole("region", { name: "Change protection" });
  await page.getByPlaceholder("Current key password").fill(PASSWORD);
  // Says what it has now, and which option that is.
  await expect(page.getByText("Protected by a password")).toBeVisible();
  await expect(page.getByText("Current", { exact: true })).toBeVisible();
  await page.locator('input[name="protection"]').nth(1).check();
  await page.getByLabel("Password", { exact: true }).fill(NEW_PASSWORD);
  // A mismatch is shown, and blocks the change.
  await page.getByLabel("Confirm password").fill("something else");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Change password", exact: true }),
  ).toBeDisabled();
  await page.getByLabel("Confirm password").fill(NEW_PASSWORD);
  await page
    .getByRole("button", { name: "Change password", exact: true })
    .click();
  await expect(page).toBeHidden({ timeout: 30_000 });
  await expect(panel.getByText("Protection changed").first()).toBeVisible();
  // Unlocked before, unlocked after.
  await closeDetails(panel);
  await goToKeys(panel);
  await expect(
    panel.getByRole("button", { name: "Lock", exact: true }),
  ).toBeVisible();

  await lockOnlyKey(panel);
  // The old password no longer opens it; the new one does.
  await panel.getByRole("button", { name: "Unlock", exact: true }).click();
  const pw = panel.getByPlaceholder("Enter password");
  await pw.fill(PASSWORD);
  await pw.press("Enter");
  await expect(
    panel.getByText(/wrong password|incorrect/i).first(),
  ).toBeVisible();
  await pw.fill(NEW_PASSWORD);
  await pw.press("Enter");
  await expect(
    panel.getByRole("button", { name: "Lock", exact: true }),
  ).toBeVisible();
  const armored = await encryptToSelfInWorkspace(panel, "after the rekey");
  await decryptInWorkspace(panel, armored, "after the rekey");
});

test("move the key from a password to a passkey", async ({
  panel,
  context,
}) => {
  await addPrfAuthenticator(context, panel);
  await panel.bringToFront();
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  await panel.getByRole("button", { name: /Change protection/ }).click();
  const page = panel.getByRole("region", { name: "Change protection" });
  await page.getByPlaceholder("Current key password").fill(PASSWORD);
  await page.locator('input[name="protection"]').nth(0).check();
  await page
    .getByRole("button", { name: "Switch to passkey", exact: true })
    .click();
  await expect(page).toBeHidden({ timeout: 30_000 });
  await expect(panel.getByText("Protection changed").first()).toBeVisible();
  await expect(
    panel.getByRole("button", { name: /Change protection.*passkey/ }),
  ).toBeVisible();

  await closeDetails(panel);
  await lockOnlyKey(panel);
  await panel.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(
    panel.getByRole("button", { name: "Lock", exact: true }),
  ).toBeVisible({ timeout: 20_000 });
});

test("revoke the whole key", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  await panel.getByRole("button", { name: /Revoke this key/ }).click();
  const page = panel.getByRole("region", { name: "Revoke key" });
  await expect(page.getByText("This can't be undone")).toBeVisible();
  // Says plainly that nothing goes to a server.
  await expect(page.getByText("Nothing is sent anywhere")).toBeVisible();
  await page.getByRole("radio", { name: "Replaced" }).click();
  await confirm(panel, "Revoke key", "Revoke key");
  await expect(
    panel.getByText("Key revoked on this device").first(),
  ).toBeVisible();
  await expect(
    panel.getByRole("status", { name: "Send people your updated key" }),
  ).toBeVisible();

  const details = panel.getByRole("region", { name: /^Key details for/ });
  await expect(details.getByText(/revoked/i).first()).toBeVisible();
  // Nothing left to edit but how it's protected.
  await expect(
    details.getByRole("button", { name: /Revoke this key/ }),
  ).toHaveCount(0);
  await expect(
    details.getByRole("button", { name: "Add name or email" }),
  ).toHaveCount(0);
  await expect(
    details.getByRole("button", { name: /Change protection/ }),
  ).toBeVisible();

  // It no longer signs, and isn't offered as a recipient.
  await closeDetails(panel);
  await panel.getByRole("tab", { name: "Main" }).click();
  await panel.getByRole("radio", { name: "Sign", exact: true }).click();
  await panel.locator("textarea").first().fill("hello");
  await expect(panel.getByText("Your key is revoked.")).toBeVisible();
  // Encrypt: with it left out there's nobody to encrypt to.
  await panel.getByRole("radio", { name: "Encrypt", exact: true }).click();
  await expect(panel.getByText("No contacts yet")).toBeVisible();
});
