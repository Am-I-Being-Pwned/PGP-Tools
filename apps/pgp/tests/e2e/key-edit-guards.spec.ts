/**
 * Edges of editing your own key: where the controls must NOT appear, what
 * a page refuses to save, and that a locked key's re-seal still opens.
 */

import type { Locator, Page } from "@playwright/test";

import { expect, test } from "./fixtures";
import {
  decryptInWorkspace,
  encryptToSelfInWorkspace,
  goToKeys,
  importContact,
  importFileInPanel,
  lockOnlyKey,
  onboardWithPassword,
  unlockOnlyKey,
} from "./helpers";
import { keyBySlug } from "./keys";

const PASSWORD = "correct horse battery staple";
const alice = keyBySlug("standard");

/** Every own-key control's label: none may show outside your own key. */
async function expectNoEditControls(scope: Locator) {
  for (const name of [
    "Subkey actions",
    "Add subkey",
    "Add name or email",
    "Change protection",
    "Revoke this key",
  ]) {
    await expect(scope.getByRole("button", { name })).toHaveCount(0);
  }
  await expect(
    scope.getByRole("button", { name: "Change", exact: true }),
  ).toHaveCount(0);
  await expect(scope.getByText("Names and emails")).toHaveCount(0);
}

async function openOwnKeyDetails(panel: Page): Promise<Locator> {
  await goToKeys(panel);
  await panel
    .locator('[data-select-id^="pgp:"]')
    .getByRole("button", { name: "Key details" })
    .click();
  const details = panel.getByRole("region", { name: /^Key details for/ });
  await expect(
    details.getByRole("heading", { name: /^Subkeys/ }),
  ).toBeVisible();
  return details;
}

async function openSubkeyMenu(details: Locator, algorithm: RegExp) {
  await details
    .locator("div")
    // `has` is matched inside each candidate: from the page, not `details`.
    .filter({
      has: details.page().getByRole("button", { name: "Subkey actions" }),
    })
    .filter({ hasText: algorithm })
    .last()
    .getByRole("button", { name: "Subkey actions" })
    .click();
}

test("a contact's key shows no edit controls, in the preview or its details", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  // Your own key's controls are live on the same screen first, so a
  // context that outlived its page would show up below.
  const own = await openOwnKeyDetails(panel);
  await expect(own.getByRole("button", { name: "Add subkey" })).toBeVisible();
  await own.getByRole("button", { name: "Back" }).click();
  await expect(own).toBeHidden();

  await panel.getByRole("button", { name: "Import Key" }).click();
  await importFileInPanel(panel, alice.publicKey);
  const preview = panel.getByRole("region", { name: "Import key" });
  await expect(preview.getByText(alice.label).first()).toBeVisible();
  await expectNoEditControls(preview);
  await preview.getByRole("button", { name: "Import contact" }).click();
  await expect(preview).toBeHidden();

  await panel
    .locator(`[data-select-id="contact:${alice.fingerprint}"]`)
    .getByRole("button", { name: "Key details" })
    .click();
  const details = panel.getByRole("region", {
    name: `Key details for ${alice.name}`,
  });
  await expect(details.getByText("Fingerprint", { exact: true })).toBeVisible();
  await expectNoEditControls(details);
});

test("Escape closes a page swapped in place, and only that page", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  const details = await openOwnKeyDetails(panel);
  await openSubkeyMenu(details, /ECDSA/);
  await panel.getByRole("menuitem", { name: "Revoke…" }).click();
  const revoke = panel.getByRole("region", { name: "Revoke subkey" });
  await revoke.getByRole("button", { name: "Replace instead" }).click();
  const replace = panel.getByRole("region", { name: "Replace subkey" });
  await expect(replace).toBeVisible();

  await panel.keyboard.press("Escape");
  await expect(replace).toBeHidden();
  await expect(details).toBeVisible();
  // The menu still opens edits afterwards: nothing was left half-closed.
  await details.getByRole("button", { name: "Add subkey" }).click();
  await expect(panel.getByRole("region", { name: "Add subkey" })).toBeVisible();
});

test("an edit that would change nothing can't be saved", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  const details = await openOwnKeyDetails(panel);

  await test.step("a subkey's expiry, until the date moves", async () => {
    await openSubkeyMenu(details, /ECDSA/);
    await panel.getByRole("menuitem", { name: "Change expiry…" }).click();
    const page = panel.getByRole("region", { name: "Change subkey expiry" });
    await page.getByPlaceholder("Key password").fill(PASSWORD);
    const save = page.getByRole("button", { name: "Save expiry" });
    await expect(save).toBeDisabled();
    await page.getByRole("radio", { name: "Never" }).click();
    await expect(save).toBeEnabled();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page).toBeHidden();
  });

  await test.step("a name or email, until it has a name", async () => {
    await details.getByRole("button", { name: "Add name or email" }).click();
    const page = panel.getByRole("region", { name: "Add name or email" });
    await page.getByPlaceholder("Key password").fill(PASSWORD);
    const add = page.getByRole("button", { name: "Add", exact: true });
    await expect(add).toBeEnabled();
    await page.getByPlaceholder("Your full name").fill("   ");
    await expect(add).toBeDisabled();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page).toBeHidden();
  });

  await test.step("nothing, without the password", async () => {
    await details.getByRole("button", { name: "Add subkey" }).click();
    const page = panel.getByRole("region", { name: "Add subkey" });
    await expect(
      page.getByRole("button", { name: "Add subkey", exact: true }),
    ).toBeDisabled();
    await page.getByRole("button", { name: "Cancel" }).click();
  });
});

test("adding a contact's address to your key warns that it clashes", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await importContact(panel, alice.publicKey);
  const details = await openOwnKeyDetails(panel);
  await details.getByRole("button", { name: "Add name or email" }).click();
  const page = panel.getByRole("region", { name: "Add name or email" });
  await page.getByLabel(/^Email/).fill(alice.email);
  await expect(
    page.getByText(/uses this address too, with a different key/),
  ).toBeVisible();
  // Flagged, not refused: it may be a shared inbox.
  await page.getByPlaceholder("Key password").fill(PASSWORD);
  await expect(
    page.getByRole("button", { name: "Add", exact: true }),
  ).toBeEnabled();
});

test("an edit made while locked re-seals a key the same password opens", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await lockOnlyKey(panel);
  const details = await openOwnKeyDetails(panel);
  await openSubkeyMenu(details, /ML-KEM/);
  await panel
    .getByRole("menuitem", { name: "Replace with a new one…" })
    .click();
  const page = panel.getByRole("region", { name: "Replace subkey" });
  await page.getByPlaceholder("Key password").fill(PASSWORD);
  await page
    .getByRole("button", { name: "Replace subkey", exact: true })
    .click();
  await expect(panel.getByText("Subkey replaced").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(page).toBeHidden();
  await details.getByRole("button", { name: "Back" }).click();

  // Still locked: an edit doesn't unlock a key it found locked.
  await goToKeys(panel);
  await expect(
    panel.getByRole("button", { name: "Unlock", exact: true }),
  ).toBeVisible();
  await unlockOnlyKey(panel, PASSWORD);
  // The old ML-KEM subkey is revoked, so only the new one can open this.
  const armored = await encryptToSelfInWorkspace(panel, "sealed while locked");
  await decryptInWorkspace(panel, armored, "sealed while locked");
});
