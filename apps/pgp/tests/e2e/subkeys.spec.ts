import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";
import {
  decryptInWorkspace,
  encryptToSelfInWorkspace,
  goToKeys,
  onboardWithPassword,
  signInWorkspace,
} from "./helpers";

const PASSWORD = "correct horse battery staple";
const MLKEM = "ML-KEM-768+X25519";

async function openOnlyKeyDetails(panel: Page) {
  await goToKeys(panel);
  await panel.getByRole("button", { name: "Key details" }).first().click();
  await expect(panel.getByRole("heading", { name: /^Subkeys/ })).toBeVisible();
}

/** The subkey row whose algorithm line names `algorithm`. */
function subkeyRow(panel: Page, algorithm: string | RegExp) {
  return panel
    .getByRole("region", { name: /^Key details for/ })
    .locator("div")
    .filter({ has: panel.getByRole("button", { name: "Subkey actions" }) })
    .filter({ hasText: algorithm })
    .last();
}

/** The edit page's own footer button, not the same label behind it. */
async function confirmWithPassword(
  panel: Page,
  page: string,
  action: string,
  password = PASSWORD,
) {
  const region = panel.getByRole("region", { name: page });
  await region.getByPlaceholder("Key password").fill(password);
  await region.getByRole("button", { name: action, exact: true }).click();
}

test("replacing the ML-KEM subkey while unlocked keeps the key working", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  // Onboarding leaves the new key unlocked.
  await goToKeys(panel);
  await expect(
    panel.getByRole("button", { name: "Lock", exact: true }),
  ).toBeVisible();
  await openOnlyKeyDetails(panel);
  // P-384 signing; ML-KEM and P-384 encryption.
  await expect(
    panel.getByRole("heading", { name: "Subkeys (3)" }),
  ).toBeVisible();
  // The default key already has ML-KEM, so no post-quantum offer.
  await expect(panel.getByText("Add post-quantum encryption")).toHaveCount(0);

  await subkeyRow(panel, MLKEM)
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel
    .getByRole("menuitem", { name: "Replace with a new one…" })
    .click();
  await expect(
    panel.getByRole("heading", { name: "Replace subkey" }),
  ).toBeVisible();
  // A replacement defaults to the replaced subkey's family.
  await expect(panel.getByRole("radio", { name: /ML-KEM-768/ })).toBeChecked();

  await confirmWithPassword(panel, "Replace subkey", "Replace subkey");
  await expect(panel.getByText("Subkey replaced").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("heading", { name: "Subkeys (4)" }),
  ).toBeVisible();
  // The retired subkey's section opens on its own, to show where it went.
  await expect(
    panel.getByRole("button", { name: "1 revoked subkey" }),
  ).toHaveAttribute("aria-expanded", "true");
  // ...and the change waits to be shared.
  await expect(
    panel.getByRole("status", { name: "Send people your updated key" }),
  ).toBeVisible();

  await test.step("the key is still unlocked and decrypts to the new subkey", async () => {
    await expect(
      panel.getByRole("region", { name: "Replace subkey" }),
    ).toBeHidden();
    await panel
      .getByRole("region", { name: /^Key details for/ })
      .getByRole("button", { name: "Back" })
      .click();
    await goToKeys(panel);
    await expect(
      panel.getByRole("button", { name: "Lock", exact: true }),
    ).toBeVisible();
    // The old ML-KEM subkey is revoked, so this message reaches only the
    // new one: it opens only if the session holds the edited key.
    const armored = await encryptToSelfInWorkspace(panel, "after the rotation");
    await decryptInWorkspace(panel, armored, "after the rotation");
  });
});

test("a wrong password changes nothing", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  await panel.getByRole("button", { name: "Add subkey" }).click();
  await panel.getByRole("radio", { name: /ECC P-384/ }).check();
  await confirmWithPassword(
    panel,
    "Add subkey",
    "Add subkey",
    "not the password",
  );
  await expect(panel.getByRole("alert")).toContainText("Wrong password", {
    timeout: 30_000,
  });
  await panel.getByRole("button", { name: "Cancel" }).click();
  await expect(
    panel.getByRole("heading", { name: "Subkeys (3)" }),
  ).toBeVisible();
});

test("change a subkey's expiry, then revoke it", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);

  const p384 = subkeyRow(panel, "ECDH");
  await p384.getByRole("button", { name: "Subkey actions" }).click();
  await panel.getByRole("menuitem", { name: "Change expiry…" }).click();
  await panel.getByRole("radio", { name: "Never" }).click();
  await confirmWithPassword(panel, "Change subkey expiry", "Save expiry");
  await expect(panel.getByText("Subkey expiry changed").first()).toBeVisible({
    timeout: 30_000,
  });

  await subkeyRow(panel, "ECDH")
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel.getByRole("menuitem", { name: "Revoke…" }).click();
  await expect(
    panel.getByRole("heading", { name: "Revoke subkey" }),
  ).toBeVisible();
  // ML-KEM is still live, so this isn't the last encryption subkey.
  await expect(
    panel.getByText("This is your only encryption subkey"),
  ).toHaveCount(0);
  await panel.getByRole("radio", { name: "Compromised" }).click();
  await confirmWithPassword(panel, "Revoke subkey", "Revoke subkey");
  await expect(panel.getByText("Subkey revoked").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("button", { name: "1 revoked subkey" }),
  ).toBeVisible();
});

/** `formatDate` in English: "December 8, 2028". */
function longDate(d: Date): string {
  return d.toLocaleDateString("en-US", {
    month: "long",
    day: "numeric",
    year: "numeric",
  });
}

test("extend the whole key, then share the update", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  const details = panel.getByRole("region", { name: /^Key details for/ });

  await details.getByRole("button", { name: "Change", exact: true }).click();
  const page = panel.getByRole("region", { name: "Change key expiry" });
  await expect(page).toBeVisible();
  // Starts "After 2 years", and carries the subkeys along.
  const target = new Date();
  target.setFullYear(target.getFullYear() + 2);
  await expect(page.getByRole("radio", { name: "After" })).toBeChecked();
  await expect(
    page.getByRole("button", { name: "2 years", pressed: true }),
  ).toBeVisible();
  await expect(page.getByText(`Expires ${longDate(target)}`)).toBeVisible();
  await expect(
    page.getByRole("switch", { name: /Move subkeys too/ }),
  ).toBeChecked();

  await confirmWithPassword(panel, "Change key expiry", "Save expiry");
  await expect(panel.getByText("Key expiry changed").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(page).toBeHidden();
  await expect(details.getByText(longDate(target)).first()).toBeVisible();
  // Every subkey row moved with it.
  const short = target.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
  await expect(details.getByText(`expires ${short}`)).toHaveCount(3);

  await test.step("the reminder stays until the key is shared", async () => {
    const reminder = panel.getByRole("status", {
      name: "Send people your updated key",
    });
    await expect(reminder).toBeVisible();
    await details.getByRole("button", { name: "Back" }).click();
    await goToKeys(panel);
    await expect(panel.getByText("Share update")).toBeVisible();
    await panel.getByRole("button", { name: "Key details" }).first().click();
    await panel
      .context()
      .grantPermissions(["clipboard-read", "clipboard-write"]);
    await reminder.getByRole("button", { name: "Copy public key" }).click();
    await expect(reminder).toBeHidden();
    await details.getByRole("button", { name: "Back" }).click();
    await expect(panel.getByText("Share update")).toHaveCount(0);
  });
});

test("set the whole key to never expire", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  const details = panel.getByRole("region", { name: /^Key details for/ });

  await details.getByRole("button", { name: "Change", exact: true }).click();
  const page = panel.getByRole("region", { name: "Change key expiry" });
  await page.getByRole("radio", { name: "Never" }).click();
  await expect(page.getByRole("radio", { name: "Never" })).toBeChecked();
  await confirmWithPassword(panel, "Change key expiry", "Save expiry");
  await expect(panel.getByText("Key expiry changed").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(page).toBeHidden();
  // Beside the row's "Change" button, so not an exact match.
  await expect(details.getByText(/^ChangeNever$/)).toBeVisible();
  // Moved along: no subkey keeps a date.
  await expect(details.getByText(/expires [A-Z][a-z]{2} /)).toHaveCount(0);
});

test("add a signing subkey, then replace it", async ({ panel }) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);

  await panel.getByRole("button", { name: "Add subkey" }).click();
  const page = panel.getByRole("region", { name: "Add subkey" });
  await page.getByRole("radio", { name: "Signing" }).click();
  // Signing has no post-quantum choice in a v4 key.
  await expect(page.getByRole("radio", { name: /ML-KEM/ })).toHaveCount(0);
  // Defaults to the curve a new key signs with.
  await expect(page.getByRole("radio", { name: /P-384/ })).toBeChecked();
  await page.getByRole("radio", { name: /Ed25519/ }).click();
  // The key's one signing subkey can be retired in the same step.
  await expect(
    page.getByRole("switch", { name: /Retire the current signing subkey/ }),
  ).not.toBeChecked();
  await confirmWithPassword(panel, "Add subkey", "Add subkey");
  await expect(panel.getByText("Subkey added").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("heading", { name: "Subkeys (4)" }),
  ).toBeVisible();

  await subkeyRow(panel, /Ed ?DSA/)
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel
    .getByRole("menuitem", { name: "Replace with a new one…" })
    .click();
  const replace = panel.getByRole("region", { name: "Replace subkey" });
  await expect(replace.getByRole("radio", { name: /Ed25519/ })).toBeChecked();
  await expect(
    replace.getByText("Signatures it already made stay valid."),
  ).toBeVisible();
  await confirmWithPassword(panel, "Replace subkey", "Replace subkey");
  await expect(panel.getByText("Subkey replaced").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("button", { name: "1 revoked subkey" }),
  ).toHaveAttribute("aria-expanded", "true");
});

test("a post-quantum key signs with ML-DSA and can replace its signer", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD, "Post-quantum");
  await openOnlyKeyDetails(panel);
  // v6: one ML-DSA signing subkey and one ML-KEM encryption subkey.
  await expect(
    panel.getByRole("heading", { name: "Subkeys (2)" }),
  ).toBeVisible();
  await expect(subkeyRow(panel, "ML-DSA-65+Ed25519")).toBeVisible();
  await expect(subkeyRow(panel, MLKEM)).toBeVisible();

  await subkeyRow(panel, "ML-DSA-65+Ed25519")
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel
    .getByRole("menuitem", { name: "Replace with a new one…" })
    .click();
  const replace = panel.getByRole("region", { name: "Replace subkey" });
  await expect(replace.getByRole("radio", { name: /ML-DSA-65/ })).toBeChecked();
  await confirmWithPassword(panel, "Replace subkey", "Replace subkey");
  await expect(panel.getByText("Subkey replaced").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("button", { name: "1 revoked subkey" }),
  ).toHaveAttribute("aria-expanded", "true");

  // A v6 key's add page offers only v6-appropriate algorithms. The page
  // is still scrolling to the new row, so a click can land mid-move: retry
  // until the add page is open.
  const add = panel.getByRole("region", { name: "Add subkey" });
  await expect(async () => {
    await panel.getByRole("button", { name: "Add subkey" }).click();
    await expect(add).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 20_000 });
  await add.getByRole("radio", { name: "Signing" }).click();
  await expect(add.getByRole("radio", { name: /ML-DSA-65/ })).toBeChecked();
  await expect(add.getByRole("radio", { name: /RSA/ })).toHaveCount(0);
  await add.getByRole("button", { name: "Cancel" }).click();
  await expect(add).toBeHidden();
  await panel
    .getByRole("region", { name: /^Key details for/ })
    .getByRole("button", { name: "Back" })
    .click();

  // Still unlocked after the edit, and encrypts and decrypts end to end.
  const armored = await encryptToSelfInWorkspace(panel, "post-quantum hello");
  await decryptInWorkspace(panel, armored, "post-quantum hello");
});

test("delete a revoked subkey, once its revocation is shared", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);

  // Replace ML-KEM: the old one is revoked, and the change unshared.
  await subkeyRow(panel, MLKEM)
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel
    .getByRole("menuitem", { name: "Replace with a new one…" })
    .click();
  await confirmWithPassword(panel, "Replace subkey", "Replace subkey");
  await expect(panel.getByText("Subkey replaced").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("heading", { name: "Subkeys (4)" }),
  ).toBeVisible();

  // The revoked row offers only Delete.
  const revokedRow = panel
    .getByRole("region", { name: /^Key details for/ })
    .locator("div")
    .filter({ has: panel.getByRole("button", { name: "Subkey actions" }) })
    .filter({ hasText: /Revoked/ })
    .last();
  await revokedRow.getByRole("button", { name: "Subkey actions" }).click();
  await expect(panel.getByRole("menuitem")).toHaveText(["Delete…"]);
  await panel.getByRole("menuitem", { name: "Delete…" }).click();

  const page = panel.getByRole("region", { name: "Delete subkeys" });
  await expect(page.getByRole("checkbox")).toHaveCount(1);
  await expect(page.getByRole("checkbox")).toBeChecked();
  // Not yet: nobody has the revocation.
  await expect(
    page.getByText("Share your updated public key first"),
  ).toBeVisible();
  await page.getByPlaceholder("Key password").fill(PASSWORD);
  await expect(
    page.getByRole("button", { name: "Delete", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page).toBeHidden();

  // Share it, then delete.
  await panel.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await panel.getByRole("button", { name: "Copy public key" }).first().click();
  await expect(panel.getByText("Share update")).toHaveCount(0);

  await revokedRow.getByRole("button", { name: "Subkey actions" }).click();
  await panel.getByRole("menuitem", { name: "Delete…" }).click();
  await expect(
    page.getByText("Share your updated public key first"),
  ).toHaveCount(0);
  await confirmWithPassword(panel, "Delete subkeys", "Delete");
  await expect(panel.getByText("Subkeys deleted").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("heading", { name: "Subkeys (3)" }),
  ).toBeVisible();
  await expect(
    panel.getByRole("button", { name: /revoked subkey/ }),
  ).toHaveCount(0);
  // Deleting isn't a change anyone needs: no new share reminder.
  await expect(panel.getByText("Share update")).toHaveCount(0);
});

test("choose the subkeys when creating the key", async ({ panel }) => {
  await panel.getByRole("button", { name: "Next" }).click();
  await panel.locator('input[name="protection"]').nth(1).check();
  await panel.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await panel.getByLabel("Confirm password").fill(PASSWORD);
  await panel.getByRole("button", { name: "Set password" }).click();
  await panel.getByPlaceholder("Your full name").fill("E2E Test");

  // The default layout is on show before anything is made.
  const edit = panel.getByRole("button", { name: "Edit subkey" });
  await expect(edit).toHaveCount(3);
  await expect(panel.getByText(/ML-KEM-768 \+ X25519/)).toBeVisible();

  // Drop both P-384 subkeys: no signer left, so it can't be created. Each
  // opens on its own page.
  const editPage = panel.getByRole("region", { name: "Edit subkey" });
  // Cancel keeps it as it was: the page edits a draft.
  await edit.nth(0).click();
  await editPage.getByRole("radio", { name: /RSA 4096/ }).click();
  await editPage.getByRole("button", { name: "Cancel" }).click();
  await expect(editPage).toBeHidden();
  await expect(panel.getByText(/RSA 4096/)).toHaveCount(0);
  for (const i of [2, 0]) {
    await edit.nth(i).click();
    await editPage.getByRole("button", { name: "Remove" }).click();
    await expect(editPage).toBeHidden();
  }
  await expect(
    panel.getByText("Add a signing subkey, or this key can't sign."),
  ).toBeVisible();
  const create = panel.getByRole("button", { name: "Create my PGP key" });
  await expect(create).toBeDisabled();

  // Adding one starts as the missing kind, with the same choices as on an
  // existing key.
  await panel.getByRole("button", { name: "Add subkey" }).click();
  const addPage = panel.getByRole("region", { name: "Add subkey" });
  await expect(addPage.getByRole("radio", { name: "Signing" })).toBeChecked();
  await addPage.getByRole("radio", { name: /Ed25519/ }).click();
  await addPage.getByRole("button", { name: "Done" }).click();
  await expect(addPage).toBeHidden();
  await expect(create).toBeEnabled();
  await create.click();
  await panel
    .getByRole("button", { name: "Keep the defaults" })
    .click({ timeout: 30_000 });

  // Made exactly as shown.
  await openOnlyKeyDetails(panel);
  await expect(
    panel.getByRole("heading", { name: "Subkeys (2)" }),
  ).toBeVisible();
  await expect(subkeyRow(panel, /Ed ?DSA/)).toBeVisible();
  await expect(subkeyRow(panel, MLKEM)).toBeVisible();
  await panel
    .getByRole("region", { name: /^Key details for/ })
    .getByRole("button", { name: "Back" })
    .click();
  await signInWorkspace(panel, "signed with the subkey I picked");
});

test("a custom key date is picked first, then subkeys can end before it", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await goToKeys(panel);
  await panel.getByRole("button", { name: "Generate key" }).click();
  const gen = panel.getByRole("region", { name: "Generate key" });
  await gen.getByPlaceholder("Your full name").fill("Custom Date");
  await gen.getByRole("button", { name: "Advanced options" }).click();
  await gen.getByRole("combobox").last().click();
  await panel.getByRole("option", { name: "Custom date" }).click();

  // The key's date isn't picked yet: the editor says so, not "Never".
  const edit = gen.getByRole("button", { name: "Edit subkey" });
  const editPage = panel.getByRole("region", { name: "Edit subkey" });
  await edit.first().click();
  await expect(
    editPage.getByText(/Pick the key's expiry date first/),
  ).toBeVisible();
  await expect(editPage.getByRole("radio", { name: "Never" })).toHaveCount(0);
  await editPage.getByRole("button", { name: "Cancel" }).click();
  await expect(editPage).toBeHidden();

  // Pick the key's date, then come back: now the subkey can be set.
  await gen.getByRole("button", { name: "Next" }).click();
  await gen.getByRole("button", { name: /next month/i }).click();
  await gen.getByRole("button", { name: /15/ }).first().click();
  await expect(gen.getByText(/^Expires /)).toBeVisible();
  await gen.getByRole("button", { name: "Back" }).click();
  await edit.first().click();
  await expect(
    editPage.getByRole("button", { name: "Same as the key" }),
  ).toHaveAttribute("aria-pressed", "true");
  await editPage.getByRole("button", { name: "Cancel" }).click();
});

test("switching key type says it replaced the subkeys you changed", async ({
  panel,
}) => {
  await panel.getByRole("button", { name: "Next" }).click();
  await panel.locator('input[name="protection"]').nth(1).check();
  await panel.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await panel.getByLabel("Confirm password").fill(PASSWORD);
  await panel.getByRole("button", { name: "Set password" }).click();

  const notice = panel.getByText(/Subkeys reset to this key type's defaults/);
  await panel.getByRole("button", { name: "Advanced options" }).click();
  // Untouched defaults: switching just swaps them, nothing to report.
  await panel.getByRole("radio", { name: "RSA" }).click();
  await expect(notice).toHaveCount(0);

  const editPage = panel.getByRole("region", { name: "Edit subkey" });
  await panel.getByRole("button", { name: "Edit subkey" }).first().click();
  await editPage.getByRole("button", { name: "Remove" }).click();
  await expect(editPage).toBeHidden();
  await panel.getByRole("radio", { name: /ECC/ }).click();
  await expect(notice).toBeVisible();
  await expect(panel.getByRole("button", { name: "Edit subkey" })).toHaveCount(
    3,
  );
});

test("revoking the only signer offers to replace it instead, in place", async ({
  panel,
}) => {
  await onboardWithPassword(panel, PASSWORD);
  await openOnlyKeyDetails(panel);
  await subkeyRow(panel, /ECDSA/)
    .getByRole("button", { name: "Subkey actions" })
    .click();
  await panel.getByRole("menuitem", { name: "Revoke…" }).click();
  const revoke = panel.getByRole("region", { name: "Revoke subkey" });
  await expect(
    revoke.getByText("This is your only signing subkey"),
  ).toBeVisible();

  await revoke.getByRole("button", { name: "Replace instead" }).click();
  const replace = panel.getByRole("region", { name: "Replace subkey" });
  // Already where the revoke page was: it swapped, it didn't slide in.
  const box = await replace.boundingBox();
  const width = panel.viewportSize()?.width ?? 0;
  expect(Math.round(box?.x ?? 0)).toBe(Math.round(width / 4));
  await expect(revoke).toHaveCount(0);
  await expect(replace.getByRole("radio", { name: /P-384/ })).toBeChecked();
  await replace.getByRole("button", { name: "Cancel" }).click();
  await expect(replace).toBeHidden();
});
