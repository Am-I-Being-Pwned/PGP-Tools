import type { Page } from "@playwright/test";

import { expect, test } from "./fixtures";
import {
  decryptInWorkspace,
  encryptToSelfInWorkspace,
  goToKeys,
  onboardWithPassword,
} from "./helpers";

const PASSWORD = "correct horse battery staple";
const MLKEM = "ML-KEM-768+X25519";

async function openOnlyKeyDetails(panel: Page) {
  await goToKeys(panel);
  await panel.getByRole("button", { name: "Key details" }).first().click();
  await expect(panel.getByRole("heading", { name: /^Subkeys/ })).toBeVisible();
}

/** The subkey row whose algorithm line names `algorithm`. */
function subkeyRow(panel: Page, algorithm: string) {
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
  // P-384 signing, two P-384 encryption (transport, storage), ML-KEM.
  await expect(
    panel.getByRole("heading", { name: "Subkeys (4)" }),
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
    panel.getByRole("heading", { name: "Add encryption subkey" }),
  ).toBeVisible();
  await expect(
    panel.getByRole("checkbox", {
      name: /Retire the current encryption subkey/,
    }),
  ).toBeChecked();
  await expect(panel.getByRole("radio", { name: /ML-KEM-768/ })).toBeChecked();

  await confirmWithPassword(panel, "Add encryption subkey", "Add subkey");
  await expect(panel.getByText("Subkey added").first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    panel.getByRole("heading", { name: "Subkeys (5)" }),
  ).toBeVisible();
  await expect(
    panel.getByRole("button", { name: "1 revoked subkey" }),
  ).toBeVisible();

  await test.step("the key is still unlocked and decrypts to the new subkey", async () => {
    await expect(
      panel.getByRole("region", { name: "Add encryption subkey" }),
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
    "Add encryption subkey",
    "Add subkey",
    "not the password",
  );
  await expect(panel.getByRole("alert")).toContainText("Wrong password", {
    timeout: 30_000,
  });
  await panel.getByRole("button", { name: "Cancel" }).click();
  await expect(
    panel.getByRole("heading", { name: "Subkeys (4)" }),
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
