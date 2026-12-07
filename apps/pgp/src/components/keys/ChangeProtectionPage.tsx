import { useState } from "react";
import { LoaderIcon } from "lucide-react";

import { BlockLabel, Input } from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useKeyring, useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { runChangeProtection } from "~/lib/keys/change-protection";
import { replaceKeyMaterial } from "~/lib/storage/keyring";
import { toast } from "~/lib/toast";
import { ProtectionMethodPicker } from "./ProtectionMethodPicker";
import { useProtectionChoice } from "./useProtectionChoice";

/**
 * Change how this key is protected on this device: a new password, or a
 * passkey. Confirms the current credential first; the key's public half
 * (and so everyone else's copy) is unchanged, so there's nothing to share.
 */
export function ChangeProtectionPage({
  keyId,
  onClose,
}: {
  keyId: string;
  onClose: () => void;
}) {
  const { keys } = useKeyring();
  const vault = useVault();
  const blob = keys.find((k) => k.keyId === keyId);
  const [current, setCurrent] = useState("");
  const choice = useProtectionChoice({
    reusePasskeyCredentialId: vault.masterPasskeyCredentialId,
    masterSealSalt: vault.masterSealSalt,
  });
  const isPassword = blob?.protection.method === "password";
  const invalid = choice.validate();
  // Only once both boxes are filled: a half-typed password isn't an error.
  const shownError =
    choice.method === "password" &&
    choice.password.length > 0 &&
    choice.pickerProps.confirmPassword.length > 0
      ? invalid
      : null;

  const submit = async () => {
    if (!blob) return;
    await runChangeProtection(
      blob,
      isPassword
        ? { method: "password", password: current }
        : { method: "passkey" },
      choice.toInput(),
      {
        persist: (parts) =>
          replaceKeyMaterial(blob.keyId, blob.encryptedPrivateKey, parts),
        adoptHandle: vault.session.isUnlocked(blob.keyId)
          ? vault.session.adoptAfterEdit(blob.keyId)
          : undefined,
      },
    );
    setCurrent("");
    choice.clear();
    toast.success(t("keyedit_protection_toast"), { id: "protection-changed" });
  };

  return (
    <SubPage
      title={t("keyedit_protection_title")}
      onClose={onClose}
      actions={[
        {
          type: "primary",
          text: t("keyedit_protection_action"),
          busyText: t("shared_saving"),
          disabled:
            !blob || invalid !== null || (isPassword && current.length === 0),
          onClick: submit,
          closeOnSuccess: true,
        },
        { type: "outline", text: t("common_cancel") },
      ]}
    >
      {(api) =>
        !blob ? (
          <div className="flex flex-1 items-center justify-center py-10">
            <LoaderIcon className="text-muted-foreground h-5 w-5 animate-spin" />
          </div>
        ) : (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <BlockLabel>{t("keyedit_protection_current_label")}</BlockLabel>
              {isPassword ? (
                <Input
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  placeholder={t("keyedit_protection_current_placeholder")}
                  aria-label={t("keyedit_protection_current_placeholder")}
                  value={current}
                  onChange={(e) => setCurrent(e.target.value)}
                />
              ) : (
                <p className="text-muted-foreground px-1 text-[11px]">
                  {t("keyedit_protection_current_passkey")}
                </p>
              )}
            </div>
            <div className="space-y-1.5">
              <BlockLabel>{t("keyedit_protection_new_label")}</BlockLabel>
              <ProtectionMethodPicker
                {...choice.pickerProps}
                embedded
                error={shownError}
                onSubmit={() => api.runAction(0)}
                submitting={api.busy}
              />
            </div>
            <p className="text-muted-foreground px-1 text-[11px]">
              {t("keyedit_protection_hint")}
            </p>
          </div>
        )
      }
    </SubPage>
  );
}
