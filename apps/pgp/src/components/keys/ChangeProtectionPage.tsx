import { useState } from "react";
import {
  FingerprintIcon,
  KeyRoundIcon,
  LoaderIcon,
  ShieldCheckIcon,
} from "lucide-react";

import { Block, BlockLabel, Input } from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useKeyring, useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { runChangeProtection } from "~/lib/keys/change-protection";
import { replaceKeyProtection } from "~/lib/storage/keyring";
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
  // Say what the button will do, not just "Change".
  const actionText =
    choice.method === "passkey"
      ? isPassword
        ? t("keyedit_protection_action_to_passkey")
        : t("keyedit_protection_action_new_passkey")
      : isPassword
        ? t("keyedit_protection_action_new_password")
        : t("keyedit_protection_action_to_password");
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
        persist: (seal) =>
          replaceKeyProtection(blob.keyId, blob.encryptedPrivateKey, seal),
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
          text: actionText,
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
          <div className="space-y-5">
            <div className="space-y-1.5">
              <BlockLabel>{t("keyedit_protection_confirm_label")}</BlockLabel>
              <Block className="space-y-3 p-3.5">
                <div className="flex items-center gap-3">
                  <span className="bg-secondary text-muted-foreground flex size-8 shrink-0 items-center justify-center rounded-full [&>svg]:size-4">
                    {isPassword ? <KeyRoundIcon /> : <FingerprintIcon />}
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium">
                      {isPassword
                        ? t("keyedit_protection_now_password")
                        : t("keyedit_protection_now_passkey")}
                    </p>
                    {!isPassword && (
                      <p className="text-muted-foreground text-xs">
                        {t("keyedit_protection_current_passkey")}
                      </p>
                    )}
                  </div>
                </div>
                {isPassword && (
                  <Input
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    placeholder={t("keyedit_protection_current_placeholder")}
                    aria-label={t("keyedit_protection_current_placeholder")}
                    value={current}
                    onChange={(e) => setCurrent(e.target.value)}
                  />
                )}
              </Block>
            </div>
            <div className="space-y-1.5">
              <BlockLabel>{t("keyedit_protection_new_label")}</BlockLabel>
              <ProtectionMethodPicker
                {...choice.pickerProps}
                embedded
                currentMethod={blob.protection.method}
                error={shownError}
                onSubmit={() => api.runAction(0)}
                submitting={api.busy}
              />
            </div>
            <div className="text-muted-foreground flex gap-2 px-1 text-[11px]">
              <ShieldCheckIcon className="mt-px h-3.5 w-3.5 shrink-0" />
              <p>{t("keyedit_protection_hint")}</p>
            </div>
          </div>
        )
      }
    </SubPage>
  );
}
