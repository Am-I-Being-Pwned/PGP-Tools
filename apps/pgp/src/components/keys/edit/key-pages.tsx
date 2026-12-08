import { useState } from "react";
import { CloudOffIcon } from "lucide-react";

import { Block, BlockStack, SwitchRow } from "@amibeingpwned/ui";

import { useContacts } from "~/hooks";
import { t } from "~/lib/i18n";
import { formatDate } from "~/lib/i18n/format";
import { identityConflict } from "~/lib/identity/binding";
import { clashSentence } from "~/lib/identity/clash-copy";
import { parseUserId } from "~/lib/utils/key-naming";
import { FieldBlock } from "../KeyIdentityFields";
import {
  Callout,
  RevokeReasonPicker,
  type RevokeReason,
} from "../SubkeyEditParts";
import {
  expiryToUnix,
  sameExpiry,
  SubkeyExpiryField,
  yearsFromNow,
  type SubkeyExpiry,
} from "../SubkeyExpiryField";
import { useKeyEdit, type LoadedKey } from "./context";
import { EditFrame } from "./EditFrame";

/** Where "Change key expiry" starts: two years from today, the keygen
 *  default, unless the key already runs longer than that. */
function initialKeyExpiry(key: LoadedKey): SubkeyExpiry {
  if (key.keyExpiresAt === null) return null;
  const inTwoYears = yearsFromNow(2, key.now);
  return key.keyExpiresAt > inTwoYears.getTime()
    ? new Date(key.keyExpiresAt)
    : inTwoYears;
}

/** The whole key's expiry, optionally moving its subkeys along. */
export function KeyExpiryPage() {
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const [withSubkeys, setWithSubkeys] = useState(true);
  const value = (key: LoadedKey) =>
    expiry !== undefined ? expiry : initialKeyExpiry(key);
  // Subkeys with their own date, which "Move subkeys too" would carry.
  const dated = (key: LoadedKey) =>
    key.rows.filter((r) => r.status !== "revoked" && r.expiresAt !== null);

  return (
    <EditFrame
      kind="key-expiry"
      blocked={(key) =>
        (key.keyExpiresAt === null || key.keyExpiresAt > key.now) &&
        sameExpiry(value(key), key.keyExpiresAt)
      }
      edit={(key) => ({
        op: "keyExpiry",
        expiresAt: expiryToUnix(value(key)),
        withSubkeys: withSubkeys && dated(key).length > 0,
      })}
    >
      {(key) => (
        <>
          <p className="text-muted-foreground px-1 text-[11px]">
            {key.keyExpiresAt === null
              ? t("subkeys_key_expiry_now_never")
              : key.keyExpiresAt < key.now
                ? t("subkeys_key_expiry_now_expired", {
                    date: formatDate(key.keyExpiresAt),
                  })
                : t("subkeys_key_expiry_now", {
                    date: formatDate(key.keyExpiresAt),
                  })}
          </p>
          {/* The key's own date caps a subkey, not itself. */}
          <SubkeyExpiryField
            value={value(key)}
            onChange={setExpiry}
            keyExpiresAt={null}
          />
          {dated(key).length > 0 && (
            <SwitchRow
              title={t("subkeys_key_expiry_with_subkeys")}
              description={t("subkeys_key_expiry_with_subkeys_hint")}
              checked={withSubkeys}
              onCheckedChange={setWithSubkeys}
            />
          )}
        </>
      )}
    </EditFrame>
  );
}

export function AddUserIdPage() {
  const { blob } = useKeyEdit();
  const { contacts } = useContacts();
  // Most often a new address under the same name: start from that name.
  const [uid, setUid] = useState(() => ({
    name: blob?.userIds[0] ? parseUserId(blob.userIds[0]).name : "",
    email: "",
    comment: "",
  }));
  const [primary, setPrimary] = useState(false);
  const name = uid.name.trim();
  const email = uid.email.trim();
  const comment = uid.comment.trim();
  const field = (k: keyof typeof uid) => ({
    value: uid[k],
    onChange: (e: React.ChangeEvent<HTMLInputElement>) =>
      setUid({ ...uid, [k]: e.target.value }),
  });

  // Adding a contact's address to your own key is allowed (it may be a
  // shared inbox) but flagged: that contact would then show as clashing
  // with you. Address only: sharing a plain name is common.
  const clash =
    blob && email.includes("@")
      ? identityConflict(
          { keyId: blob.keyId, userIds: [`${name} <${email}>`] },
          contacts,
        )
      : null;

  return (
    <EditFrame
      kind="add-uid"
      blocked={() => name.length === 0}
      edit={() => ({
        op: "addUserId",
        name,
        ...(email ? { email } : {}),
        ...(comment ? { comment } : {}),
        primary,
      })}
    >
      {() => (
        <>
          <BlockStack>
            <FieldBlock
              label={t("keygen_name_label")}
              type="text"
              placeholder={t("keygen_name_placeholder")}
              {...field("name")}
            />
            <FieldBlock
              label={t("keygen_email_label")}
              optional
              type="email"
              autoFocus
              placeholder={t("keygen_email_placeholder")}
              {...field("email")}
            />
            <FieldBlock
              label={t("keygen_comment_label")}
              optional
              type="text"
              placeholder={t("keygen_comment_placeholder")}
              {...field("comment")}
            />
          </BlockStack>
          <SwitchRow
            title={t("keyedit_add_uid_primary")}
            description={t("keyedit_add_uid_primary_hint")}
            checked={primary}
            onCheckedChange={setPrimary}
          />
          <p className="text-muted-foreground px-1 text-[11px]">
            {t("keyedit_add_uid_hint")}
          </p>
          {clash?.kind === "address" && (
            <Callout tone="warn" body={clashSentence(clash)} />
          )}
        </>
      )}
    </EditFrame>
  );
}

/** Make a user ID the main one, or revoke it. */
export function UserIdPage({
  userId,
  revoke,
}: {
  userId: string;
  revoke?: boolean;
}) {
  return (
    <EditFrame
      kind={revoke ? "revoke-uid" : "primary-uid"}
      edit={() =>
        revoke
          ? { op: "revokeUserId", userId }
          : { op: "primaryUserId", userId }
      }
    >
      {() => (
        <>
          <BlockStack>
            <Block className="px-3.5 py-2.5 text-xs font-medium break-all">
              {userId}
            </Block>
          </BlockStack>
          <p className="text-muted-foreground px-1 text-[11px]">
            {revoke
              ? t("keyedit_revoke_uid_hint")
              : t("keyedit_primary_uid_hint")}
          </p>
        </>
      )}
    </EditFrame>
  );
}

export function RevokeKeyPage() {
  const [reason, setReason] = useState<RevokeReason>("superseded");
  return (
    <EditFrame kind="revoke-key" edit={() => ({ op: "revokeKey", reason })}>
      {() => (
        <>
          <RevokeReasonPicker value={reason} onChange={setReason} />
          <Callout
            tone="info"
            icon={CloudOffIcon}
            title={t("keyedit_revoke_key_local_title")}
            body={t("keyedit_revoke_key_local_body")}
          />
          <Callout
            tone="danger"
            title={t("keyedit_revoke_key_warning_title")}
            body={t("keyedit_revoke_key_warning_body")}
          />
        </>
      )}
    </EditFrame>
  );
}
