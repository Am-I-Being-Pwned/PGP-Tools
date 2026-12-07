import { useState } from "react";
import { ChevronDownIcon } from "lucide-react";

import {
  Block,
  BlockLabel,
  BlockStack,
  Calendar,
  cn,
  Segmented,
} from "@amibeingpwned/ui";

import { t } from "~/lib/i18n";
import { formatDate } from "~/lib/i18n/format";

/** `null` never expires. */
export type SubkeyExpiry = Date | null;

const DAY_MS = 86_400_000;
const FAR_YEARS = 50;

export function tomorrow(now = Date.now()): Date {
  const d = new Date(now + DAY_MS);
  d.setHours(0, 0, 0, 0);
  return d;
}

/** End of the chosen day, so a date picked today never lands in the past. */
export function expiryToUnix(expiry: SubkeyExpiry): number | null {
  if (expiry === null) return null;
  const end = new Date(expiry);
  end.setHours(23, 59, 59, 0);
  return Math.floor(end.getTime() / 1000);
}

/**
 * "On a date" or "Never". A subkey can't outlive its primary key, so with a
 * primary expiry the calendar stops there and "Same as the key" picks it.
 * The calendar folds under the date row unless `defaultOpen`: it would
 * otherwise push everything after it below the fold.
 */
export function SubkeyExpiryField({
  value,
  onChange,
  keyExpiresAt,
  defaultOpen = false,
}: {
  value: SubkeyExpiry;
  onChange: (next: SubkeyExpiry) => void;
  /** The primary key's expiry, ms; null or absent never expires. */
  keyExpiresAt?: number | null;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const start = tomorrow();
  const keyEnd = keyExpiresAt ? new Date(keyExpiresAt) : null;
  const end =
    keyEnd ??
    new Date(
      start.getFullYear() + FAR_YEARS,
      start.getMonth(),
      start.getDate(),
    );
  // The date "On a date" returns to after a detour through "Never".
  const [lastDate, setLastDate] = useState<Date>(value ?? keyEnd ?? start);
  const sameDay = (a: Date, b: Date) => a.toDateString() === b.toDateString();

  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_expires_label")}</BlockLabel>
      <Segmented
        fill
        activation="manual"
        ariaLabel={t("subkeys_expires_label")}
        value={value === null ? "never" : "date"}
        onValueChange={(mode) => onChange(mode === "never" ? null : lastDate)}
        options={[
          { value: "date", label: t("subkeys_expires_on_date") },
          { value: "never", label: t("subkeys_expires_never") },
        ]}
      />
      {value !== null && (
        <BlockStack>
          <Block className="flex items-center gap-2 px-3.5 py-2.5">
            <span className="flex-1 text-xs font-medium">
              {t("keygen_expires_on", { date: formatDate(value) })}
            </span>
            {keyEnd && !sameDay(value, keyEnd) && (
              <button
                type="button"
                className="bg-secondary text-muted-foreground hover:text-foreground rounded-md px-2 py-1 text-xs font-medium transition-colors"
                onClick={() => {
                  setLastDate(keyEnd);
                  onChange(keyEnd);
                }}
              >
                {t("subkeys_expires_same_as_key")}
              </button>
            )}
            <button
              type="button"
              aria-expanded={open}
              className="bg-secondary text-muted-foreground hover:text-foreground flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors"
              onClick={() => setOpen((v) => !v)}
            >
              {t("subkeys_expires_change")}
              <ChevronDownIcon
                className={cn(
                  "h-3.5 w-3.5 transition-transform",
                  open && "rotate-180",
                )}
              />
            </button>
          </Block>
          {open && (
            <Block className="px-1 py-2">
              <Calendar
                mode="single"
                captionLayout="dropdown"
                required
                selected={value}
                onSelect={(d: Date | undefined) => {
                  if (!d) return;
                  setLastDate(d);
                  onChange(d);
                }}
                disabled={{ before: start, after: end }}
                defaultMonth={value}
                startMonth={start}
                endMonth={end}
                className="mx-auto"
              />
            </Block>
          )}
        </BlockStack>
      )}
      {keyEnd && (
        <p className="text-muted-foreground px-1 text-[11px]">
          {value === null
            ? t("subkeys_expires_never_hint", { date: formatDate(keyEnd) })
            : t("subkeys_expires_capped_hint", { date: formatDate(keyEnd) })}
        </p>
      )}
    </div>
  );
}
