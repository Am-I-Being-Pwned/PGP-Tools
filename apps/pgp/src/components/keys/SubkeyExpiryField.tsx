import { useState } from "react";
import { CalendarDaysIcon, HourglassIcon, InfinityIcon } from "lucide-react";

import { Block, BlockLabel, BlockStack, Calendar, cn } from "@amibeingpwned/ui";

import { FitSegmented } from "~/components/shared/FitSegmented";
import { t } from "~/lib/i18n";
import { formatDate } from "~/lib/i18n/format";
import { DAY_MS } from "~/lib/keys/expiry";

/** `null` never expires. */
export type SubkeyExpiry = Date | null;

type Mode = "after" | "date" | "never";

const FAR_YEARS = 50;
/** The "After" choices, in years. */
const SPANS = [1, 2, 3, 5] as const;
type Span = (typeof SPANS)[number];
const SPAN_LABEL = {
  1: "keygen_expiry_1y",
  2: "keygen_expiry_2y",
  3: "keygen_expiry_3y",
  5: "subkeys_expires_5y",
} as const satisfies Record<Span, string>;

export function tomorrow(now = Date.now()): Date {
  const d = new Date(now + DAY_MS);
  d.setHours(0, 0, 0, 0);
  return d;
}

/** The day `years` from today, as "After N years" means it. */
export function yearsFromNow(years: number, now = Date.now()): Date {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  d.setFullYear(d.getFullYear() + years);
  return d;
}

/** End of the chosen day, so a date picked today never lands in the past. */
export function expiryToUnix(expiry: SubkeyExpiry): number | null {
  if (expiry === null) return null;
  const end = new Date(expiry);
  end.setHours(23, 59, 59, 0);
  return Math.floor(end.getTime() / 1000);
}

export const sameDay = (a: Date, b: Date) =>
  a.toDateString() === b.toDateString();

/** Whether `value` is the expiry `current` (ms, null never) already has. */
export function sameExpiry(value: SubkeyExpiry, current: number | null) {
  return value === null
    ? current === null
    : current !== null && sameDay(value, new Date(current));
}

/** The span `value` is, counted from today, if it is one. */
function spanOf(value: Date): Span | undefined {
  return SPANS.find((n) => sameDay(value, yearsFromNow(n)));
}

/**
 * "After" a span, "On a date", or "Never". A subkey can't outlive its
 * primary key, so with a primary expiry (`keyExpiresAt`) spans past it are
 * off, the calendar stops there, and "Same as the key" picks it.
 */
export function SubkeyExpiryField({
  value,
  onChange,
  keyExpiresAt,
}: {
  value: SubkeyExpiry;
  onChange: (next: SubkeyExpiry) => void;
  /** The primary key's expiry, ms; null or absent never expires. */
  keyExpiresAt?: number | null;
}) {
  const start = tomorrow();
  const keyEnd = keyExpiresAt ? new Date(keyExpiresAt) : null;
  const end =
    keyEnd ??
    new Date(
      start.getFullYear() + FAR_YEARS,
      start.getMonth(),
      start.getDate(),
    );
  const fits = (n: Span) => !keyEnd || yearsFromNow(n) <= keyEnd;

  const isKeyEnd = (d: Date) => !!keyEnd && sameDay(d, keyEnd);
  const [mode, setMode] = useState<Mode>(() =>
    value === null
      ? "never"
      : spanOf(value) || isKeyEnd(value)
        ? "after"
        : "date",
  );
  // The date "On a date" returns to after a detour elsewhere.
  const [lastDate, setLastDate] = useState<Date>(value ?? keyEnd ?? start);

  const pickMode = (next: Mode) => {
    setMode(next);
    if (next === "never") onChange(null);
    else if (next === "date") onChange(lastDate);
    else {
      if (value && (spanOf(value) || isKeyEnd(value))) return;
      const span = ([2, 1] as const).find(fits);
      onChange(span ? yearsFromNow(span) : keyEnd);
    }
  };
  const pickDate = (d: Date) => {
    setLastDate(d);
    onChange(d);
  };
  const selectedSpan = value && !isKeyEnd(value) ? spanOf(value) : undefined;

  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_expires_label")}</BlockLabel>
      <FitSegmented
        activation="manual"
        ariaLabel={t("subkeys_expires_label")}
        value={mode}
        onValueChange={pickMode}
        options={[
          {
            value: "after",
            label: t("subkeys_expires_after"),
            icon: HourglassIcon,
          },
          {
            value: "date",
            label: t("subkeys_expires_on_date"),
            icon: CalendarDaysIcon,
          },
          {
            value: "never",
            label: t("subkeys_expires_never"),
            icon: InfinityIcon,
          },
        ]}
      />
      {mode === "after" && (
        <BlockStack>
          <Block className="flex flex-wrap gap-1.5 px-3.5 py-2.5">
            {keyEnd && (
              <SpanChip
                pressed={!!value && isKeyEnd(value)}
                onClick={() => onChange(keyEnd)}
              >
                {t("subkeys_expires_same_as_key")}
              </SpanChip>
            )}
            {SPANS.map((n) => (
              <SpanChip
                key={n}
                pressed={selectedSpan === n}
                disabled={!fits(n)}
                onClick={() => onChange(yearsFromNow(n))}
              >
                {t(SPAN_LABEL[n])}
              </SpanChip>
            ))}
          </Block>
          {value && (
            <Block className="px-3.5 py-2.5 text-xs font-medium">
              {t("keygen_expires_on", { date: formatDate(value) })}
            </Block>
          )}
        </BlockStack>
      )}
      {mode === "date" && value !== null && (
        <BlockStack>
          <Block className="px-1 py-2">
            <Calendar
              mode="single"
              captionLayout="dropdown"
              required
              selected={value}
              onSelect={(d: Date | undefined) => d && pickDate(d)}
              disabled={{ before: start, after: end }}
              defaultMonth={value}
              startMonth={start}
              endMonth={end}
              className="mx-auto"
            />
          </Block>
          <Block className="flex items-center gap-2 px-3.5 py-2.5">
            <span className="flex-1 text-xs font-medium">
              {t("keygen_expires_on", { date: formatDate(value) })}
            </span>
            {keyEnd && !sameDay(value, keyEnd) && (
              <button
                type="button"
                className="bg-secondary text-muted-foreground hover:text-foreground rounded-md px-2 py-1 text-xs font-medium transition-colors"
                onClick={() => pickDate(keyEnd)}
              >
                {t("subkeys_expires_same_as_key")}
              </button>
            )}
          </Block>
        </BlockStack>
      )}
      {keyEnd && (
        <p className="text-muted-foreground px-1 text-[11px]">
          {mode === "never"
            ? t("subkeys_expires_never_hint", { date: formatDate(keyEnd) })
            : t("subkeys_expires_capped_hint", { date: formatDate(keyEnd) })}
        </p>
      )}
    </div>
  );
}

function SpanChip({
  pressed,
  disabled,
  onClick,
  children,
}: {
  pressed: boolean;
  disabled?: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        "focus-visible:ring-ring/50 rounded-md px-2.5 py-1 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-40",
        pressed
          ? "bg-on text-on-foreground"
          : "bg-secondary text-muted-foreground enabled:hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}
