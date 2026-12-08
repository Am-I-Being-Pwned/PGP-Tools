import { CheckIcon, ChevronDownIcon } from "lucide-react";

import { BlockStack, cn } from "@amibeingpwned/ui";

import { t } from "~/lib/i18n";
import {
  describeBundle,
  PRESET_IDS,
  PRESETS,
  type PresetId,
} from "~/lib/presets";

interface PresetPickerProps {
  selected: PresetId | null;
  /** Gets a "Current" badge, distinct from the tentative selection. */
  activeId?: PresetId | null;
  onSelect: (id: PresetId) => void;
}

/**
 * An accordion of radios: only the chosen preset opens to list what it
 * sets, so three full lists never land on the user at once.
 */
export function PresetPicker({
  selected,
  activeId,
  onSelect,
}: PresetPickerProps) {
  return (
    <BlockStack role="radiogroup" aria-label={t("shared_security_preset")}>
      {PRESET_IDS.map((id) => {
        const preset = PRESETS[id];
        const isSelected = selected === id;
        return (
          <button
            key={id}
            type="button"
            role="radio"
            aria-checked={isSelected}
            onClick={() => onSelect(id)}
            className={cn(
              "focus-visible:ring-ring/50 bg-card w-full rounded-[3px] px-3.5 py-3 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset",
              !isSelected && "hover:bg-accent",
            )}
          >
            <div className="flex items-center gap-2">
              <span
                aria-hidden="true"
                className={cn(
                  "flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border transition-colors",
                  isSelected ? "border-good" : "border-muted-foreground/50",
                )}
              >
                {isSelected && (
                  <span className="bg-good h-1.5 w-1.5 rounded-full" />
                )}
              </span>
              <span className="text-sm font-medium">{preset.title}</span>
              {activeId === id && (
                <span className="bg-secondary text-muted-foreground rounded px-1.5 py-px text-[10.5px] font-medium">
                  {t("shared_preset_current")}
                </span>
              )}
              {preset.recommended && (
                <span className="bg-good/12 text-good rounded px-1.5 py-px text-[10.5px] font-medium">
                  {t("shared_preset_recommended")}
                </span>
              )}
              <ChevronDownIcon
                aria-hidden="true"
                className={cn(
                  "text-muted-foreground ml-auto h-3.5 w-3.5 shrink-0 transition-transform duration-200",
                  isSelected && "rotate-180",
                )}
              />
            </div>
            <p className="text-muted-foreground mt-0.5 pl-5.5 text-xs">
              {preset.tagline}
            </p>
            {/* 0fr -> 1fr animates the height without measuring it. */}
            <div
              aria-hidden={!isSelected}
              className={cn(
                "grid transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none",
                isSelected ? "grid-rows-[1fr]" : "grid-rows-[0fr]",
              )}
            >
              <ul className="text-muted-foreground min-h-0 overflow-hidden pl-5.5 text-xs [&>li+li]:mt-1 [&>li:first-child]:mt-2">
                {describeBundle(preset.bundle).map((line) => (
                  <li key={line} className="flex items-start gap-1.5">
                    <CheckIcon className="text-good mt-0.5 h-3 w-3 shrink-0" />
                    <span>{line}</span>
                  </li>
                ))}
                {/* Extra transparency line on the strictest preset's card:
                  even it keeps encrypt-to-self on, and where to turn that
                  off. */}
                {id === "paranoid" && (
                  <li className="flex items-start gap-1.5">
                    <CheckIcon className="text-good mt-0.5 h-3 w-3 shrink-0" />
                    <span>{t("shared_preset_paranoid_note")}</span>
                  </li>
                )}
              </ul>
            </div>
          </button>
        );
      })}
    </BlockStack>
  );
}
