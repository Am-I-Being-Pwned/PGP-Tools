import { useRef, type ComponentProps } from "react";
import type { LucideIcon } from "lucide-react";

import { Segmented } from "@amibeingpwned/ui";

import { useFitLevel } from "~/hooks";

export interface FitOption<T extends string> {
  value: T;
  label: string;
  /** Stands in for the label when the row is too narrow for it. */
  icon: LucideIcon;
  disabled?: boolean;
}

/** A label clipped inside its segment. */
function labelClipped(row: HTMLElement): boolean {
  return Array.from(
    row.querySelectorAll<HTMLElement>('[role="radio"], [role="radio"] > *'),
  ).some((el) => el.scrollWidth > el.clientWidth + 1);
}

/**
 * A `Segmented` whose labels never overlap, whatever the language: it
 * steps down only as far as it must, measured rather than by breakpoint
 * (like the workspace mode switch).
 * 0. full width, equal segments;
 * 1. segments sized to their labels;
 * 2. the choice keeps its label, the others show an icon, named by
 *    `aria-label` and a hover hint.
 * Past that the remaining label ellipsizes.
 */
export function FitSegmented<T extends string>({
  options,
  value,
  ...rest
}: Omit<ComponentProps<typeof Segmented<T>>, "options" | "fill"> & {
  options: readonly FitOption<T>[];
}) {
  const ref = useRef<HTMLDivElement>(null);
  const level = useFitLevel(
    ref,
    2,
    [value, options.map((o) => o.label).join("\u0000")],
    { self: true, overflows: labelClipped },
  );
  return (
    <div ref={ref}>
      <Segmented
        {...rest}
        value={value}
        fill={level === 0}
        className={
          level > 0 ? "[&_[role=radio]]:px-2 [&>*]:flex-auto" : undefined
        }
        options={options.map((o, i) => {
          const iconOnly = level === 2 && o.value !== value;
          const Icon = o.icon;
          return {
            value: o.value,
            disabled: o.disabled,
            ariaLabel: iconOnly ? o.label : undefined,
            hint: iconOnly ? o.label : undefined,
            hintAlign:
              i === 0 ? "start" : i === options.length - 1 ? "end" : undefined,
            label: iconOnly ? (
              <Icon className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <span className="truncate">{o.label}</span>
            ),
          };
        })}
      />
    </div>
  );
}
