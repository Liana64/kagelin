"use client";

import * as React from "react";
import { Minus, Plus } from "lucide-react";
import { useHaptic } from "@/lib/hooks/useHaptic";
import { cn } from "@/lib/utils";

export interface NumberFieldChangeDetails {
  reason:
    | "increment-press"
    | "decrement-press"
    | "keyboard"
    | "input-change"
    | "input-blur"
    | "input-clear";
}

export interface NumberFieldProps extends Omit<
  React.HTMLAttributes<HTMLDivElement>,
  "onChange"
> {
  value?: number | null;
  onValueChange?: (
    value: number | null,
    eventDetails: NumberFieldChangeDetails,
  ) => void;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  autoFocus?: boolean;
  allowOutOfRange?: boolean;
  showSteppers?: boolean;
  scrub?: boolean;
  placeholder?: string;
  "aria-label"?: string;
  decrementAriaLabel?: string;
  incrementAriaLabel?: string;
  className?: string;
  inputClassName?: string;
}

function clampValue(num: number, min?: number, max?: number): number {
  let result = num;
  if (min !== undefined && result < min) result = min;
  if (max !== undefined && result > max) result = max;
  return result;
}

function roundStep(num: number): number {
  return Math.round(num * 1e9) / 1e9;
}

// Display is always String(value), so "." stays a decimal point even where it groups digits.
export function parseNumberInput(text: string, locale?: string): number {
  const parts = new Intl.NumberFormat(locale).formatToParts(10000.5);
  const separator = (type: Intl.NumberFormatPartTypes) =>
    parts.find((part) => part.type === type)?.value;
  const group = separator("group");
  const decimal = separator("decimal");
  let normalized = text.replace(/\s/g, "");
  if (group && group !== ".") normalized = normalized.split(group).join("");
  if (decimal && decimal !== ".") {
    normalized = normalized.split(decimal).join(".");
  }
  return /\d/.test(normalized) ? Number(normalized) : NaN;
}

export function NumberField({
  id,
  value,
  onValueChange,
  showSteppers = true,
  scrub: _scrub,
  placeholder,
  "aria-label": ariaLabel,
  decrementAriaLabel = "Decrease value",
  incrementAriaLabel = "Increase value",
  className,
  inputClassName,
  min,
  max,
  step = 1,
  disabled,
  autoFocus,
  allowOutOfRange = false,
  ...rootProps
}: NumberFieldProps) {
  const { trigger } = useHaptic();
  const [draftText, setDraftText] = React.useState<string | null>(null);
  const [prevValue, setPrevValue] = React.useState(value);
  const [lastEmitted, setLastEmitted] = React.useState<
    number | null | undefined
  >(value);

  if (prevValue !== value) {
    setPrevValue(value);
    if (value !== lastEmitted) {
      setDraftText(null);
      setLastEmitted(value);
    }
  }

  const displayValue =
    draftText !== null
      ? draftText
      : value == null || !Number.isFinite(value)
        ? ""
        : String(value);

  const commitStep = (
    delta: number,
    reason: NumberFieldChangeDetails["reason"],
  ) => {
    if (disabled) return;
    const base =
      value != null && Number.isFinite(value)
        ? value
        : min !== undefined && delta > 0
          ? min - delta
          : 0;
    const next = clampValue(roundStep(base + delta), min, max);
    trigger("tick");
    setDraftText(null);
    setLastEmitted(next);
    onValueChange?.(next, { reason });
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const raw = e.target.value;
    setDraftText(raw);
    const trimmed = raw.trim();
    if (trimmed === "") {
      setLastEmitted(null);
      onValueChange?.(null, { reason: "input-clear" });
      return;
    }
    const parsed = parseNumberInput(trimmed);
    if (!Number.isFinite(parsed)) return;
    const next = allowOutOfRange ? parsed : clampValue(parsed, min, max);
    setLastEmitted(next);
    onValueChange?.(next, { reason: "input-change" });
  };

  const handleBlur = () => {
    if (draftText === null) return;
    const trimmed = draftText.trim();
    setDraftText(null);
    if (trimmed === "") {
      if (value != null) {
        setLastEmitted(null);
        onValueChange?.(null, { reason: "input-blur" });
      }
      return;
    }
    const parsed = parseNumberInput(trimmed);
    if (!Number.isFinite(parsed)) return;
    const clamped = clampValue(parsed, min, max);
    if (clamped !== value) {
      setLastEmitted(clamped);
      onValueChange?.(clamped, { reason: "input-blur" });
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (disabled) return;
    switch (e.key) {
      case "ArrowUp":
        e.preventDefault();
        commitStep(step, "keyboard");
        break;
      case "ArrowDown":
        e.preventDefault();
        commitStep(-step, "keyboard");
        break;
      case "PageUp":
        e.preventDefault();
        commitStep(step * 10, "keyboard");
        break;
      case "PageDown":
        e.preventDefault();
        commitStep(-step * 10, "keyboard");
        break;
      case "Home":
        if (min !== undefined) {
          e.preventDefault();
          trigger("tick");
          setDraftText(null);
          onValueChange?.(min, { reason: "keyboard" });
        }
        break;
      case "End":
        if (max !== undefined) {
          e.preventDefault();
          trigger("tick");
          setDraftText(null);
          onValueChange?.(max, { reason: "keyboard" });
        }
        break;
    }
  };

  const atMin =
    disabled || (min !== undefined && value != null && value <= min);
  const atMax =
    disabled || (max !== undefined && value != null && value >= max);

  return (
    <div className={cn("inline-flex items-center", className)} {...rootProps}>
      <div
        className={cn(
          "inline-flex items-center h-8 rounded-lg border border-border/40 bg-secondary/10 transition-colors focus-within:border-border/60 focus-within:ring-1 focus-within:ring-brand/40",
          disabled && "opacity-50 pointer-events-none",
        )}
      >
        {showSteppers && (
          <button
            type="button"
            aria-label={decrementAriaLabel}
            disabled={atMin}
            onClick={() => commitStep(-step, "decrement-press")}
            className="h-8 w-8 flex items-center justify-center rounded-l-lg text-muted-foreground transition-seijaku-fast hover:text-foreground hover:bg-secondary/40 disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
          >
            <Minus className="h-3.5 w-3.5" strokeWidth={2.25} />
          </button>
        )}

        <input
          id={id}
          type="text"
          role="spinbutton"
          inputMode="decimal"
          aria-label={ariaLabel}
          aria-valuenow={
            value != null && Number.isFinite(value) ? value : undefined
          }
          aria-valuemin={min}
          aria-valuemax={max}
          value={displayValue}
          placeholder={placeholder}
          disabled={disabled}
          autoFocus={autoFocus}
          onChange={handleChange}
          onBlur={handleBlur}
          onKeyDown={handleKeyDown}
          className={cn(
            "h-8 min-w-10 text-center text-[13px] font-medium tabular-nums text-foreground bg-transparent p-0 outline-none placeholder:text-muted-foreground/60",
            !showSteppers && "px-2.5",
            inputClassName,
          )}
        />

        {showSteppers && (
          <button
            type="button"
            aria-label={incrementAriaLabel}
            disabled={atMax}
            onClick={() => commitStep(step, "increment-press")}
            className="h-8 w-8 flex items-center justify-center rounded-r-lg text-muted-foreground transition-seijaku-fast hover:text-foreground hover:bg-secondary/40 disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
          </button>
        )}
      </div>
    </div>
  );
}
