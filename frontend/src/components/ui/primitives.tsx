import { type ButtonHTMLAttributes, type ReactNode, useEffect, useId, useState } from "react";
import { motion } from "motion/react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export const SPRING_NAV = {
  stiffness: 340,
  damping: 30,
  mass: 1,
};

export const SPRING_SEGMENT = {
  type: "spring" as const,
  stiffness: 420,
  damping: 32,
  mass: 0.9,
};

export const SPRING_OVERLAY = {
  type: "spring" as const,
  stiffness: 400,
  damping: 30,
  mass: 0.85,
};

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "ai";
export type ButtonSize = "xs" | "sm" | "md";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  children: ReactNode;
}

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary:
    "bg-[#1D9BF0] text-white border border-[#1D9BF0] shadow-[0_4px_14px_rgba(29,155,240,0.26)] hover:bg-[#1A8CD8] hover:border-[#1A8CD8] disabled:bg-[#99D5FA] disabled:border-[#99D5FA] disabled:shadow-none",
  secondary:
    "bg-white text-[#0F1419] border border-[#E6EBEE] hover:bg-[#F0F3F4] hover:border-[#D6DFE5] disabled:text-[#8B98A5] disabled:bg-[#F7F9F9]",
  ghost:
    "bg-transparent text-[#536471] border border-transparent hover:bg-[#F0F3F4] hover:text-[#0F1419] disabled:text-[#B8C4CC]",
  danger:
    "bg-[rgba(249,24,128,0.10)] text-[#C4006B] border border-[rgba(249,24,128,0.22)] hover:bg-[rgba(249,24,128,0.16)] disabled:opacity-50",
  ai: "bg-[#7856FF] text-white border border-[#7856FF] shadow-[0_4px_14px_rgba(120,86,255,0.24)] hover:bg-[#6644F0] disabled:bg-[#C7BAFF] disabled:border-[#C7BAFF] disabled:shadow-none",
};

const BUTTON_SIZES: Record<ButtonSize, string> = {
  xs: "h-7 px-3 text-[12.5px] gap-1.5",
  sm: "h-8 px-3.5 text-[13px] gap-1.5",
  md: "h-9 px-4 text-[13.5px] gap-2",
};

export function Button({
  variant = "secondary",
  size = "md",
  className,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex items-center justify-center rounded-full font-semibold whitespace-nowrap cursor-pointer spring-press active:scale-[0.95]",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/35",
        "disabled:cursor-not-allowed disabled:active:scale-100",
        BUTTON_VARIANTS[variant],
        BUTTON_SIZES[size],
        className,
      )}
      {...rest}
    />
  );
}

export type BadgeTone = "neutral" | "blue" | "green" | "amber" | "rose" | "purple";

const BADGE_TONES: Record<BadgeTone, string> = {
  neutral: "bg-[#F7F9F9] text-[#536471] border-[#E6EBEE]",
  blue: "bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] border-[rgba(29,155,240,0.20)]",
  green: "bg-[rgba(0,186,124,0.12)] text-[#00754F] border-[rgba(0,186,124,0.24)]",
  amber: "bg-[rgba(245,166,35,0.14)] text-[#9A6206] border-[rgba(245,166,35,0.26)]",
  rose: "bg-[rgba(249,24,128,0.10)] text-[#C4006B] border-[rgba(249,24,128,0.22)]",
  purple: "bg-[rgba(120,86,255,0.10)] text-[#3D2F7A] border-[rgba(120,86,255,0.22)]",
};

export function Badge({
  tone = "neutral",
  className,
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 px-2.5 py-0.5 text-[12px] font-semibold leading-5 rounded-full border whitespace-nowrap",
        BADGE_TONES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function Card({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={cn("bg-white border border-[#E6EBEE] rounded-[18px] p-5", className)}>
      {children}
    </div>
  );
}

export interface SegmentedOption<T extends string> {
  value: T;
  label: ReactNode;
  tone?: "blue" | "purple";
}

export function SegmentedControl<T extends string>({
  layoutId,
  value,
  options,
  onChange,
  disabled,
  size = "md",
  className,
}: {
  layoutId: string;
  value: T;
  options: SegmentedOption<T>[];
  onChange: (next: T) => void;
  disabled?: boolean;
  size?: "sm" | "md";
  className?: string;
}) {
  return (
    <div
      role="radiogroup"
      className={cn(
        "inline-flex items-center rounded-full bg-[#F7F9F9] border border-[#E6EBEE] p-[3px] select-none",
        disabled && "opacity-60 pointer-events-none",
        className,
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        const activeText = opt.tone === "purple" ? "text-[#3D2F7A]" : "text-[#0F1419]";
        const pillTint =
          opt.tone === "purple"
            ? "bg-[#F5F2FF] border border-[rgba(120,86,255,0.22)]"
            : "bg-white border border-[#E6EBEE]/70";
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => !disabled && onChange(opt.value)}
            className={cn(
              "relative inline-flex items-center justify-center gap-1 rounded-full font-semibold whitespace-nowrap cursor-pointer spring-press active:scale-[0.96]",
              size === "sm" ? "h-7 px-3 text-[12.5px]" : "h-8 px-3.5 text-[13px]",
              active ? activeText : "text-[#536471] hover:text-[#0F1419]",
            )}
          >
            {active && (
              <motion.span
                layoutId={layoutId}
                transition={SPRING_SEGMENT}
                className={cn(
                  "absolute inset-0 rounded-full shadow-[0_1px_4px_rgba(15,20,25,0.08)]",
                  pillTint,
                )}
              />
            )}
            <span className="relative z-10 inline-flex items-center gap-1 tabular-nums">{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  disabled,
  label,
  hint,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
  hint?: string;
}) {
  const [pressed, setPressed] = useState(false);
  const labelId = useId();
  const toggle = () => {
    if (!disabled) onChange(!checked);
  };

  return (
    <div
      className={cn(
        "inline-flex items-center gap-2.5 select-none",
        disabled ? "opacity-60 cursor-not-allowed" : "cursor-pointer",
      )}
    >
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-labelledby={labelId}
        disabled={disabled}
        onPointerDown={() => !disabled && setPressed(true)}
        onPointerUp={() => setPressed(false)}
        onPointerLeave={() => setPressed(false)}
        onClick={toggle}
        className={cn(
          "relative inline-flex h-[30px] w-[50px] shrink-0 items-center rounded-full p-[3px] transition-colors duration-200",
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/35",
          disabled ? "cursor-not-allowed" : "cursor-pointer",
          checked ? "bg-[#1D9BF0]" : "bg-[#E6EBEE]",
        )}
      >
        <span
          className={cn(
            "block h-[24px] rounded-full bg-white shadow-[0_2px_6px_rgba(15,20,25,0.16)] spring-switch-thumb",
            pressed ? "w-[30px]" : "w-[24px]",
            checked ? (pressed ? "translate-x-[14px]" : "translate-x-[20px]") : "translate-x-0",
          )}
        />
      </button>
      <span
        id={labelId}
        onClick={toggle}
        className="text-[13.5px] font-medium text-[#0F1419] whitespace-nowrap"
      >
        {label}
      </span>
      {hint && (
        <span onClick={toggle} className="text-[12px] text-[#536471] whitespace-nowrap">
          {hint}
        </span>
      )}
    </div>
  );
}

export function StaggerSection({
  index = 0,
  className,
  children,
}: {
  index?: number;
  className?: string;
  children: ReactNode;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.28, delay: index * 0.055, ease: [0.22, 1, 0.36, 1] }}
      className={className}
    >
      {children}
    </motion.div>
  );
}

export function CountUp({ value, className }: { value: number; className?: string }) {
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      setDisplay(value);
      return;
    }
    const startVal = 0;
    const duration = 340;
    const t0 = performance.now();
    let raf = 0;
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay(Math.round(startVal + (value - startVal) * eased));
      if (p < 1) raf = window.requestAnimationFrame(step);
    };
    raf = window.requestAnimationFrame(step);
    return () => window.cancelAnimationFrame(raf);
  }, [value]);

  return <span className={cn("tabular-nums", className)}>{display}</span>;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center text-center py-12 px-6 bg-[#F7F9F9] border border-[#E6EBEE] rounded-[18px]",
        className,
      )}
    >
      <div className="mb-3 h-12 w-12 rounded-full bg-white border border-[#E6EBEE] flex items-center justify-center text-[#64748B]">
        {icon}
      </div>
      <div className="text-[15px] font-bold text-[#0F1419]">{title}</div>
      {description && <p className="mt-1.5 text-[13.5px] text-[#536471] max-w-md">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // 降级到临时 textarea 复制
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export function basename(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

export function truncateName(name: string, max = 26): string {
  if (name.length <= max) return name;
  const head = Math.max(8, Math.floor((max - 1) / 2));
  const tail = max - 1 - head;
  return `${name.slice(0, head)}…${name.slice(-tail)}`;
}
