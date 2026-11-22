// Small building blocks shared by every dashboard page.
// The look: a security operations room. Dark panels, 1px lines, sharp corners, data in monospace,
// and red kept for threats and the most important actions so it never loses its meaning.
import type { ReactNode } from "react";

import type { FindingStatus, ScanStatus, Severity, TestOutcome } from "../api/types";
import { SCAN_STATUS_LABELS } from "../lib/format";

export function Card({ title, action, children, tone = "default" }: {
  title?: string;
  action?: ReactNode;
  children: ReactNode;
  tone?: "default" | "threat";
}) {
  return (
    <section
      className={`relative min-w-0 rounded-card border bg-panel ${tone === "threat" ? "border-threat-500/40" : "border-slate-200"}`}
    >
      {(title || action) && (
        <header className="flex min-h-[2.875rem] items-center justify-between gap-4 border-b border-slate-200 px-4 py-2.5 sm:px-5">
          {title && <h2 className="text-[0.9375rem] font-semibold tracking-tight text-slate-900">{title}</h2>}
          {action}
        </header>
      )}
      <div className="p-4 sm:p-5">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4 border-b border-slate-200 pb-5 sm:mb-6">
      <div className="max-w-3xl">
        <h1 className="text-[1.625rem] font-semibold leading-[1.15] tracking-[-0.025em] text-slate-900 sm:text-[2rem]">{title}</h1>
        {subtitle && <p className="mt-1.5 text-[0.9375rem] leading-relaxed text-slate-500">{subtitle}</p>}
      </div>
      {action && <div className="w-full sm:w-auto [&>*]:w-full sm:[&>*]:w-auto">{action}</div>}
    </div>
  );
}

/**
 * Shown while something loads: shapes that pulse where the content will appear,
 * so the page does not jump. Screen readers hear the label instead.
 */
export function Spinner({ label = "Loading", rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" className="space-y-2.5 py-2">
      <span className="sr-only">{label}…</span>
      <div className="h-4 w-1/3 animate-pulse rounded bg-slate-200" aria-hidden />
      {Array.from({ length: rows }, (_, index) => (
        <div key={index} className="h-12 animate-pulse rounded-md bg-slate-200/70" style={{ animationDelay: `${index * 120}ms` }} aria-hidden />
      ))}
    </div>
  );
}

const GRADE_STYLES: Record<string, string> = {
  A: "bg-emerald-500/15 text-emerald-600 ring-emerald-500/50",
  B: "bg-sky-500/15 text-sky-600 ring-sky-500/50",
  C: "bg-amber-500/15 text-amber-600 ring-amber-500/50",
  D: "bg-amber-600/20 text-amber-700 ring-amber-600/50",
  F: "bg-threat-500/20 text-red-600 ring-threat-500/60",
};

/** The website's security grade, A (best) to F, as a letter tile. "—" when it was never scanned. */
export function GradeBadge({ grade, score, size = "md" }: { grade: string | null; score?: number | null; size?: "sm" | "md" | "lg" }) {
  const box = size === "lg" ? "h-14 w-14 text-2xl" : size === "sm" ? "h-7 w-7 text-sm" : "h-10 w-10 text-lg";
  const label = grade ? `Security grade ${grade}${score != null ? `, ${score} out of 100` : ""}` : "No security grade yet";
  return (
    <span
      role="img"
      aria-label={label}
      title={label}
      className={`inline-grid shrink-0 place-items-center rounded-md font-mono font-semibold ring-1 ring-inset ${box} ${grade ? GRADE_STYLES[grade] : "bg-slate-100 text-slate-400 ring-slate-300"}`}
    >
      {grade ?? "—"}
    </span>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-red-300 border-l-4 border-l-threat-500 bg-red-50 px-4 py-3 text-sm text-red-800">
      <span>{message}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className="rounded border border-red-300 bg-surface px-3 py-1 font-medium transition-colors hover:bg-red-100">
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-slate-300 px-4 py-9 text-center">
      <svg viewBox="0 0 24 24" className="mx-auto mb-3 h-7 w-7 text-slate-400" fill="none" stroke="currentColor" strokeWidth={1.5} aria-hidden>
        <circle cx="12" cy="12" r="9" />
        <circle cx="12" cy="12" r="5" />
        <path d="M12 12l5-5" />
      </svg>
      <p className="text-sm font-medium text-slate-800">{title}</p>
      {children && <div className="mt-1 text-sm text-slate-500">{children}</div>}
    </div>
  );
}

const STATUS_STYLES: Record<ScanStatus, string> = {
  queued: "bg-slate-100 text-slate-700 ring-slate-300",
  running: "bg-blue-500/10 text-blue-600 ring-blue-500/40",
  completed: "bg-emerald-500/10 text-emerald-600 ring-emerald-500/40",
  failed: "bg-threat-500/10 text-red-600 ring-threat-500/50",
  cancelled: "bg-amber-500/10 text-amber-700 ring-amber-500/40",
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${STATUS_STYLES[status]}`}>
      <span className={`h-1.5 w-1.5 rounded-full bg-current ${status === "running" ? "animate-pulse" : ""}`} aria-hidden />
      {SCAN_STATUS_LABELS[status]}
    </span>
  );
}

export const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "#e11d48",
  high: "#ef4444",
  medium: "#f59e0b",
  low: "#38bdf8",
  info: "#94a3b8",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const loud = severity === "critical" || severity === "high";
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold capitalize ${loud ? "text-red-600" : "text-slate-700"}`}>
      <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: SEVERITY_COLORS[severity], boxShadow: loud ? `0 0 8px ${SEVERITY_COLORS[severity]}` : undefined }} aria-hidden />
      {severity}
    </span>
  );
}

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  suspected: "Suspected",
  confirmed: "Confirmed",
  informational: "Informational",
  false_positive: "False positive",
};

export function ProgressBar({ value, status }: { value: number; status: ScanStatus }) {
  const clamped = Math.max(0, Math.min(100, value));
  const color = status === "failed" ? "bg-threat-500" : status === "cancelled" ? "bg-amber-500" : status === "completed" ? "bg-emerald-500" : "bg-sky-500";
  return (
    <div className="flex items-center gap-2">
      <div
        className="h-1.5 w-full min-w-[4rem] overflow-hidden rounded-sm bg-slate-200"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Scan progress"
      >
        <div className={`relative h-full overflow-hidden rounded-sm ${color} transition-[width] duration-700 ease-out`} style={{ width: `${clamped}%` }}>
          {(status === "running" || status === "queued") && (
            <span className="absolute inset-0 animate-shimmer bg-gradient-to-r from-transparent via-white/50 to-transparent" aria-hidden />
          )}
        </div>
      </div>
      <span className="w-10 text-right font-mono text-xs tabular-nums text-slate-500">{clamped}%</span>
    </div>
  );
}

/** The main action on a page (start a scan, save): red, because it sets things in motion. */
export const buttonClass =
  "inline-flex min-h-[2.75rem] items-center justify-center gap-2 rounded-md bg-threat-600 px-4 py-2 text-sm font-semibold text-white ring-1 ring-inset ring-white/10 transition duration-150 hover:bg-threat-500 hover:shadow-threat active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-threat-300 focus-visible:ring-offset-2 focus-visible:ring-offset-canvas disabled:cursor-not-allowed disabled:opacity-50 disabled:shadow-none disabled:active:scale-100 sm:min-h-[2.375rem]";
export const secondaryButtonClass =
  "inline-flex min-h-[2.75rem] items-center justify-center gap-2 rounded-md border border-slate-300 bg-panel px-4 py-2 text-sm font-medium text-slate-700 transition duration-150 hover:border-slate-400 hover:bg-slate-100 hover:text-slate-900 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 disabled:cursor-not-allowed disabled:opacity-50 disabled:active:scale-100 sm:min-h-[2.375rem]";
export const inputClass =
  "block min-h-[2.75rem] w-full rounded-md border border-slate-300 bg-canvas px-3 py-2 text-sm text-slate-900 transition duration-150 placeholder:text-slate-400 hover:border-slate-400 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 disabled:bg-slate-100 sm:min-h-[2.375rem]";
export const labelClass = "mb-1.5 block text-sm font-medium text-slate-700";
export const selectClass =
  "block min-h-[2.75rem] w-full rounded-md border border-slate-300 bg-canvas px-3 py-2 text-sm text-slate-900 transition duration-150 hover:border-slate-400 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 sm:min-h-[2.375rem] sm:w-auto";

// The login and "create an account" pages keep their original emerald look.
export const brandButtonClass =
  "inline-flex items-center justify-center gap-2 rounded-lg bg-accent-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-accent-900/20 ring-1 ring-inset ring-white/10 transition duration-150 hover:bg-accent-500 hover:shadow-glow active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-50 disabled:cursor-not-allowed disabled:opacity-50 disabled:shadow-none disabled:active:scale-100";
export const brandInputClass =
  "block w-full rounded-lg border border-slate-300/80 bg-surface px-3 py-2 text-sm text-slate-900 shadow-sm transition duration-150 placeholder:text-slate-400 hover:border-slate-400/80 focus:border-accent-500 focus:outline-none focus:ring-4 focus:ring-accent-500/15 disabled:bg-slate-100";
export const brandLabelClass = "mb-1.5 block text-sm font-medium text-slate-700";

const FINDING_STATUS_STYLES: Record<FindingStatus, string> = {
  suspected: "bg-amber-500/10 text-amber-700 ring-amber-500/40",
  confirmed: "bg-threat-500/15 text-red-600 ring-threat-500/50",
  informational: "bg-slate-100 text-slate-600 ring-slate-300",
  false_positive: "bg-emerald-500/10 text-emerald-600 ring-emerald-500/40",
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${FINDING_STATUS_STYLES[status]}`}>
      {FINDING_STATUS_LABELS[status]}
    </span>
  );
}

const OUTCOME_STYLES: Record<TestOutcome, string> = {
  passed: "bg-emerald-500/10 text-emerald-600 ring-emerald-500/40",
  failed: "bg-threat-500/15 text-red-600 ring-threat-500/50",
  error: "bg-violet-500/10 text-violet-600 ring-violet-500/40",
  skipped: "bg-slate-100 text-slate-600 ring-slate-300",
};

export function OutcomeBadge({ outcome }: { outcome: TestOutcome }) {
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${OUTCOME_STYLES[outcome]}`}>
      {outcome}
    </span>
  );
}

/** Small grey label above a value (sentence case, not shouting capitals). */
export const fieldLabelClass = "text-xs font-medium text-slate-500";

/** Table container: scrolls sideways on narrow screens, with the panel look. */
export const tableWrapClass = "overflow-x-auto rounded-card border border-slate-200 bg-panel";
export const tableHeadClass = "border-b border-slate-200 bg-slate-100/60 text-left text-xs font-medium text-slate-500";
