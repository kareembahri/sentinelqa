// Small building blocks shared by every page.
import type { ReactNode } from "react";

import type { FindingStatus, ScanStatus, Severity, TestOutcome } from "../api/types";
import { SCAN_STATUS_LABELS } from "../lib/format";

export function Card({ title, action, children }: { title?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-2xl border border-slate-200/80 bg-surface/90 shadow-panel backdrop-blur-sm">
      {(title || action) && (
        <header className="flex items-center justify-between gap-4 border-b border-slate-200/70 px-5 py-3.5">
          {title && <h2 className="text-[0.9375rem] font-semibold text-slate-900">{title}</h2>}
          {action}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div className="max-w-3xl">
        <h1 className="text-[1.75rem] font-semibold leading-tight text-slate-900">{title}</h1>
        {subtitle && <p className="mt-1.5 text-[0.9375rem] leading-relaxed text-slate-600">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}

/**
 * Shown while something loads: soft grey shapes that pulse where the content will appear,
 * so the page feels instant and does not jump. Screen readers hear the label instead.
 */
export function Spinner({ label = "Loading", rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" className="space-y-3 py-2">
      <span className="sr-only">{label}…</span>
      <div className="h-5 w-1/3 animate-pulse rounded-md bg-slate-200/80" aria-hidden />
      {Array.from({ length: rows }, (_, index) => (
        <div
          key={index}
          className="h-14 animate-pulse rounded-xl bg-slate-200/60"
          style={{ animationDelay: `${index * 120}ms` }}
          aria-hidden
        />
      ))}
    </div>
  );
}

const GRADE_STYLES: Record<string, string> = {
  A: "bg-emerald-500/15 text-emerald-700 ring-emerald-500/40",
  B: "bg-sky-500/15 text-sky-700 ring-sky-500/40",
  C: "bg-amber-500/15 text-amber-700 ring-amber-500/40",
  D: "bg-amber-600/15 text-amber-800 ring-amber-600/40",
  F: "bg-red-500/15 text-red-700 ring-red-500/40",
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
      className={`inline-grid shrink-0 place-items-center rounded-xl font-semibold ring-1 ring-inset ${box} ${grade ? GRADE_STYLES[grade] : "bg-slate-100 text-slate-400 ring-slate-300/70"}`}
    >
      {grade ?? "—"}
    </span>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      <span>{message}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className="rounded-lg border border-red-300 bg-surface px-3 py-1 font-medium transition-colors hover:bg-red-100">
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/50 px-4 py-10 text-center">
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
  queued: "bg-slate-100 text-slate-700 ring-slate-300/70",
  running: "bg-blue-50 text-blue-700 ring-blue-300/70",
  completed: "bg-emerald-50 text-emerald-700 ring-emerald-300/70",
  failed: "bg-red-50 text-red-700 ring-red-300/70",
  cancelled: "bg-amber-50 text-amber-800 ring-amber-300/70",
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${STATUS_STYLES[status]}`}>
      <span className={`h-1.5 w-1.5 rounded-full bg-current ${status === "running" ? "animate-pulse" : ""}`} aria-hidden />
      {SCAN_STATUS_LABELS[status]}
    </span>
  );
}

export const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "#9f1239",
  high: "#dc2626",
  medium: "#d97706",
  low: "#0284c7",
  info: "#94a3b8",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium capitalize text-slate-700">
      <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[severity], boxShadow: `0 0 0 3px ${SEVERITY_COLORS[severity]}2e` }} aria-hidden />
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
  const color = status === "failed" ? "bg-red-500" : status === "cancelled" ? "bg-amber-500" : status === "completed" ? "bg-emerald-500" : "bg-blue-500";
  return (
    <div className="flex items-center gap-2">
      <div
        className="h-1.5 w-full min-w-[4rem] overflow-hidden rounded-full bg-slate-200/70"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Scan progress"
      >
        <div className={`relative h-full overflow-hidden rounded-full ${color} transition-[width] duration-700 ease-out`} style={{ width: `${clamped}%` }}>
          {(status === "running" || status === "queued") && (
            <span className="absolute inset-0 animate-shimmer bg-gradient-to-r from-transparent via-white/40 to-transparent" aria-hidden />
          )}
        </div>
      </div>
      <span className="w-10 text-right text-xs tabular-nums text-slate-500">{clamped}%</span>
    </div>
  );
}

export const buttonClass =
  "inline-flex items-center justify-center gap-2 rounded-lg bg-accent-600 px-4 py-2 text-sm font-medium text-white shadow-sm shadow-accent-900/20 ring-1 ring-inset ring-white/10 transition duration-150 hover:bg-accent-500 hover:shadow-glow active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-50 disabled:cursor-not-allowed disabled:opacity-50 disabled:shadow-none disabled:active:scale-100";
export const secondaryButtonClass =
  "inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300/80 bg-surface px-4 py-2 text-sm font-medium text-slate-700 shadow-sm transition duration-150 hover:border-slate-400/80 hover:bg-slate-50 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-500 disabled:cursor-not-allowed disabled:opacity-50 disabled:active:scale-100";
export const inputClass =
  "block w-full rounded-lg border border-slate-300/80 bg-surface px-3 py-2 text-sm text-slate-900 shadow-sm transition duration-150 placeholder:text-slate-400 hover:border-slate-400/80 focus:border-accent-500 focus:outline-none focus:ring-4 focus:ring-accent-500/15 disabled:bg-slate-100";
export const labelClass = "mb-1.5 block text-sm font-medium text-slate-700";

const FINDING_STATUS_STYLES: Record<FindingStatus, string> = {
  suspected: "bg-amber-50 text-amber-800 ring-amber-300",
  confirmed: "bg-red-50 text-red-700 ring-red-300",
  informational: "bg-slate-100 text-slate-700 ring-slate-300",
  false_positive: "bg-emerald-50 text-emerald-700 ring-emerald-300",
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${FINDING_STATUS_STYLES[status]}`}>
      {FINDING_STATUS_LABELS[status]}
    </span>
  );
}

const OUTCOME_STYLES: Record<TestOutcome, string> = {
  passed: "bg-emerald-50 text-emerald-700 ring-emerald-300",
  failed: "bg-red-50 text-red-700 ring-red-300",
  error: "bg-violet-50 text-violet-700 ring-violet-300",
  skipped: "bg-slate-100 text-slate-600 ring-slate-300",
};

export function OutcomeBadge({ outcome }: { outcome: TestOutcome }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${OUTCOME_STYLES[outcome]}`}>
      {outcome}
    </span>
  );
}

export const selectClass = "block w-full rounded-lg border border-slate-300/80 bg-surface px-3 py-2 text-sm shadow-sm transition duration-150 hover:border-slate-400/80 focus:border-accent-500 focus:outline-none focus:ring-4 focus:ring-accent-500/15 sm:w-auto";

/** Small grey label above a value (sentence case, not shouting capitals). */
export const fieldLabelClass = "text-xs font-medium text-slate-500";
