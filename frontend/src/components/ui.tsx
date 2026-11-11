// Small building blocks shared by every page.
import type { ReactNode } from "react";

import type { FindingStatus, ScanStatus, Severity, TestOutcome } from "../api/types";
import { SCAN_STATUS_LABELS } from "../lib/format";

export function Card({ title, action, children }: { title?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-surface shadow-sm transition-shadow hover:shadow-md">
      {(title || action) && (
        <header className="flex items-center justify-between gap-4 border-b border-slate-100 px-4 py-3">
          {title && <h2 className="text-sm font-semibold text-slate-800">{title}</h2>}
          {action}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold text-slate-900">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-500">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-3 p-6 text-sm text-slate-500">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-300 border-t-accent-600" aria-hidden />
      {label}…
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
      <span>{message}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className="rounded border border-red-300 bg-surface px-3 py-1 font-medium hover:bg-red-100">
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-slate-300 px-4 py-8 text-center">
      <p className="text-sm font-medium text-slate-700">{title}</p>
      {children && <div className="mt-1 text-sm text-slate-500">{children}</div>}
    </div>
  );
}

const STATUS_STYLES: Record<ScanStatus, string> = {
  queued: "bg-slate-100 text-slate-700 ring-slate-300",
  running: "bg-blue-50 text-blue-700 ring-blue-300",
  completed: "bg-emerald-50 text-emerald-700 ring-emerald-300",
  failed: "bg-red-50 text-red-700 ring-red-300",
  cancelled: "bg-amber-50 text-amber-800 ring-amber-300",
};

export function StatusBadge({ status }: { status: ScanStatus }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${STATUS_STYLES[status]}`}>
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
      <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[severity] }} aria-hidden />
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
        className="h-2 w-full min-w-[4rem] overflow-hidden rounded-full bg-slate-100"
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Scan progress"
      >
        <div className={`h-full ${color} transition-all`} style={{ width: `${clamped}%` }} />
      </div>
      <span className="w-10 text-right text-xs tabular-nums text-slate-500">{clamped}%</span>
    </div>
  );
}

export const buttonClass =
  "inline-flex items-center justify-center rounded-md bg-accent-600 px-4 py-2 text-sm font-medium text-white shadow-sm transition-colors hover:bg-accent-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50";
export const secondaryButtonClass =
  "inline-flex items-center justify-center rounded-md border border-slate-300 bg-surface px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-500 disabled:cursor-not-allowed disabled:opacity-50";
export const inputClass =
  "block w-full rounded-md border border-slate-300 bg-surface px-3 py-2 text-sm shadow-sm transition-colors focus:border-accent-500 focus:outline-none focus:ring-1 focus:ring-accent-500 disabled:bg-slate-100";
export const labelClass = "mb-1 block text-sm font-medium text-slate-700";

const FINDING_STATUS_STYLES: Record<FindingStatus, string> = {
  suspected: "bg-amber-50 text-amber-800 ring-amber-300",
  confirmed: "bg-red-50 text-red-700 ring-red-300",
  informational: "bg-slate-100 text-slate-700 ring-slate-300",
  false_positive: "bg-emerald-50 text-emerald-700 ring-emerald-300",
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${FINDING_STATUS_STYLES[status]}`}>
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
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${OUTCOME_STYLES[outcome]}`}>
      {outcome}
    </span>
  );
}

export const selectClass = "block w-full rounded-md border border-slate-300 bg-surface px-3 py-2 text-sm shadow-sm focus:border-accent-500 focus:outline-none focus:ring-1 focus:ring-accent-500 sm:w-auto";
