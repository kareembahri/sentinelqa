import { useState, type FormEvent } from "react";

import { ApiError, apiRequest } from "../api/client";
import type { Schedule, ScheduleFrequency, Target } from "../api/types";
import { useApi } from "../api/useApi";
import { buildScanRequest } from "../pages/ScansPage";
import { formatDateTime, SCAN_TYPE_LABELS, timeAgo } from "../lib/format";
import { buttonClass, Card, EmptyState, ErrorBox, inputClass, labelClass, secondaryButtonClass, Spinner } from "./ui";

type ScheduledType = "crawl" | "qa" | "security";
const FREQUENCY_LABELS: Record<ScheduleFrequency, string> = { daily: "Every day", weekly: "Every week" };

function AddSchedule({ targets, onAdded, onClose }: { targets: Target[]; onAdded: () => void; onClose: () => void }) {
  const [targetId, setTargetId] = useState(targets[0]?.id ?? "");
  const [type, setType] = useState<ScheduledType>("security");
  const [frequency, setFrequency] = useState<ScheduleFrequency>("weekly");
  const [active, setActive] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const target = targets.find((item) => item.id === targetId);
  const isLab = target?.is_lab ?? false;

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!target) return;
    setBusy(true);
    setError(null);
    try {
      // The same options as a scan started by hand; the server checks the same rules.
      const request = buildScanRequest(target, type, { profile: isLab ? "juice_shop" : "generic", active, ajaxSpider: true });
      await apiRequest<Schedule>("/schedules", { method: "POST", body: { ...request, frequency } });
      onAdded();
      onClose();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save the schedule.");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={onSubmit} className="mb-5 grid gap-4 rounded-md border border-slate-200/80 bg-slate-50/60 p-4 sm:grid-cols-3">
      <div>
        <label htmlFor="schedule-target" className={labelClass}>Website</label>
        <select id="schedule-target" value={targetId} onChange={(e) => setTargetId(e.target.value)} className={inputClass}>
          {targets.map((item) => <option key={item.id} value={item.id}>{item.name}{item.is_lab ? " (lab)" : ""}</option>)}
        </select>
      </div>
      <div>
        <label htmlFor="schedule-type" className={labelClass}>What to run</label>
        <select id="schedule-type" value={type} onChange={(e) => setType(e.target.value as ScheduledType)} className={inputClass}>
          <option value="crawl">{SCAN_TYPE_LABELS.crawl}</option>
          <option value="qa">{SCAN_TYPE_LABELS.qa}</option>
          <option value="security">{SCAN_TYPE_LABELS.security}</option>
        </select>
      </div>
      <div>
        <label htmlFor="schedule-frequency" className={labelClass}>How often</label>
        <select id="schedule-frequency" value={frequency} onChange={(e) => setFrequency(e.target.value as ScheduleFrequency)} className={inputClass}>
          <option value="daily">{FREQUENCY_LABELS.daily}</option>
          <option value="weekly">{FREQUENCY_LABELS.weekly}</option>
        </select>
      </div>
      {type === "security" && (
        <label className="flex items-start gap-2 text-sm text-slate-700 sm:col-span-3">
          <input type="checkbox" checked={isLab && active} disabled={!isLab} onChange={(e) => setActive(e.target.checked)} className="mt-0.5" />
          <span>
            Include the OWASP ZAP attack test
            <span className="block text-xs text-slate-500">Lab targets only. Without it, only safe passive checks run.</span>
          </span>
        </label>
      )}
      {error && <div className="sm:col-span-3"><ErrorBox message={error} /></div>}
      <div className="flex flex-wrap items-center gap-3 sm:col-span-3">
        <button type="submit" disabled={busy || !target} className={buttonClass}>{busy ? "Saving…" : "Save schedule"}</button>
        <button type="button" onClick={onClose} className={secondaryButtonClass}>Cancel</button>
        <span className="text-xs text-slate-500">The first scan starts within a minute, then {FREQUENCY_LABELS[frequency].toLowerCase()}.</span>
      </div>
    </form>
  );
}

/** Scans the worker starts by itself. Testers and admins can add, pause and remove them. */
export function Schedules({ targets, canChange }: { targets: Target[]; canChange: boolean }) {
  const schedules = useApi<Schedule[]>("/schedules");
  const [adding, setAdding] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const change = async (schedule: Schedule, action: "toggle" | "delete") => {
    setBusyId(schedule.id);
    setError(null);
    try {
      if (action === "delete") {
        await apiRequest<void>(`/schedules/${schedule.id}`, { method: "DELETE" });
      } else {
        await apiRequest<Schedule>(`/schedules/${schedule.id}`, { method: "PATCH", body: { enabled: !schedule.enabled } });
      }
      schedules.reload();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not change the schedule.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card
      title="Scheduled scans"
      action={canChange && !adding && targets.length > 0 ? (
        <button type="button" onClick={() => setAdding(true)} className={secondaryButtonClass}>Add schedule</button>
      ) : undefined}
    >
      {adding && <AddSchedule targets={targets} onAdded={schedules.reload} onClose={() => setAdding(false)} />}
      {error && <div className="mb-4"><ErrorBox message={error} /></div>}
      {schedules.loading && !schedules.data && <Spinner label="Loading schedules" rows={1} />}
      {schedules.error && !schedules.data && <ErrorBox message={schedules.error.message} onRetry={schedules.reload} />}
      {schedules.data && schedules.data.length === 0 && !adding && (
        <EmptyState title="No scheduled scans">
          {canChange ? "Add one to test a website automatically every day or week." : "A tester or admin can add one."}
        </EmptyState>
      )}
      {schedules.data && schedules.data.length > 0 && (
        <ul className="divide-y divide-slate-200/60" aria-label="Scheduled scans">
          {schedules.data.map((schedule) => (
            <li key={schedule.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3 first:pt-0 last:pb-0">
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-slate-900">
                  {SCAN_TYPE_LABELS[schedule.type]} of {schedule.target_name || "a target"}
                  {schedule.type === "security" && schedule.options.active === true && <span className="ml-2 text-xs text-violet-700">active</span>}
                </p>
                <p className="text-xs text-slate-500">
                  {FREQUENCY_LABELS[schedule.frequency]} ·{" "}
                  {schedule.enabled
                    ? <>next <time dateTime={schedule.next_run_at} title={formatDateTime(schedule.next_run_at)}>{timeAgo(schedule.next_run_at)}</time></>
                    : "paused"}
                  {schedule.last_run_at && <> · last {timeAgo(schedule.last_run_at)}</>}
                </p>
                {schedule.last_error && <p className="mt-1 text-xs text-amber-700">Skipped last time: {schedule.last_error}</p>}
              </div>
              {canChange && (
                <div className="flex gap-2">
                  <button type="button" disabled={busyId === schedule.id} onClick={() => change(schedule, "toggle")} className={secondaryButtonClass}>
                    {schedule.enabled ? "Pause" : "Resume"}
                  </button>
                  <button type="button" disabled={busyId === schedule.id} onClick={() => change(schedule, "delete")}
                    aria-label={`Remove the ${SCAN_TYPE_LABELS[schedule.type].toLowerCase()} schedule of ${schedule.target_name}`}
                    className={secondaryButtonClass}>
                    Remove
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
