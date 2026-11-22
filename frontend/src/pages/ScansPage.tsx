import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { ApiError, apiRequest } from "../api/client";
import { ACTIVE_STATUSES, canEdit, type Scan, type ScanStatus, type Target } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { Schedules } from "../components/Schedules";
import { buttonClass, Card, EmptyState, ErrorBox, inputClass, labelClass, PageHeader, ProgressBar, secondaryButtonClass, Spinner, StatusBadge } from "../components/ui";
import { formatDateTime, formatDuration, SCAN_STATUS_LABELS, SCAN_TYPE_LABELS } from "../lib/format";

type NewScanType = "crawl" | "qa" | "security";

export function buildScanRequest(
  target: Target,
  type: NewScanType,
  choices: { profile: "generic" | "juice_shop"; active: boolean; ajaxSpider: boolean },
): { target_id: string; type: NewScanType; options: Record<string, unknown> } {
  const options: Record<string, unknown> = {};
  if (type === "qa") options.profile = target.is_lab ? choices.profile : "generic";
  if (type === "security") {
    const active = target.is_lab && choices.active;
    options.active = active;
    if (active) options.zap_ajax_spider = choices.ajaxSpider;
  }
  return { target_id: target.id, type, options };
}

export function NewScanForm({ targets, onClose }: { targets: Target[]; onClose: () => void }) {
  const navigate = useNavigate();
  const [targetId, setTargetId] = useState(targets[0]?.id ?? "");
  const [type, setType] = useState<NewScanType>("crawl");
  const [profile, setProfile] = useState<"generic" | "juice_shop">("generic");
  const [active, setActive] = useState(false);
  const [ajaxSpider, setAjaxSpider] = useState(true);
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
      const scan = await apiRequest<Scan>("/scans", { method: "POST", body: buildScanRequest(target, type, { profile, active, ajaxSpider }) });
      navigate(`/scans/${scan.id}`);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not start the scan.");
      setBusy(false);
    }
  };

  return (
    <Card title="Start a scan">
      <form onSubmit={onSubmit} className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="scan-target" className={labelClass}>Target</label>
          <select id="scan-target" value={targetId} onChange={(e) => setTargetId(e.target.value)} className={inputClass}>
            {targets.map((item) => (
              <option key={item.id} value={item.id}>{item.name}{item.is_lab ? " (lab)" : ""}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="scan-type" className={labelClass}>What to run</label>
          <select id="scan-type" value={type} onChange={(e) => setType(e.target.value as NewScanType)} className={inputClass}>
            <option value="crawl">{SCAN_TYPE_LABELS.crawl}: pages, forms, links, technologies</option>
            <option value="qa">{SCAN_TYPE_LABELS.qa}: real Chrome on 3 screen sizes</option>
            <option value="security">{SCAN_TYPE_LABELS.security}: passive checks + OWASP ZAP</option>
          </select>
        </div>

        {type === "qa" && (
          <div className="sm:col-span-2">
            <label htmlFor="qa-profile" className={labelClass}>Test profile</label>
            <select id="qa-profile" value={isLab ? profile : "generic"} disabled={!isLab}
              onChange={(e) => setProfile(e.target.value as "generic" | "juice_shop")} className={inputClass}>
              <option value="generic">Generic: read-only checks for any site</option>
              <option value="juice_shop">Juice Shop: also logs in and registers users</option>
            </select>
            {!isLab && <p className="mt-1 text-xs text-slate-500">The Juice Shop profile changes data, so it is only offered for lab targets.</p>}
          </div>
        )}

        {type === "security" && (
          <div className="space-y-3 sm:col-span-2">
            <label className="flex items-start gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={isLab && active} disabled={!isLab} onChange={(e) => setActive(e.target.checked)} className="mt-0.5" />
              <span>
                Active scan with OWASP ZAP
                <span className="block text-xs text-slate-500">
                  {isLab ? "Sends real attack payloads (SQL injection, XSS…). Takes 10–20 minutes." : "Only available for lab targets. This target gets passive checks only."}
                </span>
              </span>
            </label>
            {isLab && active && (
              <label className="ml-6 flex items-start gap-2 text-sm text-slate-700">
                <input type="checkbox" checked={ajaxSpider} onChange={(e) => setAjaxSpider(e.target.checked)} className="mt-0.5" />
                <span>
                  Use the AJAX spider
                  <span className="block text-xs text-slate-500">A real browser inside ZAP finds pages built by JavaScript. Recommended for Juice Shop.</span>
                </span>
              </label>
            )}
          </div>
        )}

        {error && <div className="sm:col-span-2"><ErrorBox message={error} /></div>}
        <div className="flex gap-2 sm:col-span-2">
          <button type="submit" disabled={busy || !target} className={buttonClass}>{busy ? "Starting…" : "Start scan"}</button>
          <button type="button" onClick={onClose} className={secondaryButtonClass}>Cancel</button>
        </div>
      </form>
    </Card>
  );
}

const STATUS_FILTERS: (ScanStatus | "")[] = ["", "queued", "running", "completed", "failed", "cancelled"];

export function ScansPage() {
  const { user } = useAuth();
  const [statusFilter, setStatusFilter] = useState<ScanStatus | "">("");
  const [creating, setCreating] = useState(false);
  const targets = useApi<Target[]>("/targets?limit=200");
  const scans = useApi<Scan[]>(`/scans?limit=100${statusFilter ? `&status=${statusFilter}` : ""}`, (list) =>
    list.some((scan) => ACTIVE_STATUSES.includes(scan.status)) ? 3000 : null,
  );
  const targetNames = useMemo(() => new Map((targets.data ?? []).map((t) => [t.id, t.name])), [targets.data]);
  const noTargets = targets.data !== undefined && targets.data.length === 0;

  return (
    <>
      <PageHeader
        title="Scans"
        subtitle="Running scans update every few seconds."
        action={canEdit(user) && !creating ? (
          <button type="button" onClick={() => setCreating(true)} disabled={!targets.data || noTargets} className={buttonClass}>New scan</button>
        ) : undefined}
      />
      {canEdit(user) && noTargets && (
        <p className="mb-4 text-sm text-slate-600">Add a target on the <Link to="/targets" className="font-medium underline">Targets</Link> page before starting a scan.</p>
      )}
      {creating && targets.data && targets.data.length > 0 && (
        <div className="mb-6"><NewScanForm targets={targets.data} onClose={() => setCreating(false)} /></div>
      )}

      <div className="mb-4 flex items-center gap-2">
        <label htmlFor="status-filter" className="text-sm text-slate-600">Status</label>
        <select id="status-filter" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as ScanStatus | "")} className={`${inputClass} w-auto`}>
          {STATUS_FILTERS.map((value) => (
            <option key={value} value={value}>{value ? SCAN_STATUS_LABELS[value] : "All"}</option>
          ))}
        </select>
      </div>

      {scans.loading && !scans.data && <Spinner label="Loading scans" />}
      {scans.error && <ErrorBox message={scans.error.message} onRetry={scans.reload} />}
      {scans.data && scans.data.length === 0 && <EmptyState title={statusFilter ? "No scans with this status." : "No scans yet."} />}
      {scans.data && scans.data.length > 0 && (
        <>
        <ul className="space-y-3 md:hidden" aria-label="Scans">
          {scans.data.map((scan) => (
            <li key={scan.id}>
              <Link to={`/scans/${scan.id}`} className="block rounded-card border border-slate-200 bg-panel p-4 transition duration-150 hover:border-slate-400 active:scale-[0.99]">
                <div className="mb-2 flex items-start justify-between gap-3">
                  <span className="font-medium text-slate-900">
                    {SCAN_TYPE_LABELS[scan.type]}
                    {scan.type === "security" && scan.config.active === true && <span className="ml-2 text-xs text-violet-700">active</span>}
                  </span>
                  <StatusBadge status={scan.status} />
                </div>
                <p className="mb-2 text-sm text-slate-600">{targetNames.get(scan.target_id) ?? "—"}</p>
                <ProgressBar value={scan.progress_pct} status={scan.status} />
                <p className="mt-2 text-xs text-slate-500">
                  {formatDateTime(scan.started_at ?? scan.queued_at)} · {formatDuration(scan.started_at, scan.finished_at)}
                </p>
              </Link>
            </li>
          ))}
        </ul>
        <div className="hidden overflow-x-auto rounded-card border border-slate-200 bg-panel md:block">
          <table className="min-w-full divide-y divide-slate-200 text-sm">
            <thead className="bg-slate-100/50 text-left text-xs font-medium text-slate-500">
              <tr>
                <th scope="col" className="px-4 py-3">Scan</th>
                <th scope="col" className="px-4 py-3">Target</th>
                <th scope="col" className="px-4 py-3">Status</th>
                <th scope="col" className="w-48 px-4 py-3">Progress</th>
                <th scope="col" className="px-4 py-3">Started</th>
                <th scope="col" className="px-4 py-3">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {scans.data.map((scan) => (
                <tr key={scan.id} className="transition-colors hover:bg-slate-100/60">
                  <td className="px-4 py-3">
                    <Link to={`/scans/${scan.id}`} className="font-medium text-slate-900 hover:underline">{SCAN_TYPE_LABELS[scan.type]}</Link>
                    {scan.type === "security" && scan.config.active === true && <span className="ml-2 text-xs text-violet-700">active</span>}
                  </td>
                  <td className="px-4 py-3 text-slate-600">{targetNames.get(scan.target_id) ?? "—"}</td>
                  <td className="px-4 py-3"><StatusBadge status={scan.status} /></td>
                  <td className="px-4 py-3"><ProgressBar value={scan.progress_pct} status={scan.status} /></td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-500">{formatDateTime(scan.started_at ?? scan.queued_at)}</td>
                  <td className="whitespace-nowrap px-4 py-3 tabular-nums text-slate-500">{formatDuration(scan.started_at, scan.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}

      {targets.data && (
        <div className="mt-8"><Schedules targets={targets.data} canChange={canEdit(user)} /></div>
      )}
    </>
  );
}
