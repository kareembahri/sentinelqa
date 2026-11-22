import { useState, type FormEvent } from "react";

import { ApiError, apiRequest } from "../api/client";
import { canEdit, type Target, type TargetScore } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { ReportButtons } from "../components/ReportButtons";
import { buttonClass, Card, EmptyState, ErrorBox, GradeBadge, inputClass, labelClass, PageHeader, secondaryButtonClass, Spinner } from "../components/ui";
import { formatDateTime } from "../lib/format";

function AddTargetForm({ onAdded, onClose }: { onAdded: () => void; onClose: () => void }) {
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [isLab, setIsLab] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiRequest<Target>("/targets", { method: "POST", body: { name: name.trim(), base_url: baseUrl.trim(), is_lab: isLab } });
      onAdded();
      onClose();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not add the target.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Add a target">
      <form onSubmit={onSubmit} className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="target-name" className={labelClass}>Name</label>
          <input id="target-name" required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} className={inputClass} placeholder="Juice Shop lab" />
        </div>
        <div>
          <label htmlFor="target-url" className={labelClass}>Address (URL)</label>
          <input id="target-url" required value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} className={inputClass} placeholder="http://juice-shop:3000" />
        </div>
        <label className="flex items-start gap-2 text-sm text-slate-700 sm:col-span-2">
          <input type="checkbox" checked={isLab} onChange={(e) => setIsLab(e.target.checked)} className="mt-0.5" />
          <span>
            This is a lab target I own.
            <span className="block text-xs text-slate-500">Lab targets may receive active attack tests. The server only accepts hosts listed in ALLOWED_PRIVATE_LAB_HOSTS.</span>
          </span>
        </label>
        <p className="text-xs text-slate-500 sm:col-span-2">
          Only add websites you have written permission to test. The server refuses any host that is not in ALLOWED_TARGET_HOSTS.
        </p>
        {error && <div className="sm:col-span-2"><ErrorBox message={error} /></div>}
        <div className="flex gap-2 sm:col-span-2">
          <button type="submit" disabled={busy || !name.trim() || !baseUrl.trim()} className={buttonClass}>{busy ? "Adding…" : "Add target"}</button>
          <button type="button" onClick={onClose} className={secondaryButtonClass}>Cancel</button>
        </div>
      </form>
    </Card>
  );
}

export function TargetsPage() {
  const { user } = useAuth();
  const { data, error, loading, reload } = useApi<Target[]>("/targets?limit=200");
  const scores = useApi<TargetScore[]>("/stats/scores");
  const gradeOf = new Map((scores.data ?? []).map((item) => [item.target_id, item]));
  const [adding, setAdding] = useState(false);

  return (
    <>
      <PageHeader
        title="Targets"
        subtitle="Websites SentinelQA is allowed to scan."
        action={canEdit(user) && !adding ? <button type="button" onClick={() => setAdding(true)} className={buttonClass}>Add target</button> : undefined}
      />
      {adding && <div className="mb-6"><AddTargetForm onAdded={reload} onClose={() => setAdding(false)} /></div>}
      {loading && !data && <Spinner label="Loading targets" />}
      {error && <ErrorBox message={error.message} onRetry={reload} />}
      {data && data.length === 0 && <EmptyState title="No targets yet">{canEdit(user) ? "Add one to start scanning." : "Ask a tester or admin to add one."}</EmptyState>}
      {data && data.length > 0 && (
        <>
        <ul className="space-y-3 md:hidden" aria-label="Targets">
          {data.map((target) => (
            <li key={target.id} className="rounded-card border border-slate-200 bg-panel p-4">
              <div className="flex items-start gap-3">
                <GradeBadge grade={gradeOf.get(target.id)?.grade ?? null} score={gradeOf.get(target.id)?.score} />
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-2 font-medium text-slate-900">
                    <span className="truncate">{target.name}</span>
                    {target.is_lab && <span className="shrink-0 rounded-full bg-violet-50 px-2 py-0.5 text-[11px] font-medium text-violet-700 ring-1 ring-inset ring-violet-300">Lab</span>}
                  </p>
                  <p className="truncate font-mono text-xs text-slate-500">{target.base_url}</p>
                  <p className="mt-1 text-xs text-slate-500">Added {formatDateTime(target.created_at)}</p>
                </div>
              </div>
              {canEdit(user) && (
                <div className="mt-3 border-t border-slate-200/70 pt-3">
                  <p className="mb-2 text-xs text-slate-500">Full report (latest scans)</p>
                  <ReportButtons path={`/reports/targets/${target.id}`} compact />
                </div>
              )}
            </li>
          ))}
        </ul>
        <div className="hidden overflow-x-auto rounded-card border border-slate-200 bg-panel md:block">
          <table className="min-w-full divide-y divide-slate-200 text-sm">
            <thead className="bg-slate-100/50 text-left text-xs font-medium text-slate-500">
              <tr>
                <th scope="col" className="px-4 py-3">Grade</th>
                <th scope="col" className="px-4 py-3">Name</th>
                <th scope="col" className="px-4 py-3">Address</th>
                <th scope="col" className="px-4 py-3">Type</th>
                <th scope="col" className="px-4 py-3">Added</th>
                <th scope="col" className="px-4 py-3">Full report (latest scans)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.map((target) => (
                <tr key={target.id}>
                  <td className="px-4 py-3"><GradeBadge grade={gradeOf.get(target.id)?.grade ?? null} score={gradeOf.get(target.id)?.score} size="sm" /></td>
                  <td className="px-4 py-3 font-medium text-slate-900">{target.name}</td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-600">{target.base_url}</td>
                  <td className="px-4 py-3">
                    {target.is_lab ? (
                      <span className="rounded-full bg-violet-50 px-2 py-0.5 text-xs font-medium text-violet-700 ring-1 ring-inset ring-violet-300">Lab</span>
                    ) : (
                      <span className="text-xs text-slate-500">Passive only</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-slate-500">{formatDateTime(target.created_at)}</td>
                  <td className="px-4 py-3">{canEdit(user) ? <ReportButtons path={`/reports/targets/${target.id}`} compact /> : <span className="text-xs text-slate-500">Testers and admins</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}
    </>
  );
}
