import { useMemo, useState } from "react";

import { isAdmin, type AuditEntry, type User } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { DetailValue } from "../components/Details";
import { EmptyState, ErrorBox, PageHeader, selectClass, Spinner } from "../components/ui";
import { formatDateTime } from "../lib/format";

export function ActivityPage() {
  const { user } = useAuth();
  const admin = isAdmin(user);
  const log = useApi<AuditEntry[]>(admin ? "/audit?limit=500" : null);
  const users = useApi<User[]>(admin ? "/users?limit=200" : null);
  const [action, setAction] = useState("");
  const emails = useMemo(() => new Map((users.data ?? []).map((u) => [u.id, u.email])), [users.data]);
  const actions = useMemo(() => [...new Set((log.data ?? []).map((entry) => entry.action))].sort(), [log.data]);
  const shown = (log.data ?? []).filter((entry) => !action || entry.action === action);

  if (!admin) {
    return (
      <>
        <PageHeader title="Activity log" />
        <EmptyState title="Only admins can read the activity log." />
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Activity log"
        subtitle="Who did what, and when: logins, scans, verdicts and user changes. It cannot be edited or deleted."
        action={
          actions.length > 0 ? (
            <div>
              <label htmlFor="activity-action" className="mb-1 block text-xs font-medium text-slate-600">Action</label>
              <select id="activity-action" value={action} onChange={(e) => setAction(e.target.value)} className={selectClass}>
                <option value="">All actions</option>
                {actions.map((name) => <option key={name} value={name}>{name}</option>)}
              </select>
            </div>
          ) : undefined
        }
      />
      {log.loading && !log.data && <Spinner label="Loading the activity log" />}
      {log.error && <ErrorBox message={log.error.message} onRetry={log.reload} />}
      {log.data && shown.length === 0 && <EmptyState title="Nothing recorded yet." />}
      {shown.length > 0 && (
        <>
          <p className="mb-2 text-sm text-slate-500">Newest first. Showing the latest {log.data?.length} entries.</p>
          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-surface shadow-sm">
            <table className="min-w-full divide-y divide-slate-200 text-sm">
              <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                <tr>
                  <th scope="col" className="px-4 py-3">When</th>
                  <th scope="col" className="px-4 py-3">Who</th>
                  <th scope="col" className="px-4 py-3">Action</th>
                  <th scope="col" className="px-4 py-3">Details</th>
                  <th scope="col" className="px-4 py-3">IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 align-top">
                {shown.map((entry) => (
                  <tr key={entry.id}>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-500">{formatDateTime(entry.created_at)}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-700">{entry.user_id ? emails.get(entry.user_id) ?? "Unknown user" : "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-900">{entry.action}</td>
                    <td className="min-w-[16rem] max-w-xl px-4 py-3">
                      {Object.keys(entry.details).length > 0 ? <DetailValue value={entry.details} /> : <span className="text-slate-400">—</span>}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-500">{entry.ip ?? "—"}</td>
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
