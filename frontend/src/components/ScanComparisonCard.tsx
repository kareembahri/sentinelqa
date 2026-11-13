import { Link } from "react-router-dom";

import type { ComparedFinding, ScanComparison } from "../api/types";
import { useApi } from "../api/useApi";
import { formatDateTime } from "../lib/format";
import { Card, ErrorBox, SeverityBadge, Spinner } from "./ui";

const COLUMNS = [
  { key: "new", title: "New", hint: "Open now, not found last time", tone: "text-red-700", empty: "Nothing new." },
  { key: "fixed", title: "Fixed", hint: "Found last time, gone now", tone: "text-emerald-700", empty: "Nothing fixed yet." },
  { key: "still_open", title: "Still open", hint: "Found both times", tone: "text-amber-700", empty: "None." },
] as const;

function Column({ items, title, hint, tone, empty, linkable }: {
  items: ComparedFinding[]; title: string; hint: string; tone: string; empty: string; linkable: boolean;
}) {
  return (
    <section className="min-w-0 rounded-xl border border-slate-200/80 bg-slate-50/50 p-4">
      <header className="mb-3 flex items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
        <span className={`text-2xl font-semibold tabular-nums ${tone}`}>{items.length}</span>
      </header>
      <p className="mb-3 text-xs text-slate-500">{hint}</p>
      {items.length === 0 ? (
        <p className="text-sm text-slate-500">{empty}</p>
      ) : (
        <ul className="space-y-2">
          {items.slice(0, 8).map((item) => (
            <li key={item.id} className="flex items-start gap-2 text-sm">
              <span className="mt-0.5 shrink-0"><SeverityBadge severity={item.severity} /></span>
              {linkable ? (
                <Link to={`/findings/${item.id}`} className="min-w-0 truncate text-slate-800 hover:underline" title={item.url ?? undefined}>{item.title}</Link>
              ) : (
                <span className="min-w-0 truncate text-slate-800" title={item.url ?? undefined}>{item.title}</span>
              )}
            </li>
          ))}
          {items.length > 8 && <li className="text-xs text-slate-500">and {items.length - 8} more</li>}
        </ul>
      )}
    </section>
  );
}

/** What changed since the previous security scan of the same website: new, fixed and still-open problems. */
export function ScanComparisonCard({ scanId }: { scanId: string }) {
  const { data, error, loading } = useApi<ScanComparison>(`/scans/${scanId}/compare`);
  return (
    <Card title="Compared with the previous scan">
      {loading && !data && <Spinner label="Comparing with the previous scan" rows={1} />}
      {error && !data && <ErrorBox message={error.message} />}
      {data && data.previous_scan_id === null && (
        <p className="text-sm text-slate-600">This is the first security scan of this website, so there is nothing to compare with yet. The next scan will show what changed.</p>
      )}
      {data && data.previous_scan_id !== null && (
        <>
          <p className="mb-4 text-sm text-slate-600">
            Compared with the{" "}
            <Link to={`/scans/${data.previous_scan_id}`} className="font-medium text-accent-700 underline-offset-4 hover:underline">previous security scan</Link>
            {" "}from {formatDateTime(data.previous_finished_at)}. Problems are matched by type, address and parameter.
          </p>
          <div className="grid gap-4 md:grid-cols-3">
            {COLUMNS.map((column) => (
              // Fixed problems live in the previous scan, so their links still work.
              <Column key={column.key} items={data[column.key]} title={column.title} hint={column.hint} tone={column.tone} empty={column.empty} linkable />
            ))}
          </div>
        </>
      )}
    </Card>
  );
}
