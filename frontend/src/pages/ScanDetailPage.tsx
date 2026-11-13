import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ApiError, apiRequest } from "../api/client";
import { ACTIVE_STATUSES, canEdit, SEVERITIES, type Scan, type ScanDetail, type Target } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { AiPanel } from "../components/AiPanel";
import { ReportButtons } from "../components/ReportButtons";
import { ScanComparisonCard } from "../components/ScanComparisonCard";
import { Card, ErrorBox, FINDING_STATUS_LABELS, PageHeader, ProgressBar, secondaryButtonClass, SeverityBadge, Spinner, StatusBadge } from "../components/ui";
import { formatDateTime, formatDuration, SCAN_TYPE_LABELS } from "../lib/format";

function Fact({ label, value }: { label: string; value: string | number }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="mt-0.5 text-sm tabular-nums text-slate-900">{value}</dd>
    </div>
  );
}

function CancelButton({ scanId, onDone }: { scanId: string; onDone: () => void }) {
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const cancel = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiRequest<Scan>(`/scans/${scanId}/cancel`, { method: "POST" });
      setConfirming(false);
      onDone();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not cancel the scan.");
    } finally {
      setBusy(false);
    }
  };

  if (!confirming) {
    return <button type="button" onClick={() => setConfirming(true)} className={secondaryButtonClass}>Cancel scan</button>;
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-sm text-slate-700">Stop this scan?</span>
      <button type="button" onClick={cancel} disabled={busy} className="rounded-lg bg-[#dc2626] px-3 py-1.5 text-sm font-medium text-white transition hover:bg-[#b91c1c] active:scale-[0.98] disabled:opacity-50">
        {busy ? "Cancelling…" : "Yes, cancel"}
      </button>
      <button type="button" onClick={() => setConfirming(false)} className={secondaryButtonClass}>Keep running</button>
      {error && <p role="alert" className="w-full text-sm text-red-700">{error}</p>}
    </div>
  );
}

export function ScanDetailPage() {
  const { scanId = "" } = useParams();
  const { user } = useAuth();
  const scan = useApi<ScanDetail>(`/scans/${encodeURIComponent(scanId)}`, (data) => (ACTIVE_STATUSES.includes(data.status) ? 3000 : null));
  const target = useApi<Target>(scan.data ? `/targets/${scan.data.target_id}` : null);

  if (scan.loading && !scan.data) return <Spinner label="Loading the scan" />;
  if (scan.error && !scan.data) {
    return (
      <div className="space-y-4">
        <ErrorBox message={scan.error.status === 404 || scan.error.status === 422 ? "This scan does not exist." : scan.error.message} onRetry={scan.reload} />
        <Link to="/scans" className="text-sm font-medium underline">Back to all scans</Link>
      </div>
    );
  }
  const data = scan.data;
  if (!data) return null;
  const active = ACTIVE_STATUSES.includes(data.status);

  return (
    <>
      <Link to="/scans" className="mb-2 inline-block text-sm text-slate-500 hover:text-slate-800">← All scans</Link>
      <PageHeader
        title={SCAN_TYPE_LABELS[data.type]}
        subtitle={target.data ? `${target.data.name} · ${target.data.base_url}` : undefined}
        action={active && canEdit(user) ? <CancelButton scanId={data.id} onDone={scan.reload} /> : undefined}
      />
      {scan.error && <div className="mb-4"><ErrorBox message={scan.error.message} onRetry={scan.reload} /></div>}

      <div className="space-y-6">
        <Card>
          <div className="mb-4 flex flex-wrap items-center gap-4">
            <StatusBadge status={data.status} />
            <div className="min-w-[12rem] flex-1"><ProgressBar value={data.progress_pct} status={data.status} /></div>
          </div>
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <Fact label="Queued" value={formatDateTime(data.queued_at)} />
            <Fact label="Started" value={formatDateTime(data.started_at)} />
            <Fact label="Finished" value={formatDateTime(data.finished_at)} />
            <Fact label="Duration" value={formatDuration(data.started_at, data.finished_at)} />
          </dl>
          {data.error_message && <div className="mt-4"><ErrorBox message={data.error_message} /></div>}
        </Card>

        {data.type === "security" && data.status === "completed" && <ScanComparisonCard scanId={data.id} />}

        {data.status === "completed" && (
          <Card title="Report">
            <p className="mb-3 text-sm text-slate-600">
              Download this scan's results: findings with proof and fixes, test results, and what was checked.
              Confirmed and suspected findings are kept in separate sections. Cookies and tokens are removed from the proof.
            </p>
            {canEdit(user) ? (
              <ReportButtons path={`/reports/scans/${data.id}`} />
            ) : (
              <p className="text-sm text-slate-500">Reports are available to testers and admins.</p>
            )}
          </Card>
        )}

        {data.notes && data.notes.length > 0 && (
          <Card title="What happened">
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700">
              {data.notes.map((note, index) => <li key={index}>{note}</li>)}
            </ul>
          </Card>
        )}

        {data.type === "crawl" && (
          <Card title="Crawl results">
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
              <Fact label="Pages" value={data.summary.pages} />
              <Fact label="Error pages" value={data.summary.http_error_pages} />
              <Fact label="Avg response" value={data.summary.avg_response_ms === null ? "—" : `${data.summary.avg_response_ms} ms`} />
              <Fact label="Slowest" value={data.summary.max_response_ms === null ? "—" : `${data.summary.max_response_ms} ms`} />
              <Fact label="Links checked" value={data.summary.links_total} />
              <Fact label="Accessibility issues" value={data.summary.accessibility_issues} />
            </dl>
          </Card>
        )}

        {data.type === "qa" && (
          <Card title="Test results" action={<Link to={`/tests?scan=${data.id}`} className="text-sm font-medium text-slate-700 hover:underline">View each test</Link>}>
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-5">
              <Fact label="Total" value={data.tests.total} />
              <Fact label="Passed" value={data.tests.passed} />
              <Fact label="Failed" value={data.tests.failed} />
              <Fact label="Errors" value={data.tests.error} />
              <Fact label="Skipped" value={data.tests.skipped} />
            </dl>
          </Card>
        )}

        {data.type === "security" && (
          <Card title={`Findings (${data.findings.total})`} action={data.findings.total > 0 ? <Link to={`/findings?scan=${data.id}`} className="text-sm font-medium text-slate-700 hover:underline">View findings</Link> : undefined}>
            <div className="grid gap-6 sm:grid-cols-2">
              <ul className="space-y-2">
                {SEVERITIES.map((level) => (
                  <li key={level} className="flex items-center justify-between text-sm">
                    <SeverityBadge severity={level} />
                    <span className="tabular-nums font-medium">{data.findings.by_severity[level] ?? 0}</span>
                  </li>
                ))}
              </ul>
              <ul className="space-y-2">
                {(Object.keys(FINDING_STATUS_LABELS) as (keyof typeof FINDING_STATUS_LABELS)[]).map((state) => (
                  <li key={state} className="flex items-center justify-between text-sm text-slate-700">
                    {FINDING_STATUS_LABELS[state]}
                    <span className="tabular-nums font-medium">{data.findings.by_status[state] ?? 0}</span>
                  </li>
                ))}
              </ul>
            </div>
          </Card>
        )}

        <AiPanel
          mode="summary"
          scanId={data.id}
          canGenerate={canEdit(user)}
          unavailableReason={data.status === "completed" ? undefined : "Available when the scan has completed."}
        />

        <Card title="Settings used">
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            {Object.entries(data.config).map(([key, value]) => (
              <Fact key={key} label={key.replace(/_/g, " ")} value={Array.isArray(value) ? value.join(", ") || "—" : String(value)} />
            ))}
          </dl>
        </Card>
      </div>
    </>
  );
}
