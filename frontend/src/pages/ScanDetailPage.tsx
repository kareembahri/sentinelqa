import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ApiError, apiRequest } from "../api/client";
import { ACTIVE_STATUSES, canEdit, SEVERITIES, type ReconSummary, type Scan, type ScanDetail, type ScanStep, type Target } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { AiPanel } from "../components/AiPanel";
import { ReportButtons } from "../components/ReportButtons";
import { ScanComparisonCard } from "../components/ScanComparisonCard";
import { Card, ErrorBox, FINDING_STATUS_LABELS, PageHeader, ProgressBar, secondaryButtonClass, SeverityBadge, Spinner, StatusBadge } from "../components/ui";
import { estimateRemaining, formatDateTime, formatDuration, SCAN_TYPE_HINTS, SCAN_TYPE_LABELS } from "../lib/format";

function Fact({ label, value }: { label: string; value: string | number }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className="mt-0.5 font-mono text-sm tabular-nums text-slate-900">{value}</dd>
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
      <button type="button" onClick={cancel} disabled={busy} className="rounded-md bg-threat-600 px-3 py-1.5 text-sm font-medium text-white transition hover:bg-[#b91c1c] active:scale-[0.98] disabled:opacity-50">
        {busy ? "Cancelling…" : "Yes, cancel"}
      </button>
      <button type="button" onClick={() => setConfirming(false)} className={secondaryButtonClass}>Keep running</button>
      {error && <p role="alert" className="w-full text-sm text-red-700">{error}</p>}
    </div>
  );
}

function lineTone(text: string): string {
  if (/^(FAIL|ERROR|Stopped)|^Page [45]\d\d/.test(text)) return "text-red-400";
  if (/^PASS|^Completed/.test(text)) return "text-emerald-400";
  if (/^SKIP|^Cancelled/.test(text)) return "text-amber-300";
  if (/^Run \d|^Vulnerability|^Surface|^Functional|^OWASP/.test(text)) return "text-sky-300";
  return "text-ink-300";
}

/** The worker's real steps, line by line, like a terminal. Follows new lines while the scan runs. */
function LiveLog({ steps, running }: { steps: ScanStep[]; running: boolean }) {
  const box = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const element = box.current;
    if (element && running) element.scrollTop = element.scrollHeight;
  }, [steps.length, running]);
  return (
    <div className="overflow-hidden rounded-md border border-ink-800 bg-ink-950">
      <div className="flex items-center justify-between border-b border-ink-800 px-3 py-1.5 font-mono text-[11px] text-ink-400">
        <span>scan log</span>
        <span>{steps.length} line{steps.length === 1 ? "" : "s"}</span>
      </div>
      <ol ref={box} role="log" aria-live="polite" aria-label="Scan log" className="max-h-80 overflow-y-auto px-3 py-2 font-mono text-xs leading-relaxed">
        {steps.length === 0 && (
          <li className="text-ink-500">
            {running ? "Waiting for the worker to pick up this scan…" : "No step log: this scan ran before the live log was added."}
          </li>
        )}
        {steps.map((step, index) => (
          <li key={index} className="flex gap-3">
            <time dateTime={step.at} className="shrink-0 text-ink-600">{new Date(step.at).toLocaleTimeString(undefined, { hour12: false })}</time>
            <span className={`min-w-0 break-words ${lineTone(step.text)}`}>{step.text}</span>
          </li>
        ))}
        {running && <li aria-hidden className="text-ink-400"><span className="inline-block h-3.5 w-2 translate-y-0.5 animate-caret bg-ink-300" /></li>}
      </ol>
    </div>
  );
}

function ReconList({ title, items, empty }: { title: string; items: string[]; empty: string }) {
  return (
    <div>
      <p className="mb-1.5 text-sm font-medium text-slate-900">{title} <span className="font-mono text-xs text-slate-500">({items.length})</span></p>
      {items.length === 0 ? (
        <p className="text-sm text-emerald-600">{empty}</p>
      ) : (
        <ul className="max-h-48 space-y-1 overflow-y-auto font-mono text-xs text-slate-600">
          {items.map((item) => <li key={item} className="break-all">{item}</li>)}
        </ul>
      )}
    </div>
  );
}

/** Surface Reconnaissance: what the site runs on, where it takes input, and page-quality problems. */
function ReconCard({ recon }: { recon: ReconSummary }) {
  const duplicates = Object.entries(recon.duplicate_titles);
  return (
    <Card title="Attack surface">
      <div className="space-y-6">
        <div>
          <p className="mb-2 text-sm font-medium text-slate-900">Technologies detected</p>
          {recon.technologies.length === 0 ? (
            <p className="text-sm text-slate-500">Nothing recognisable: the site does not advertise what it runs on.</p>
          ) : (
            <ul className="flex flex-wrap gap-1.5">
              {recon.technologies.map((name) => (
                <li key={name} className="rounded border border-slate-300 bg-canvas px-2 py-0.5 font-mono text-xs text-slate-800">{name}</li>
              ))}
            </ul>
          )}
        </div>

        <div>
          <p className="mb-2 text-sm font-medium text-slate-900">Forms (where the site accepts input) <span className="font-mono text-xs text-slate-500">({recon.forms.length})</span></p>
          {recon.forms.length === 0 ? (
            <p className="text-sm text-slate-500">No forms in the page source (single-page apps build theirs with JavaScript; Functional Assurance tests those).</p>
          ) : (
            <div className="overflow-x-auto rounded-md border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-sm">
                <thead className="bg-slate-100/50 text-left text-xs font-medium text-slate-500">
                  <tr><th scope="col" className="px-3 py-2">Page</th><th scope="col" className="px-3 py-2">Method</th><th scope="col" className="px-3 py-2">Sends to</th><th scope="col" className="px-3 py-2">Fields</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {recon.forms.map((form, index) => (
                    <tr key={`${form.page}-${index}`} className="align-top">
                      <td className="max-w-[14rem] break-all px-3 py-2 font-mono text-xs text-slate-600">{form.page}</td>
                      <td className="px-3 py-2"><span className={`rounded px-1.5 py-0.5 font-mono text-xs uppercase ${form.method === "post" ? "bg-threat-500/10 text-red-600" : "bg-slate-100 text-slate-600"}`}>{form.method}</span></td>
                      <td className="max-w-[14rem] break-all px-3 py-2 font-mono text-xs text-slate-600">{form.action}</td>
                      <td className="px-3 py-2 font-mono text-xs text-slate-700">{form.fields.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div>
          <p className="mb-2 text-sm font-medium text-slate-900">URL parameters <span className="font-mono text-xs text-slate-500">({recon.parameters.length})</span></p>
          {recon.parameters.length === 0 ? (
            <p className="text-sm text-slate-500">No addresses with parameters were found.</p>
          ) : (
            <ul className="max-h-56 space-y-1.5 overflow-y-auto">
              {recon.parameters.map((item) => (
                <li key={item.url} className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs">
                  <span className="break-all font-mono text-slate-600">{item.url}</span>
                  {item.parameters.map((name) => <span key={name} className="rounded bg-amber-500/10 px-1.5 py-0.5 font-mono text-amber-700 ring-1 ring-inset ring-amber-500/30">{name}</span>)}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="grid gap-6 border-t border-slate-200 pt-5 md:grid-cols-2">
          <ReconList title="Pages slower than 3 seconds" items={recon.slow_pages} empty="Every page answered within 3 seconds." />
          <ReconList title="Pages without a meta description" items={recon.missing_descriptions} empty="Every page has a description." />
          <ReconList title="Redirect chains longer than 3 steps" items={recon.long_redirect_chains} empty="No long redirect chains." />
          <div>
            <p className="mb-1.5 text-sm font-medium text-slate-900">Duplicate page titles <span className="font-mono text-xs text-slate-500">({duplicates.length})</span></p>
            {duplicates.length === 0 ? (
              <p className="text-sm text-emerald-600">Every page has its own title.</p>
            ) : (
              <ul className="max-h-48 space-y-2 overflow-y-auto text-xs">
                {duplicates.map(([title, urls]) => (
                  <li key={title}><span className="font-medium text-slate-800">"{title}"</span> <span className="text-slate-500">on {urls.length} pages</span></li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </Card>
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
        subtitle={target.data ? `${target.data.name}: ${target.data.base_url}` : SCAN_TYPE_HINTS[data.type]}
        action={active && canEdit(user) ? <CancelButton scanId={data.id} onDone={scan.reload} /> : undefined}
      />
      {scan.error && <div className="mb-4"><ErrorBox message={scan.error.message} onRetry={scan.reload} /></div>}

      <div className="space-y-6">
        <Card>
          <div className="mb-3 flex flex-wrap items-center gap-4">
            <StatusBadge status={data.status} />
            <div className="min-w-[12rem] flex-1"><ProgressBar value={data.progress_pct} status={data.status} /></div>
          </div>
          {active && (
            <p className="mb-4 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm" aria-live="polite">
              <span className="text-slate-900">{data.current_step ?? (data.status === "queued" ? "Waiting for a free worker" : "Working…")}</span>
              {estimateRemaining(data.started_at, data.progress_pct) && (
                <span className="font-mono text-xs text-slate-500">{estimateRemaining(data.started_at, data.progress_pct)}</span>
              )}
            </p>
          )}
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <Fact label="Queued" value={formatDateTime(data.queued_at)} />
            <Fact label="Started" value={formatDateTime(data.started_at)} />
            <Fact label="Finished" value={formatDateTime(data.finished_at)} />
            <Fact label="Duration" value={formatDuration(data.started_at, data.finished_at)} />
          </dl>
          {data.error_message && <div className="mt-4"><ErrorBox message={data.error_message} /></div>}
          <div className="mt-5"><LiveLog steps={data.activity ?? []} running={active} /></div>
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

        {data.type === "crawl" && data.recon && <ReconCard recon={data.recon} />}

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
