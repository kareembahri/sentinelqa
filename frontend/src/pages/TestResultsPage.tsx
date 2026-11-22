import { useState } from "react";

import type { TestOutcome, TestResult } from "../api/types";
import { useApi } from "../api/useApi";
import { DetailList } from "../components/Details";
import { EmptyState, ErrorBox, OutcomeBadge, PageHeader, selectClass, Spinner } from "../components/ui";
import { scanOptionLabel } from "../lib/format";
import { useScanPicker } from "../lib/useScanPicker";

const OUTCOMES: TestOutcome[] = ["failed", "error", "passed", "skipped"];

function ResultRow({ scanId, result }: { scanId: string; result: TestResult }) {
  const problem = result.outcome === "failed" || result.outcome === "error";
  const [open, setOpen] = useState(problem);
  const screenshot = `/api/scans/${scanId}/tests/${result.id}/screenshot`;
  const video = `/api/scans/${scanId}/tests/${result.id}/video`;
  const hasDetails = Boolean(result.failure_message || result.has_screenshot || result.has_video || Object.keys(result.diagnostics).length);

  return (
    <li className="py-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-slate-900">{result.description}</p>
          <p className="truncate font-mono text-xs text-slate-500" title={result.key}>{result.module} / {result.kind} / {result.key}</p>
        </div>
        <div className="flex items-center gap-3">
          {result.duration_ms !== null && <span className="text-xs tabular-nums text-slate-500">{(result.duration_ms / 1000).toFixed(1)} s</span>}
          <OutcomeBadge outcome={result.outcome} />
          {hasDetails && (
            <button type="button" onClick={() => setOpen((value) => !value)} aria-expanded={open} className="text-xs font-medium text-slate-600 underline">
              {open ? "Hide details" : "Details"}
            </button>
          )}
        </div>
      </div>
      {open && hasDetails && (
        <div className="mt-3 space-y-3 rounded-md border border-slate-200 bg-canvas p-3">
          {result.failure_message && (
            <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-words rounded bg-ink-950 p-3 font-mono text-xs text-ink-100 ring-1 ring-inset ring-ink-800">{result.failure_message}</pre>
          )}
          {result.has_screenshot && (
            <a href={screenshot} target="_blank" rel="noreferrer" className="block">
              <img src={screenshot} alt={`Screenshot when "${result.description}" failed`} loading="lazy" className="max-h-96 rounded border border-slate-300" />
              <span className="mt-1 block text-xs text-slate-500">Open full size</span>
            </a>
          )}
          {result.has_video && (
            <div>
              <p className="mb-1 text-xs font-medium text-slate-500">What the browser did</p>
              <video src={video} controls preload="metadata" className="max-h-96 w-full max-w-2xl rounded border border-slate-300 bg-ink-950">
                <track kind="captions" />
              </video>
            </div>
          )}
          {Object.keys(result.diagnostics).length > 0 && <DetailList data={result.diagnostics} />}
        </div>
      )}
    </li>
  );
}

export function TestResultsPage() {
  const { params, setParam, scans, scanId, ready, targetNames } = useScanPicker("qa");
  const outcome = params.get("outcome") ?? "";
  const path = ready && scanId ? `/scans/${scanId}/tests?limit=1000${outcome ? `&outcome=${outcome}` : ""}` : null;
  const results = useApi<TestResult[]>(path);
  const counts = OUTCOMES.map((value) => [value, (results.data ?? []).filter((r) => r.outcome === value).length] as const);

  return (
    <>
      <PageHeader title="Test results" subtitle="Browser tests (Playwright) from a QA scan. Failed tests include a screenshot of what the browser saw." />

      <div className="mb-4 flex flex-col gap-3 rounded-card border border-slate-200 bg-panel p-4 sm:p-5 sm:flex-row sm:items-end">
        <div className="flex-1">
          <label htmlFor="qa-scan" className="mb-1 block text-xs font-medium text-slate-600">QA scan</label>
          <select id="qa-scan" value={scanId ?? ""} onChange={(e) => setParam("scan", e.target.value)} className={`${selectClass} sm:w-full`} disabled={!scans.data?.length}>
            {(scans.data ?? []).map((scan) => (
              <option key={scan.id} value={scan.id}>{scanOptionLabel(scan, targetNames.get(scan.target_id))}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="qa-outcome" className="mb-1 block text-xs font-medium text-slate-600">Result</label>
          <select id="qa-outcome" value={outcome} onChange={(e) => setParam("outcome", e.target.value)} className={selectClass}>
            <option value="">All</option>
            {OUTCOMES.map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}
          </select>
        </div>
      </div>

      {scans.error && <ErrorBox message={scans.error.message} onRetry={scans.reload} />}
      {scans.data?.length === 0 && <EmptyState title="No QA scans yet">Start a "Functional Assurance" scan from the Scans page.</EmptyState>}
      {path && results.loading && !results.data && <Spinner label="Loading test results" />}
      {results.error && <ErrorBox message={results.error.message} onRetry={results.reload} />}
      {results.data && results.data.length === 0 && <EmptyState title={outcome ? "No tests with this result." : "This scan has no test results."} />}
      {results.data && results.data.length > 0 && scanId && (
        <div className="rounded-card border border-slate-200 bg-panel px-4">
          {!outcome && (
            <p className="border-b border-slate-100 py-3 text-sm text-slate-600">
              {counts.filter(([, count]) => count > 0).map(([value, count]) => `${count} ${value}`).join(" · ")}
            </p>
          )}
          <ul className="divide-y divide-slate-100">
            {results.data.map((result) => <ResultRow key={result.id} scanId={scanId} result={result} />)}
          </ul>
        </div>
      )}
    </>
  );
}
