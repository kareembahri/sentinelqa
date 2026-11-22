import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { FINDING_STATUSES, SEVERITIES, type Finding, type Severity } from "../api/types";
import { useApi } from "../api/useApi";
import {
  EmptyState,
  ErrorBox,
  FINDING_STATUS_LABELS,
  FindingStatusBadge,
  inputClass,
  PageHeader,
  secondaryButtonClass,
  selectClass,
  SeverityBadge,
  Spinner,
} from "../components/ui";
import { scanOptionLabel } from "../lib/format";
import { useScanPicker } from "../lib/useScanPicker";

const LIMIT = 500;

/** "A03:2021-Injection" becomes "A03 Injection". */
function owaspShort(category: string): string {
  const match = category.match(/^(A\d{2}):\d{4}-(.+)$/);
  return match ? `${match[1]} ${match[2]}` : category;
}

/** Critical and high findings carry a red edge that breathes slowly, so they stand out in a long list. */
function ThreatEdge({ severity }: { severity: Severity }) {
  if (severity !== "critical" && severity !== "high") return null;
  return (
    <span
      className={`absolute inset-y-0 left-0 w-1 bg-threat-500 motion-safe:animate-threat-pulse ${severity === "critical" ? "shadow-threat" : ""}`}
      aria-hidden
    />
  );
}

export function FindingsPage() {
  const { params, setParam, scans, scanId, ready, targetNames } = useScanPicker("security");
  const severity = params.get("severity") ?? "";
  const status = params.get("status") ?? "";
  const source = params.get("source") ?? "";
  const q = params.get("q") ?? "";
  const [search, setSearch] = useState(q);

  const query = new URLSearchParams({ limit: String(LIMIT) });
  if (scanId && scanId !== "all") query.set("scan_id", scanId);
  if (severity) query.set("severity", severity);
  if (status) query.set("status", status);
  if (source) query.set("source", source);
  if (q) query.set("q", q);
  const findings = useApi<Finding[]>(ready ? `/findings?${query.toString()}` : null);

  const onSearch = (event: FormEvent) => {
    event.preventDefault();
    setParam("q", search.trim());
  };
  const filtered = Boolean(severity || status || source || q);

  return (
    <>
      <PageHeader title="Findings" subtitle="Security problems found by SentinelQA's checks and OWASP ZAP. Open one to see the evidence and record your verdict." />

      <div className="mb-4 grid gap-3 rounded-card border border-slate-200 bg-panel p-4 sm:p-5 md:grid-cols-2 xl:grid-cols-5">
        <div className="xl:col-span-2">
          <label htmlFor="finding-scan" className="mb-1 block text-xs font-medium text-slate-600">Assessment</label>
          <select id="finding-scan" value={scanId ?? "all"} onChange={(e) => setParam("scan", e.target.value)} className={`${selectClass} sm:w-full`}>
            <option value="all">All assessments</option>
            {(scans.data ?? []).map((scan) => (
              <option key={scan.id} value={scan.id}>{scanOptionLabel(scan, targetNames.get(scan.target_id))}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="finding-severity" className="mb-1 block text-xs font-medium text-slate-600">Severity</label>
          <select id="finding-severity" value={severity} onChange={(e) => setParam("severity", e.target.value)} className={`${selectClass} sm:w-full`}>
            <option value="">All</option>
            {SEVERITIES.map((level) => <option key={level} value={level}>{level[0].toUpperCase() + level.slice(1)}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="finding-status" className="mb-1 block text-xs font-medium text-slate-600">Status</label>
          <select id="finding-status" value={status} onChange={(e) => setParam("status", e.target.value)} className={`${selectClass} sm:w-full`}>
            <option value="">All</option>
            {FINDING_STATUSES.map((state) => <option key={state} value={state}>{FINDING_STATUS_LABELS[state]}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="finding-source" className="mb-1 block text-xs font-medium text-slate-600">Found by</label>
          <select id="finding-source" value={source} onChange={(e) => setParam("source", e.target.value)} className={`${selectClass} sm:w-full`}>
            <option value="">All</option>
            <option value="sentinelqa">SentinelQA checks</option>
            <option value="zap">OWASP ZAP</option>
          </select>
        </div>
        <form onSubmit={onSearch} className="flex gap-2 md:col-span-2 xl:col-span-5">
          <label htmlFor="finding-search" className="sr-only">Search findings</label>
          <input id="finding-search" type="search" maxLength={100} value={search} onChange={(e) => setSearch(e.target.value)}
            placeholder="Search title, URL or CWE (for example: SQL, /ftp, CWE-89)" className={inputClass} />
          <button type="submit" className={secondaryButtonClass}>Search</button>
        </form>
      </div>

      {scans.error && <div className="mb-4"><ErrorBox message={scans.error.message} onRetry={scans.reload} /></div>}
      {(!ready || (findings.loading && !findings.data)) && <Spinner label="Loading findings" />}
      {findings.error && <ErrorBox message={findings.error.message} onRetry={findings.reload} />}
      {findings.data && findings.data.length === 0 && (
        <EmptyState title={filtered ? "No findings match these filters." : "No findings for this scan."}>
          {scans.data?.length === 0 && "Run a security scan from the Scans page first."}
        </EmptyState>
      )}
      {findings.data && findings.data.length > 0 && (
        <>
          <p className="mb-2 text-sm text-slate-500">
            {findings.data.length} finding{findings.data.length === 1 ? "" : "s"}, most severe first
            {findings.data.length === LIMIT && ` (showing the first ${LIMIT}; narrow the filters to see the rest)`}
          </p>
          <ul className="space-y-3 md:hidden" aria-label="Findings">
            {findings.data.map((finding) => (
              <li key={finding.id}>
                <Link to={`/findings/${finding.id}`} className="relative block overflow-hidden rounded-card border border-slate-200 bg-panel p-4 pl-5 transition duration-150 hover:border-slate-400 active:scale-[0.99]">
                  <ThreatEdge severity={finding.severity} />
                  <div className="mb-1 flex items-center justify-between gap-3">
                    <SeverityBadge severity={finding.severity} />
                    <FindingStatusBadge status={finding.status} />
                  </div>
                  <p className="font-medium text-slate-900">{finding.title}</p>
                  {finding.url && <p className="truncate font-mono text-xs text-slate-500">{finding.url}</p>}
                  <p className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-500">
                    <span>{finding.source === "zap" ? "OWASP ZAP" : "SentinelQA"}</span>
                    {finding.cwe && <span className="font-mono">{finding.cwe}</span>}
                    {finding.owasp_category && <span>{owaspShort(finding.owasp_category)}</span>}
                  </p>
                </Link>
              </li>
            ))}
          </ul>
          <div className="hidden overflow-x-auto rounded-card border border-slate-200 bg-panel md:block">
            <table className="min-w-full divide-y divide-slate-200 text-sm">
              <thead className="bg-slate-100/50 text-left text-xs font-medium text-slate-500">
                <tr>
                  <th scope="col" className="px-4 py-3">Severity</th>
                  <th scope="col" className="px-4 py-3">Finding</th>
                  <th scope="col" className="px-4 py-3">Status</th>
                  <th scope="col" className="px-4 py-3">Found by</th>
                  <th scope="col" className="px-4 py-3">CWE</th>
                  <th scope="col" className="px-4 py-3">OWASP Top 10</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {findings.data.map((finding) => (
                  <tr key={finding.id} className="transition-colors hover:bg-slate-100/60">
                    <td className="relative whitespace-nowrap py-3 pl-5 pr-4"><ThreatEdge severity={finding.severity} /><SeverityBadge severity={finding.severity} /></td>
                    <td className="max-w-md px-4 py-3">
                      <Link to={`/findings/${finding.id}`} className="font-medium text-slate-900 hover:underline">{finding.title}</Link>
                      {finding.url && <span className="block truncate font-mono text-xs text-slate-500" title={finding.url}>{finding.url}</span>}
                    </td>
                    <td className="px-4 py-3"><FindingStatusBadge status={finding.status} /></td>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-600">{finding.source === "zap" ? "OWASP ZAP" : "SentinelQA"}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-600">{finding.cwe ?? "—"}</td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600" title={finding.owasp_category ?? undefined}>{finding.owasp_category ? owaspShort(finding.owasp_category) : "—"}</td>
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
