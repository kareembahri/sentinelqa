import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import {
  ACTIVE_STATUSES, SEVERITIES, type ActivityEvent, type ActivityKind, type Finding, type Overview, type Severity, type TargetScore,
} from "../api/types";
import { useApi } from "../api/useApi";
import {
  Card, EmptyState, ErrorBox, FindingStatusBadge, GradeBadge, PageHeader, ProgressBar, SEVERITY_COLORS, SeverityBadge, Spinner, StatusBadge,
} from "../components/ui";
import { formatDateTime, percent, SCAN_TYPE_LABELS, timeAgo } from "../lib/format";
import { useTheme } from "../lib/theme";

type Level = "critical" | "high" | "elevated" | "guarded" | "low" | "unassessed";

const LEVELS: Record<Level, { label: string; color: string; text: string; summary: string }> = {
  critical: { label: "Critical", color: "#e11d48", text: "text-red-600", summary: "Critical weaknesses are open. Fix them before anything else." },
  high: { label: "High", color: "#ef4444", text: "text-red-600", summary: "Serious weaknesses are open and could be exploited." },
  elevated: { label: "Elevated", color: "#f59e0b", text: "text-amber-600", summary: "Medium-risk weaknesses are open." },
  guarded: { label: "Guarded", color: "#38bdf8", text: "text-sky-600", summary: "Only low-risk weaknesses are open." },
  low: { label: "Low", color: "#10b981", text: "text-emerald-600", summary: "No open weaknesses in the latest assessments." },
  unassessed: { label: "Not assessed", color: "#64748b", text: "text-slate-500", summary: "Run a Vulnerability Assessment to measure the threat level." },
};

function threatLevel(overview: Overview): Level {
  const s = overview.findings.by_severity;
  if (overview.findings.scans_counted === 0) return "unassessed";
  if (s.critical > 0) return "critical";
  if (s.high > 0) return "high";
  if (s.medium > 0) return "elevated";
  if (s.low > 0) return "guarded";
  return "low";
}

function gradeFor(score: number): string {
  return score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
}

function Stat({ label, value, hint, tone = "slate" }: { label: string; value: string | number; hint?: string; tone?: "slate" | "red" | "emerald" }) {
  const bar = tone === "red" ? "bg-threat-500" : tone === "emerald" ? "bg-emerald-500" : "bg-slate-300";
  return (
    <div className="relative border-l border-slate-200 py-1 pl-4">
      <span className={`absolute -left-px top-1 h-5 w-[2px] ${bar}`} aria-hidden />
      <p className="text-[13px] text-slate-500">{label}</p>
      <p className="mt-1 font-mono text-[1.75rem] font-medium tabular-nums leading-none tracking-tight text-slate-900 sm:text-[2.125rem]">{value}</p>
      {hint && <p className="mt-1.5 text-xs leading-snug text-slate-500">{hint}</p>}
    </div>
  );
}

/**
 * The signature panel: a radar whose outer ring fills to the average security score, coloured by the
 * threat level, with one blinking dot per open problem (up to 24).
 */
function ThreatRadar({ score, grade, blips, color, label }: { score: number | null; grade: string | null; blips: string[]; color: string; label: string }) {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const frame = window.requestAnimationFrame(() => setShown(true));
    return () => window.cancelAnimationFrame(frame);
  }, []);
  const radius = 112;
  const full = 2 * Math.PI * radius;
  const offset = score == null ? full : full * (1 - score / 100);
  return (
    <div role="img" aria-label={label} className="relative mx-auto aspect-square w-[14rem] shrink-0 sm:w-[16.5rem]">
      <svg viewBox="0 0 240 240" className="absolute inset-0 h-full w-full">
        <defs>
          <linearGradient id="threat-sweep" x1="120" y1="8" x2="200" y2="70" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor={color} stopOpacity="0" />
            <stop offset="1" stopColor={color} stopOpacity="0.35" />
          </linearGradient>
          <radialGradient id="threat-core">
            <stop offset="0" stopColor={color} stopOpacity="0.2" />
            <stop offset="1" stopColor={color} stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="120" cy="120" r="100" fill="url(#threat-core)" />
        <g fill="none" className="stroke-slate-300" strokeOpacity="0.8">
          <circle cx="120" cy="120" r="100" />
          <circle cx="120" cy="120" r="72" strokeDasharray="2 4" />
          <circle cx="120" cy="120" r="44" strokeDasharray="2 4" />
          <path d="M120 16v208M16 120h208" strokeOpacity="0.5" />
          {Array.from({ length: 36 }, (_, i) => {
            const angle = (i * Math.PI) / 18;
            const inner = i % 3 === 0 ? 92 : 96;
            return <line key={i} x1={120 + Math.cos(angle) * inner} y1={120 + Math.sin(angle) * inner} x2={120 + Math.cos(angle) * 100} y2={120 + Math.sin(angle) * 100} />;
          })}
        </g>
        <g className="animate-radar-spin motion-reduce:hidden" style={{ transformOrigin: "120px 120px" }}>
          <path d="M120 120 L120 20 A100 100 0 0 1 190.7 49.3 Z" fill="url(#threat-sweep)" />
          <line x1="120" y1="120" x2="190.7" y2="49.3" stroke={color} strokeOpacity="0.7" strokeWidth="1" />
        </g>
        {blips.map((fill, index) => {
          // Spread the dots with the golden angle so they never stack, the same every time.
          const angle = index * 2.39996;
          const distance = 26 + ((index * 37) % 66);
          return (
            <circle key={index} cx={120 + Math.cos(angle) * distance} cy={120 + Math.sin(angle) * distance} r="3.2" fill={fill}
              className="animate-blip" style={{ animationDelay: `${(index * 0.37) % 3}s`, filter: `drop-shadow(0 0 4px ${fill})` }} />
          );
        })}
        <circle cx="120" cy="120" r={radius} fill="none" className="stroke-slate-200" strokeWidth="5" />
        <circle
          cx="120" cy="120" r={radius} fill="none" stroke={color} strokeWidth="5" strokeLinecap="butt"
          strokeDasharray={full} strokeDashoffset={shown ? offset : full} transform="rotate(-90 120 120)"
          style={{ transition: "stroke-dashoffset 1.4s cubic-bezier(0.65, 0, 0.35, 1)", filter: `drop-shadow(0 0 6px ${color}88)` }}
        />
      </svg>
      <div className="absolute inset-0 grid place-items-center" aria-hidden>
        <div className="grid h-[5.25rem] w-[5.25rem] place-items-center rounded-full border border-slate-200 bg-panel text-center">
          {grade && score != null ? (
            <div>
              <p className="font-mono text-[2.5rem] font-semibold leading-none" style={{ color }}>{grade}</p>
              <p className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500">{score}/100</p>
            </div>
          ) : (
            <p className="px-3 text-[11px] font-medium leading-tight text-slate-500">Not graded yet</p>
          )}
        </div>
      </div>
    </div>
  );
}

const HEAT_LEVELS: Severity[] = ["critical", "high", "medium", "low"];

/** Each website against each severity: the more open problems, the hotter the cell. */
function SeverityHeatmap({ data, error, loading }: { data: TargetScore[] | undefined; error: Error | undefined; loading: boolean }) {
  return (
    <Card title="Threat map by website">
      {loading && !data && <Spinner label="Loading the threat map" rows={2} />}
      {error && !data && <ErrorBox message={error.message} />}
      {data && data.length === 0 && <EmptyState title="No websites yet">Add a target to see its threat map here.</EmptyState>}
      {data && data.length > 0 && (
        <div className="-mx-1 overflow-x-auto px-1">
          <table className="w-full min-w-[24rem] border-separate border-spacing-1 text-sm">
            <thead>
              <tr className="text-left text-xs font-medium text-slate-500">
                <th scope="col" className="pb-1 font-medium">Website</th>
                {HEAT_LEVELS.map((level) => <th key={level} scope="col" className="w-16 pb-1 text-center font-medium capitalize">{level}</th>)}
              </tr>
            </thead>
            <tbody>
              {data.map((item) => (
                <tr key={item.target_id}>
                  <th scope="row" className="pr-2 text-left font-normal">
                    <span className="flex min-w-0 items-center gap-2.5">
                      <GradeBadge grade={item.grade} score={item.score} size="sm" />
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-slate-900">{item.target_name}</span>
                        <span className="block text-xs text-slate-500">{item.grade ? `scanned ${timeAgo(item.scanned_at)}` : "No assessment yet"}</span>
                      </span>
                    </span>
                  </th>
                  {HEAT_LEVELS.map((level) => {
                    const count = item.open_by_severity[level] ?? 0;
                    const strength = count === 0 ? 0 : Math.min(0.18 + count * 0.08, 0.85);
                    return (
                      <td key={level} className="h-11 rounded text-center font-mono text-sm tabular-nums"
                        style={{
                          backgroundColor: count ? `${SEVERITY_COLORS[level]}${Math.round(strength * 255).toString(16).padStart(2, "0")}` : undefined,
                          color: count ? (strength > 0.5 ? "#fff" : undefined) : undefined,
                        }}
                        title={`${count} open ${level} finding${count === 1 ? "" : "s"} on ${item.target_name}`}
                      >
                        {count > 0 ? (
                          item.scan_id ? <Link to={`/findings?scan=${item.scan_id}&severity=${level}`} className="block py-2.5 hover:underline">{count}</Link> : count
                        ) : (
                          <span className="block h-full w-full rounded bg-slate-100/60" aria-label="none" />
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mt-3 text-xs text-slate-500">
        Grade: starts at 100 and loses points for each open problem; suspected ones count half. A 90+, B 80+, C 70+, D 60+, F below.
      </p>
    </Card>
  );
}

/** The most serious findings right now, refreshed every 15 seconds. */
function FindingsFeed() {
  const { data, error, loading } = useApi<Finding[]>("/findings?limit=6", () => 15000);
  return (
    <Card title="Live findings feed" action={<Link to="/findings" className="text-sm font-medium text-sky-600 underline-offset-4 hover:underline">All findings</Link>}>
      {loading && !data && <Spinner label="Loading findings" rows={2} />}
      {error && !data && <ErrorBox message={error.message} />}
      {data && data.length === 0 && <EmptyState title="Nothing detected yet">Findings appear here as soon as an assessment reports them.</EmptyState>}
      {data && data.length > 0 && (
        <ul className="divide-y divide-slate-200">
          {data.map((finding) => (
            <li key={finding.id} className="relative py-2.5 first:pt-0 last:pb-0">
              <Link to={`/findings/${finding.id}`} className="group grid grid-cols-[5.5rem_1fr] items-start gap-3">
                <SeverityBadge severity={finding.severity} />
                <span className="min-w-0">
                  <span className="block truncate text-sm font-medium text-slate-900 group-hover:underline">{finding.title}</span>
                  <span className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500">
                    <FindingStatusBadge status={finding.status} />
                    {finding.cwe && <span className="font-mono">{finding.cwe}</span>}
                    {finding.url && <span className="max-w-[16rem] truncate font-mono">{finding.url.replace(/^https?:\/\//, "")}</span>}
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

const ACTIVITY_DOTS: Record<ActivityKind, string> = {
  scan_queued: "bg-slate-400",
  scan_running: "bg-sky-500 animate-pulse",
  scan_completed: "bg-emerald-500",
  scan_failed: "bg-threat-500",
  scan_cancelled: "bg-amber-500",
  finding_confirmed: "bg-threat-500",
  finding_false_positive: "bg-slate-400",
};

/** What is happening right now, refreshed every 15 seconds. */
function LiveActivity() {
  const { data, error, loading } = useApi<ActivityEvent[]>("/stats/activity?limit=8", () => 15000);
  return (
    <Card
      title="Live activity"
      action={
        <span className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-500">
          <span className="relative flex h-2 w-2" aria-hidden>
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-threat-500 opacity-60 motion-reduce:hidden" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-threat-500" />
          </span>
          Live
        </span>
      }
    >
      {loading && !data && <Spinner label="Loading recent activity" rows={2} />}
      {error && !data && <ErrorBox message={error.message} />}
      {data && data.length === 0 && <EmptyState title="Nothing has happened yet">Start a scan and it will appear here.</EmptyState>}
      {data && data.length > 0 && (
        <ol className="relative space-y-3.5 before:absolute before:inset-y-1 before:left-[4px] before:w-px before:bg-slate-200">
          {data.map((event) => (
            <li key={`${event.kind}-${event.link}-${event.at}`} className="relative flex items-start gap-3 pl-5">
              <span className={`absolute left-0 top-1.5 h-[9px] w-[9px] rounded-sm ring-4 ring-panel ${ACTIVITY_DOTS[event.kind]}`} aria-hidden />
              <div className="min-w-0 flex-1">
                <Link to={event.link} className="block truncate text-sm text-slate-800 hover:underline">{event.text}</Link>
                <p className="font-mono text-[11px] text-slate-500"><time dateTime={event.at} title={formatDateTime(event.at)}>{timeAgo(event.at)}</time></p>
              </div>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}

const TEST_COLORS = { passed: "#10b981", failed: "#ef4444", error: "#8b5cf6", skipped: "#64748b" };

export function OverviewPage() {
  const dark = useTheme().theme === "dark";
  const scores = useApi<TargetScore[]>("/stats/scores");
  const chart = {
    grid: dark ? "#1e293b" : "#e2e8f0",
    cursor: dark ? "#0f172a" : "#f1f5f9",
    tick: dark ? "#94a3b8" : "#475569",
    tooltip: {
      backgroundColor: dark ? "#0a0e18" : "#ffffff", borderColor: dark ? "#1e293b" : "#e2e8f0", color: dark ? "#e2e8f0" : "#0f172a",
      borderRadius: 6, boxShadow: "0 8px 24px -12px rgba(0, 0, 0, 0.6)", fontSize: 13,
    },
    tooltipText: { color: dark ? "#e2e8f0" : "#0f172a" },
    surface: dark ? "#0a0e18" : "#ffffff", // lines between pie slices blend into the panel
  };
  // Refresh every 5 s while a scan is queued or running, so the numbers follow it.
  const { data, error, loading, reload } = useApi<Overview>("/stats/overview", (overview) =>
    overview.recent_scans.some((scan) => ACTIVE_STATUSES.includes(scan.status)) ? 5000 : null,
  );

  if (loading && !data) return <Spinner label="Loading the overview" />;
  if (error && !data) return <ErrorBox message={error.message} onRetry={reload} />;
  if (!data) return null;

  const severityData = SEVERITIES.map((level) => ({ name: level, count: data.findings.by_severity[level] }));
  const testData = (["passed", "failed", "error", "skipped"] as const)
    .map((outcome) => ({ name: outcome, value: data.tests[outcome] }))
    .filter((item) => item.value > 0);

  const graded = (scores.data ?? []).filter((item) => item.score != null);
  const average = graded.length ? Math.round(graded.reduce((sum, item) => sum + (item.score ?? 0), 0) / graded.length) : null;
  const grade = average == null ? null : gradeFor(average);
  const level = LEVELS[threatLevel(data)];
  const blips = SEVERITIES.filter((s) => s !== "info")
    .flatMap((s) => Array.from({ length: data.findings.by_severity[s] }, () => SEVERITY_COLORS[s]))
    .slice(0, 24);
  const active = data.scans.by_status.running + data.scans.by_status.queued;
  const radarLabel = `Threat level ${level.label}${grade && average != null ? `; overall security grade ${grade}, average score ${average} out of 100` : ""}`;

  return (
    <>
      <PageHeader title="Overview" subtitle="Findings and tests are counted from the latest completed scan of each target." />
      {error && <div className="mb-4"><ErrorBox message={error.message} onRetry={reload} /></div>}

      <section
        aria-label="Threat level"
        className="relative mb-5 overflow-hidden rounded-hero border bg-panel p-5 sm:p-6"
        style={{ borderColor: `${level.color}66`, boxShadow: `0 0 0 1px ${level.color}1f, 0 0 60px -30px ${level.color}` }}
      >
        <span className="pointer-events-none absolute inset-x-0 top-0 h-[2px]" style={{ background: `linear-gradient(90deg, transparent, ${level.color}, transparent)` }} aria-hidden />
        <div className="grid items-center gap-6 lg:grid-cols-[auto_1fr] lg:gap-10">
          <ThreatRadar score={average} grade={grade} blips={blips} color={level.color} label={radarLabel} />
          <div className="min-w-0">
            <p className="text-sm font-medium text-slate-500">Threat level</p>
            <p className={`mt-0.5 text-[2.5rem] font-semibold leading-none tracking-[-0.03em] sm:text-[3.25rem] ${level.text}`}>{level.label}</p>
            <p className="mt-3 max-w-xl text-[0.9375rem] leading-relaxed text-slate-600">{level.summary}</p>
            <div className="mt-4 flex flex-wrap gap-2" aria-label="Open findings by severity">
              {HEAT_LEVELS.map((s) => (
                <span key={s} className="inline-flex items-center gap-2 rounded border border-slate-200 bg-canvas px-2.5 py-1 text-xs">
                  <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: SEVERITY_COLORS[s] }} aria-hidden />
                  <span className="capitalize text-slate-600">{s}</span>
                  <span className="font-mono font-medium tabular-nums text-slate-900">{data.findings.by_severity[s]}</span>
                </span>
              ))}
              {active > 0 && (
                <span className="inline-flex items-center gap-2 rounded border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-600">
                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden />
                  Scanning now
                </span>
              )}
            </div>
            <div className="mt-6 grid grid-cols-2 gap-x-4 gap-y-5 xl:grid-cols-4">
              <Stat label="Targets" value={data.targets} />
              <Stat label="Scans" value={data.scans.total} hint={`${active} active`} />
              <Stat label="Open findings" value={data.findings.open} hint={`${data.findings.by_status.confirmed} confirmed, ${data.findings.by_status.suspected} suspected`} tone={data.findings.open ? "red" : "slate"} />
              <Stat label="Test pass rate" value={percent(data.tests.pass_rate)} hint={data.tests.total ? `${data.tests.passed} of ${data.tests.total - data.tests.skipped} tests passed` : "No test runs yet"} tone={data.tests.total ? "emerald" : "slate"} />
            </div>
          </div>
        </div>
      </section>

      <div className="mb-5 grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        <SeverityHeatmap data={scores.data} error={scores.error} loading={scores.loading} />
        <LiveActivity />
      </div>

      <div className="mb-5 grid gap-5 lg:grid-cols-2">
        <FindingsFeed />
        <Card title="Findings by severity">
          {data.findings.total === 0 ? (
            <EmptyState title="No findings yet">Run a Vulnerability Assessment to see results here.</EmptyState>
          ) : (
            <div className="h-60" aria-label="Findings by severity chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 4" vertical={false} stroke={chart.grid} />
                  <XAxis dataKey="name" tick={{ fontSize: 12, fill: chart.tick }} tickFormatter={(v: string) => v[0].toUpperCase() + v.slice(1)} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: chart.tick }} />
                  <Tooltip cursor={{ fill: chart.cursor }} contentStyle={chart.tooltip} itemStyle={chart.tooltipText} labelStyle={chart.tooltipText} />
                  <Bar dataKey="count" name="Findings" radius={[3, 3, 0, 0]} maxBarSize={48} animationDuration={700}>
                    {severityData.map((item) => <Cell key={item.name} fill={SEVERITY_COLORS[item.name]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
          <p className="mt-2 text-xs text-slate-500">False positives are not counted.</p>
        </Card>
      </div>

      <div className="mb-5 grid gap-5 lg:grid-cols-[1fr_1.4fr]">
        <Card title="Browser test results">
          {testData.length === 0 ? (
            <EmptyState title="No test runs yet">Start a "Functional Assurance" scan to see results here.</EmptyState>
          ) : (
            <div className="flex flex-col items-center gap-4 sm:flex-row">
              <div className="h-52 w-full sm:w-1/2" aria-label="Test results chart">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={testData} dataKey="value" nameKey="name" innerRadius="64%" outerRadius="88%" paddingAngle={2} cornerRadius={2} stroke={chart.surface} animationDuration={800}>
                      {testData.map((item) => <Cell key={item.name} fill={TEST_COLORS[item.name]} />)}
                    </Pie>
                    <Tooltip contentStyle={chart.tooltip} itemStyle={chart.tooltipText} labelStyle={chart.tooltipText} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <ul className="space-y-2 text-sm">
                {testData.map((item) => (
                  <li key={item.name} className="flex items-center gap-2 capitalize">
                    <span className="h-3 w-3 rounded-sm" style={{ backgroundColor: TEST_COLORS[item.name] }} aria-hidden />
                    {item.name}: <span className="font-mono font-semibold tabular-nums">{item.value}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>

        <Card title="Recent scans" action={<Link to="/scans" className="text-sm font-medium text-sky-600 underline-offset-4 hover:underline">All scans</Link>}>
          {data.recent_scans.length === 0 ? (
            <EmptyState title="No scans yet">Add a target, then start your first scan.</EmptyState>
          ) : (
            <ul className="divide-y divide-slate-200">
              {data.recent_scans.map((scan) => (
                <li key={scan.id}>
                  <Link to={`/scans/${scan.id}`} className="-mx-2 grid grid-cols-1 gap-2 rounded px-2 py-2.5 transition-colors hover:bg-slate-100/70 sm:grid-cols-[1fr_auto_9rem] sm:items-center">
                    <span className="text-sm">
                      <span className="font-medium text-slate-900">{SCAN_TYPE_LABELS[scan.type]}</span>
                      <span className="block font-mono text-[11px] text-slate-500">{formatDateTime(scan.queued_at)}</span>
                    </span>
                    <StatusBadge status={scan.status} />
                    <ProgressBar value={scan.progress_pct} status={scan.status} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <p className="text-sm"><Link to="/findings" className="font-medium text-sky-600 underline-offset-4 hover:underline">Review findings</Link></p>
    </>
  );
}
