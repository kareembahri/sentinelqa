import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { ACTIVE_STATUSES, SEVERITIES, type Overview } from "../api/types";
import { useApi } from "../api/useApi";
import { Card, EmptyState, ErrorBox, PageHeader, ProgressBar, SEVERITY_COLORS, Spinner, StatusBadge } from "../components/ui";
import { formatDateTime, percent, SCAN_TYPE_LABELS } from "../lib/format";
import { useTheme } from "../lib/theme";

function Stat({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="bg-surface px-5 py-5 sm:px-6">
      <p className="text-sm text-slate-600">{label}</p>
      <p className="mt-2 text-4xl font-semibold tabular-nums leading-none tracking-tight text-slate-900">{value}</p>
      {hint && <p className="mt-2 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

const TEST_COLORS = { passed: "#059669", failed: "#dc2626", error: "#7c3aed", skipped: "#94a3b8" };

export function OverviewPage() {
  const dark = useTheme().theme === "dark";
  const chart = {
    grid: dark ? "#334155" : "#e2e8f0",
    cursor: dark ? "#1e293b" : "#f1f5f9",
    tick: dark ? "#94a3b8" : "#475569",
    tooltip: {
      backgroundColor: dark ? "#0f172a" : "#ffffff", borderColor: dark ? "#334155" : "#e2e8f0", color: dark ? "#e2e8f0" : "#0f172a",
      borderRadius: 10, boxShadow: "0 8px 24px -12px rgba(2, 6, 23, 0.35)", fontSize: 13,
    },
    tooltipText: { color: dark ? "#e2e8f0" : "#0f172a" },
    surface: dark ? "#0f172a" : "#ffffff", // lines between pie slices blend into the card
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

  return (
    <>
      <PageHeader title="Overview" subtitle="Findings and tests are counted from the latest completed scan of each target." />
      {error && <div className="mb-4"><ErrorBox message={error.message} onRetry={reload} /></div>}

      {/* One summary panel. On load a scan line passes over it once: the dashboard's signature moment. */}
      <div className="relative mb-6 overflow-hidden rounded-2xl border border-slate-200/80 bg-surface/90 shadow-panel backdrop-blur-sm">
        <div className="grid grid-cols-2 gap-px bg-slate-200/70 lg:grid-cols-4">
          <Stat label="Targets" value={data.targets} />
          <Stat label="Scans" value={data.scans.total} hint={`${data.scans.by_status.running + data.scans.by_status.queued} active`} />
          <Stat label="Open findings" value={data.findings.open} hint={`${data.findings.by_status.confirmed} confirmed, ${data.findings.by_status.suspected} suspected`} />
          <Stat label="Test pass rate" value={percent(data.tests.pass_rate)} hint={data.tests.total ? `${data.tests.passed} of ${data.tests.total - data.tests.skipped} tests passed` : "No test runs yet"} />
        </div>
        <span className="pointer-events-none absolute z-10 inset-y-0 left-0 w-[10%] animate-sweep bg-gradient-to-r from-transparent via-accent-500/25 to-transparent" aria-hidden />
        <span className="pointer-events-none absolute z-10 inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent-500/60 to-transparent" aria-hidden />
      </div>

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <Card title="Findings by severity">
          {data.findings.total === 0 ? (
            <EmptyState title="No findings yet">Run a security scan to see results here.</EmptyState>
          ) : (
            <div className="h-64" aria-label="Findings by severity chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke={chart.grid} />
                  <XAxis dataKey="name" tick={{ fontSize: 12, fill: chart.tick }} tickFormatter={(v: string) => v[0].toUpperCase() + v.slice(1)} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: chart.tick }} />
                  <Tooltip cursor={{ fill: chart.cursor }} contentStyle={chart.tooltip} itemStyle={chart.tooltipText} labelStyle={chart.tooltipText} />
                  <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]} maxBarSize={56} animationDuration={700}>
                    {severityData.map((item) => <Cell key={item.name} fill={SEVERITY_COLORS[item.name]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
          <p className="mt-2 text-xs text-slate-500">False positives are not counted.</p>
        </Card>

        <Card title="Browser test results">
          {testData.length === 0 ? (
            <EmptyState title="No test runs yet">Start a "Browser QA tests" scan to see results here.</EmptyState>
          ) : (
            <div className="flex flex-col items-center gap-4 sm:flex-row">
              <div className="h-56 w-full sm:w-1/2" aria-label="Test results chart">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={testData} dataKey="value" nameKey="name" innerRadius="62%" outerRadius="88%" paddingAngle={2} cornerRadius={4} stroke={chart.surface} animationDuration={800}>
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
                    {item.name}: <span className="font-semibold tabular-nums">{item.value}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>

      <p className="mb-6 text-sm"><Link to="/findings" className="font-medium text-accent-700 underline-offset-4 hover:underline">Review findings</Link></p>

      <Card title="Recent scans" action={<Link to="/scans" className="text-sm font-medium text-accent-700 underline-offset-4 hover:underline">All scans</Link>}>
        {data.recent_scans.length === 0 ? (
          <EmptyState title="No scans yet">Add a target, then start your first scan.</EmptyState>
        ) : (
          <ul className="divide-y divide-slate-200/60">
            {data.recent_scans.map((scan) => (
              <li key={scan.id}>
                <Link to={`/scans/${scan.id}`} className="-mx-2 grid grid-cols-1 gap-2 rounded-lg px-2 py-3 transition-colors hover:bg-slate-100/70 sm:grid-cols-[1fr_auto_10rem] sm:items-center">
                  <span className="text-sm">
                    <span className="font-medium text-slate-900">{SCAN_TYPE_LABELS[scan.type]}</span>
                    <span className="block text-xs text-slate-500">{formatDateTime(scan.queued_at)}</span>
                  </span>
                  <StatusBadge status={scan.status} />
                  <ProgressBar value={scan.progress_pct} status={scan.status} />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
