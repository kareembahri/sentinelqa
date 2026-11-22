// Shows evidence / diagnostics of any shape as plain text.
// Everything is rendered as text by React (never as HTML), so an attack payload
// stored in the evidence, such as <script>, is displayed, not executed.

function isLong(text: string): boolean {
  return text.length > 100 || text.includes("\n");
}

export function DetailValue({ value }: { value: unknown }) {
  if (value === null || value === undefined || value === "") return <span className="text-slate-400">—</span>;
  if (typeof value === "string") {
    return isLong(value) ? (
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-ink-950 p-3 font-mono text-xs text-ink-100 ring-1 ring-inset ring-ink-800">{value}</pre>
    ) : (
      <span className="break-all font-mono text-xs text-slate-800">{value}</span>
    );
  }
  if (typeof value === "number" || typeof value === "boolean") return <span className="font-mono text-xs">{String(value)}</span>;
  if (Array.isArray(value) && value.every((item) => typeof item === "string" || typeof item === "number")) {
    return (
      <ul className="max-h-60 space-y-0.5 overflow-auto font-mono text-xs text-slate-800">
        {value.map((item, index) => <li key={index} className="break-all">{String(item)}</li>)}
      </ul>
    );
  }
  return (
    <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-slate-100 p-3 font-mono text-xs text-slate-800">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function DetailList({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data).filter(([, value]) => value !== null && value !== undefined && value !== "");
  if (entries.length === 0) return <p className="text-sm text-slate-500">Nothing recorded.</p>;
  return (
    <dl className="space-y-3">
      {entries.map(([key, value]) => (
        <div key={key} className="grid gap-1 sm:grid-cols-[12rem_1fr] sm:gap-4">
          <dt className="text-xs font-medium text-slate-500">{key.replace(/_/g, " ")}</dt>
          <dd className="min-w-0"><DetailValue value={value} /></dd>
        </div>
      ))}
    </dl>
  );
}
