import { useState } from "react";

import { ApiError } from "../api/client";
import { downloadFile } from "../lib/download";

const FORMATS = [
  { value: "pdf", label: "PDF", hint: "to send or print" },
  { value: "html", label: "HTML", hint: "to open in a browser" },
  { value: "json", label: "JSON", hint: "for other programs" },
] as const;

/** Three download buttons for one report address, for example /reports/scans/{id}. */
export function ReportButtons({ path, compact = false }: { path: string; compact?: boolean }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  const download = async (format: string) => {
    setBusy(format);
    setError(null);
    setSaved(null);
    try {
      setSaved(await downloadFile(`${path}?format=${format}`));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "The report could not be downloaded.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div>
      <div className="flex flex-wrap gap-2">
        {FORMATS.map((item) => (
          <button
            key={item.value}
            type="button"
            onClick={() => download(item.value)}
            disabled={busy !== null}
            title={`Download as ${item.label}, ${item.hint}`}
            className={`inline-flex items-center rounded-md border border-slate-300 bg-surface font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 ${compact ? "px-2 py-1 text-xs" : "px-3 py-1.5 text-sm"}`}
          >
            {busy === item.value ? (item.value === "pdf" ? "Making PDF…" : "Preparing…") : item.label}
          </button>
        ))}
      </div>
      {error && <p role="alert" className="mt-2 text-xs text-red-700">{error}</p>}
      {saved && !compact && <p role="status" className="mt-2 text-xs text-emerald-700">Saved as {saved} (check your Downloads folder).</p>}
    </div>
  );
}
