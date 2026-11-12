import { useState, type ReactNode } from "react";

import { ApiError, apiRequest } from "../api/client";
import type { AiInsight, AiStatus } from "../api/types";
import { useApi } from "../api/useApi";
import { formatDateTime } from "../lib/format";
import { Card, ErrorBox, secondaryButtonClass } from "./ui";

export const AI_LABEL = "AI-generated · not checked by a person";

interface Props {
  mode: "explanation" | "summary";
  scanId: string;
  findingId?: string;
  /** Testers and admins may ask the AI (it costs money); viewers only read earlier answers. */
  canGenerate: boolean;
  /** Set when asking is not possible yet, for example while a scan is still running. */
  unavailableReason?: string;
}

const TEXT = {
  explanation: { title: "Explain with AI", button: "Explain with AI", intro: "A simple explanation of this problem, why it matters and how to fix it." },
  summary: { title: "Summarize with AI", button: "Summarize with AI", intro: "A short summary of this scan in plain words, with the top priorities." },
};

function Answer({ insight }: { insight: AiInsight }) {
  return (
    <article className="rounded-lg border border-violet-200 bg-violet-50/40 p-3">
      <p className="mb-2 flex flex-wrap items-center gap-2 text-xs text-violet-800">
        <span className="rounded-full bg-violet-100 px-2 py-0.5 font-medium">{AI_LABEL}</span>
        <span className="text-slate-500">{insight.model} · {formatDateTime(insight.created_at)}</span>
      </p>
      {/* Plain text only: the answer is never treated as HTML. */}
      <div className="whitespace-pre-wrap break-words text-sm leading-relaxed text-slate-800">{insight.content}</div>
    </article>
  );
}

export function AiPanel({ mode, scanId, findingId, canGenerate, unavailableReason }: Props) {
  const status = useApi<AiStatus>("/ai/status");
  const listPath = findingId ? `/ai/insights?finding_id=${findingId}` : `/ai/insights?scan_id=${scanId}`;
  const insights = useApi<AiInsight[]>(listPath);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showOlder, setShowOlder] = useState(false);
  const text = TEXT[mode];
  const enabled = status.data?.enabled === true;

  const ask = async () => {
    setBusy(true);
    setError(null);
    try {
      const path = findingId ? `/ai/findings/${findingId}/explanation` : `/ai/scans/${scanId}/summary`;
      await apiRequest<AiInsight>(path, { method: "POST" });
      insights.reload();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "The AI could not answer.");
    } finally {
      setBusy(false);
    }
  };

  let action: ReactNode = null;
  let hint: string | null = null;
  if (status.data === undefined) {
    // still loading, or the status could not be read: show no button
  } else if (!enabled) {
    action = <button type="button" disabled className={secondaryButtonClass}>Not switched on yet</button>;
    hint = "Add an AI key to the server settings to switch this on.";
  } else if (!canGenerate) {
    hint = "Testers and admins can ask the AI.";
  } else if (unavailableReason) {
    action = <button type="button" disabled className={secondaryButtonClass}>{text.button}</button>;
    hint = unavailableReason;
  } else {
    action = (
      <button type="button" onClick={ask} disabled={busy} className={secondaryButtonClass}>
        {busy ? "Asking the AI… (up to a minute)" : insights.data?.length ? "Ask again" : text.button}
      </button>
    );
  }

  const [latest, ...older] = insights.data ?? [];
  return (
    <Card title={text.title}>
      <p className="mb-3 text-sm text-slate-600">{text.intro}</p>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        {action}
        {hint && <span className="text-xs text-slate-500">{hint}</span>}
      </div>
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      {latest && <Answer insight={latest} />}
      {older.length > 0 && (
        <div className="mt-3">
          <button type="button" onClick={() => setShowOlder((v) => !v)} className="text-xs font-medium text-slate-600 underline">
            {showOlder ? "Hide earlier answers" : `Show earlier answers (${older.length})`}
          </button>
          {showOlder && <div className="mt-2 space-y-2">{older.map((item) => <Answer key={item.id} insight={item} />)}</div>}
        </div>
      )}
      {latest && <p className="mt-2 text-xs text-slate-500">AI can be wrong. It only explains; it cannot change findings or results.</p>}
    </Card>
  );
}
