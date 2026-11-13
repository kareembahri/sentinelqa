import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { ApiError, apiRequest } from "../api/client";
import { canEdit, FINDING_STATUSES, type Finding, type FindingStatus } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { AiPanel } from "../components/AiPanel";
import { DetailList, DetailValue } from "../components/Details";
import { buttonClass, Card, ErrorBox, FINDING_STATUS_LABELS, FindingStatusBadge, inputClass, PageHeader, SeverityBadge, Spinner } from "../components/ui";
import { formatDateTime } from "../lib/format";

const VERDICT_HELP: Record<FindingStatus, string> = {
  confirmed: "I reproduced it: this is a real problem.",
  false_positive: "I checked it: this is not a real problem.",
  suspected: "Not decided yet (needs more checking).",
  informational: "True, but not a vulnerability by itself.",
};

/** A verdict that settles the question must say why, so the audit log is useful later. */
export function noteRequired(status: FindingStatus): boolean {
  return status === "confirmed" || status === "false_positive";
}

function VerdictForm({ finding, onSaved }: { finding: Finding; onSaved: () => void }) {
  const [status, setStatus] = useState<FindingStatus>(finding.status);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const missingNote = noteRequired(status) && note.trim().length < 5;
  const unchanged = status === finding.status && !note.trim();

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      await apiRequest<Finding>(`/findings/${finding.id}`, { method: "PATCH", body: { status, note: note.trim() || null } });
      setNote("");
      setSaved(true);
      onSaved();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save the verdict.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Your verdict">
      <form onSubmit={onSubmit} className="space-y-4">
        <fieldset>
          <legend className="sr-only">Status</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {FINDING_STATUSES.map((option) => (
              <label key={option} className={`flex cursor-pointer items-start gap-2 rounded-xl border p-3 text-sm transition-colors ${status === option ? "border-accent-500 bg-accent-500/[0.06] ring-1 ring-accent-500/40" : "border-slate-200 hover:border-slate-300"}`}>
                <input type="radio" name="verdict" value={option} checked={status === option} onChange={() => setStatus(option)} className="mt-0.5" />
                <span>
                  <span className="font-medium text-slate-900">{FINDING_STATUS_LABELS[option]}</span>
                  <span className="block text-xs text-slate-500">{VERDICT_HELP[option]}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        <div>
          <label htmlFor="verdict-note" className="mb-1 block text-sm font-medium text-slate-700">
            Note {noteRequired(status) ? "(required)" : "(optional)"}
          </label>
          <textarea id="verdict-note" rows={3} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} className={inputClass}
            placeholder="What did you check, and what did you see?" />
          <p className="mt-1 text-xs text-slate-500">Saved in the activity log with your name and the time. {1000 - note.length} characters left.</p>
        </div>
        {error && <ErrorBox message={error} />}
        {saved && <p role="status" className="text-sm text-emerald-700">Verdict saved.</p>}
        <button type="submit" disabled={busy || missingNote || unchanged} className={buttonClass}>{busy ? "Saving…" : "Save verdict"}</button>
      </form>
    </Card>
  );
}

function TextBlock({ title, text }: { title: string; text: string | null }) {
  if (!text) return null;
  return (
    <Card title={title}>
      <p className="whitespace-pre-wrap break-words text-sm text-slate-700">{text}</p>
    </Card>
  );
}

export function FindingDetailPage() {
  const { findingId = "" } = useParams();
  const { user } = useAuth();
  const finding = useApi<Finding>(`/findings/${encodeURIComponent(findingId)}`);

  if (finding.loading && !finding.data) return <Spinner label="Loading the finding" />;
  if (finding.error && !finding.data) {
    return (
      <div className="space-y-4">
        <ErrorBox message={finding.error.status === 404 || finding.error.status === 422 ? "This finding does not exist." : finding.error.message} onRetry={finding.reload} />
        <Link to="/findings" className="text-sm font-medium underline">Back to findings</Link>
      </div>
    );
  }
  const data = finding.data;
  if (!data) return null;
  const verifiedByYou = data.verified_by !== null && data.verified_by === user?.id;

  return (
    <>
      <Link to={`/findings?scan=${data.scan_id}`} className="mb-2 inline-block text-sm text-slate-500 hover:text-slate-800">← Findings of this scan</Link>
      <PageHeader title={data.title} subtitle={data.source === "zap" ? "Reported by OWASP ZAP" : "Reported by SentinelQA's passive checks"} />

      <div className="grid gap-6 xl:grid-cols-[1fr_24rem]">
        <div className="min-w-0 space-y-6">
          <Card>
            <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3">
              <div><dt className="text-xs font-medium text-slate-500">Severity</dt><dd className="mt-1"><SeverityBadge severity={data.severity} /></dd></div>
              <div><dt className="text-xs font-medium text-slate-500">Status</dt><dd className="mt-1"><FindingStatusBadge status={data.status} /></dd></div>
              <div><dt className="text-xs font-medium text-slate-500">Tool confidence</dt><dd className="mt-1 text-sm capitalize">{data.confidence}</dd></div>
              <div><dt className="text-xs font-medium text-slate-500">CWE</dt><dd className="mt-1 font-mono text-sm">{data.cwe ?? "—"}</dd></div>
              <div className="col-span-2"><dt className="text-xs font-medium text-slate-500">OWASP Top 10</dt><dd className="mt-1 text-sm">{data.owasp_category ?? "—"}</dd></div>
              <div className="col-span-2 sm:col-span-3"><dt className="text-xs font-medium text-slate-500">Where</dt><dd className="mt-1"><DetailValue value={data.url} />{data.parameter && <span className="ml-2 text-xs text-slate-600">parameter <code className="font-mono">{data.parameter}</code></span>}</dd></div>
            </dl>
            {data.verified_at && (
              <p className="mt-4 rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-600">
                Verified {verifiedByYou ? "by you" : "by a team member"} on {formatDateTime(data.verified_at)}. The note is in the activity log.
              </p>
            )}
          </Card>

          {data.details_hidden ? (
            <Card title="Evidence and how to reproduce">
              <p className="text-sm text-slate-600">
                These are shown to testers and admins only, because they explain how to attack the website.
              </p>
            </Card>
          ) : (
            <>
              <TextBlock title="How to reproduce" text={data.reproduction_steps} />
              <Card title="Evidence"><DetailList data={data.evidence} /></Card>
            </>
          )}
          <TextBlock title="How to fix" text={data.remediation} />
          {!data.details_hidden && <TextBlock title="How to verify" text={data.verification_guidance} />}
        </div>

        <div className="space-y-6">
          {canEdit(user) ? (
            <VerdictForm key={data.id} finding={data} onSaved={finding.reload} />
          ) : (
            <Card title="Your verdict"><p className="text-sm text-slate-600">Viewers can read findings. A tester or admin records verdicts.</p></Card>
          )}
          <AiPanel mode="explanation" scanId={data.scan_id} findingId={data.id} canGenerate={canEdit(user)} />
        </div>
      </div>
    </>
  );
}
