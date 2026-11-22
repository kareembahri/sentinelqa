import type { ScanStatus, ScanType } from "../api/types";

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** "45 s", "4 min 12 s", "1 h 3 min". */
export function formatDuration(startIso: string | null, endIso: string | null, now: Date = new Date()): string {
  if (!startIso) return "—";
  const start = new Date(startIso).getTime();
  const end = endIso ? new Date(endIso).getTime() : now.getTime();
  const seconds = Math.max(0, Math.round((end - start) / 1000));
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ${seconds % 60} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  crawl: "Surface Reconnaissance",
  qa: "Functional Assurance",
  security: "Vulnerability Assessment",
  full: "Full Assessment",
};

/** What each area does, in one line. */
export const SCAN_TYPE_HINTS: Record<ScanType, string> = {
  crawl: "Maps every page, link, form and technology; finds broken links, slow pages and accessibility gaps",
  qa: "Real Chrome on phone, tablet and desktop: errors, accessibility, keyboard, contrast and speed",
  security: "Headers, cookies, TLS, exposed files, outdated libraries, open redirects; plus OWASP ZAP attacks on labs",
  full: "All three areas",
};

/**
 * Time left, estimated from the real progress so far: "about 4 min left".
 * Null until there is enough progress to estimate honestly.
 */
export function estimateRemaining(startedIso: string | null, progressPct: number, now: Date = new Date()): string | null {
  if (!startedIso || progressPct < 5 || progressPct >= 100) return null;
  // The worker holds progress at 99 until the work really ends, so a time estimate would be a guess here.
  if (progressPct >= 99) return "finishing up";
  const elapsed = (now.getTime() - new Date(startedIso).getTime()) / 1000;
  if (!(elapsed > 5)) return null;
  const left = Math.round((elapsed * (100 - progressPct)) / progressPct);
  if (left < 60) return "less than a minute left";
  const minutes = Math.round(left / 60);
  return minutes < 60 ? `about ${minutes} min left` : `about ${Math.floor(minutes / 60)} h ${minutes % 60} min left`;
}

export const SCAN_STATUS_LABELS: Record<ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

export function percent(value: number | null): string {
  return value === null ? "—" : `${Math.round(value * 100)}%`;
}

/** "Juice Shop · 10 Nov 2026, 00:12 · active" for scan pickers. */
export function scanOptionLabel(
  scan: { queued_at: string; status: ScanStatus; config: Record<string, unknown> },
  targetName: string | undefined,
): string {
  const parts = [targetName ?? "Unknown target", formatDateTime(scan.queued_at)];
  if (scan.config.active === true) parts.push("active");
  const label = parts.join(" · ");
  return scan.status === "completed" ? label : `${label} (${SCAN_STATUS_LABELS[scan.status].toLowerCase()})`;
}

/** "just now", "5 min ago", "3 h ago", "2 days ago"; and "in 4 h" for future times. */
export function timeAgo(iso: string | null | undefined, now: Date = new Date()): string {
  if (!iso) return "—";
  const time = new Date(iso).getTime();
  if (Number.isNaN(time)) return "—";
  const seconds = Math.round((now.getTime() - time) / 1000);
  const future = seconds < 0;
  const abs = Math.abs(seconds);
  let text: string;
  if (abs < 45) return future ? "in a moment" : "just now";
  else if (abs < 3600) text = `${Math.round(abs / 60)} min`;
  else if (abs < 86400) text = `${Math.round(abs / 3600)} h`;
  else {
    const days = Math.round(abs / 86400);
    text = `${days} day${days === 1 ? "" : "s"}`;
  }
  return future ? `in ${text}` : `${text} ago`;
}
