// Shapes of the API's JSON responses (mirrors backend/app/schemas.py).

export type Role = "admin" | "tester" | "viewer";
export type ScanType = "crawl" | "qa" | "security" | "full";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "suspected" | "confirmed" | "informational" | "false_positive";

export interface User {
  id: string;
  email: string;
  role: Role;
  is_active: boolean;
  locked_until: string | null;
  created_at: string;
}

export interface Target {
  id: string;
  name: string;
  base_url: string;
  host: string;
  is_lab: boolean;
  created_by: string;
  created_at: string;
}

export interface Scan {
  id: string;
  target_id: string;
  started_by: string;
  type: ScanType;
  status: ScanStatus;
  progress_pct: number;
  config: Record<string, unknown>;
  error_message: string | null;
  notes: string[] | null;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanDetail extends Scan {
  summary: {
    pages: number;
    http_error_pages: number;
    avg_response_ms: number | null;
    max_response_ms: number | null;
    links_total: number;
    links_by_result: Record<string, number>;
    accessibility_issues: number;
  };
  tests: { total: number; passed: number; failed: number; skipped: number; error: number };
  findings: { total: number; by_severity: Record<Severity, number>; by_status: Record<FindingStatus, number> };
}

export interface Overview {
  targets: number;
  scans: { total: number; by_status: Record<ScanStatus, number>; by_type: Record<ScanType, number> };
  findings: {
    scans_counted: number;
    total: number;
    open: number;
    by_severity: Record<Severity, number>;
    by_status: Record<FindingStatus, number>;
  };
  tests: {
    scans_counted: number;
    total: number;
    passed: number;
    failed: number;
    skipped: number;
    error: number;
    pass_rate: number | null;
  };
  recent_scans: Scan[];
}

export const ACTIVE_STATUSES: ScanStatus[] = ["queued", "running"];
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function canEdit(user: User | null): boolean {
  return user !== null && (user.role === "tester" || user.role === "admin");
}
