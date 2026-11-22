// Shapes of the API's JSON responses (mirrors backend/app/schemas.py).

export type Role = "admin" | "tester" | "viewer";
export type ScanType = "crawl" | "qa" | "security" | "full";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "suspected" | "confirmed" | "informational" | "false_positive";

export interface User {
  id: string;
  email: string;
  display_name?: string | null;
  role: Role;
  is_active: boolean;
  locked_until: string | null;
  totp_enabled?: boolean;
  created_at: string;
}

/** The answer to a correct password when the account uses two-factor login. */
export interface TwoFactorChallenge {
  two_factor_required: true;
  challenge: string;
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
  /** What the worker is doing right now (null when idle or finished). */
  current_step?: string | null;
  queued_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanStep {
  at: string;
  text: string;
}

export interface ReconSummary {
  technologies: string[];
  forms: { page: string; action: string; method: string; fields: string[] }[];
  parameters: { url: string; parameters: string[] }[];
  duplicate_titles: Record<string, string[]>;
  missing_descriptions: string[];
  slow_pages: string[];
  long_redirect_chains: string[];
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
  /** Surface Reconnaissance results (crawl scans only). */
  recon?: ReconSummary | null;
  /** The live step log, oldest first. */
  activity?: ScanStep[];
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

export type Confidence = "high" | "medium" | "low";
export type TestOutcome = "passed" | "failed" | "skipped" | "error";

export interface Finding {
  id: string;
  scan_id: string;
  source: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  url: string | null;
  parameter: string | null;
  evidence: Record<string, unknown>;
  reproduction_steps: string | null;
  remediation: string | null;
  verification_guidance: string | null;
  cwe: string | null;
  owasp_category: string | null;
  verified_by: string | null;
  verified_at: string | null;
  /** True when the evidence and steps were left out because you are a viewer. */
  details_hidden?: boolean;
}

export interface TestResult {
  id: string;
  key: string;
  module: string;
  kind: "positive" | "negative" | "boundary" | "edge";
  description: string;
  outcome: TestOutcome;
  duration_ms: number | null;
  failure_message: string | null;
  has_screenshot: boolean;
  /** A short video of the browser, recorded when the test failed. */
  has_video?: boolean;
  diagnostics: Record<string, unknown>;
}

export interface AuditEntry {
  id: number;
  user_id: string | null;
  action: string;
  object_type: string | null;
  object_id: string | null;
  ip: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export const FINDING_STATUSES: FindingStatus[] = ["suspected", "confirmed", "informational", "false_positive"];
export const ROLES: Role[] = ["viewer", "tester", "admin"];

export function isAdmin(user: User | null): boolean {
  return user?.role === "admin";
}

export interface AiStatus {
  enabled: boolean;
  model: string | null;
}

export interface AiInsight {
  id: string;
  scan_id: string;
  finding_id: string | null;
  kind: "summary" | "explanation" | "root_cause" | "remediation" | "draft_tests" | "missing_scenarios";
  content: string;
  model: string;
  created_at: string;
}

/** A website's A-F security grade (null until it has had a security scan). */
export interface TargetScore {
  target_id: string;
  target_name: string;
  grade: "A" | "B" | "C" | "D" | "F" | null;
  score: number | null;
  scan_id: string | null;
  scanned_at: string | null;
  open_by_severity: Record<Severity, number>;
}

export type ActivityKind =
  | "scan_queued" | "scan_running" | "scan_completed" | "scan_failed" | "scan_cancelled"
  | "finding_confirmed" | "finding_false_positive";

export interface ActivityEvent {
  kind: ActivityKind;
  at: string;
  text: string;
  link: string;
  severity: Severity | null;
}

export type ScheduleFrequency = "daily" | "weekly";

export interface Schedule {
  id: string;
  target_id: string;
  target_name: string;
  type: ScanType;
  frequency: ScheduleFrequency;
  options: Record<string, unknown>;
  enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_scan_id: string | null;
  last_error: string | null;
  created_at: string;
}

export interface ComparedFinding {
  id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  url: string | null;
}

/** New, fixed and still-open problems compared with the previous security scan. */
export interface ScanComparison {
  scan_id: string;
  previous_scan_id: string | null;
  previous_finished_at: string | null;
  new: ComparedFinding[];
  fixed: ComparedFinding[];
  still_open: ComparedFinding[];
}
