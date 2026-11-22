import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";

import type { Finding, Overview, Scan, Target, TestResult, User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";

export const ROUTER_FUTURE = { v7_startTransition: true, v7_relativeSplatPath: true };

export function json(body: unknown, status = 200): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

type Reply = unknown | ((call: Call) => Response);

/** Fake API: routes are "METHOD /path?query". Every request is recorded in `calls`. */
export function fakeApi(routes: Record<string, Reply>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const call: Call = {
      method: (init.method ?? "GET").toUpperCase(),
      path: url.replace(/^\/api/, ""),
      headers: (init.headers ?? {}) as Record<string, string>,
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const key = `${call.method} ${call.path}`;
    // Pages ask whether AI is on; unless a test says otherwise, it is off with no earlier answers.
    const defaults: Record<string, Reply> = {
      "GET /ai/status": { enabled: false, model: null },
      "GET /stats/scores": [],
      "GET /stats/activity": [],
      "GET /schedules": [],
      "GET /findings?limit=6": [],
    };
    if (!(key in routes) && call.path.startsWith("/ai/insights")) return json([]);
    if (!(key in routes) && call.path.startsWith("/stats/activity")) return json([]);
    if (!(key in routes) && !(key in defaults)) return json({ detail: `No fake route for ${key}` }, 404);
    const reply = key in routes ? routes[key] : defaults[key];
    if (reply instanceof Response) return reply.clone();
    return typeof reply === "function" ? (reply as (c: Call) => Response)(call) : json(reply);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

export const USER: User = {
  id: "u1", email: "kareem@sentinelqa.io", role: "tester", is_active: true, locked_until: null, created_at: "2026-11-01T10:00:00Z",
};

export const LAB: Target = {
  id: "t-lab", name: "Juice Shop", base_url: "http://juice-shop:3000/", host: "juice-shop", is_lab: true, created_by: "u1", created_at: "2026-11-01T10:00:00Z",
};

export const PUBLIC: Target = {
  id: "t-pub", name: "Public site", base_url: "https://example.org/", host: "example.org", is_lab: false, created_by: "u1", created_at: "2026-11-01T10:00:00Z",
};

export function scan(overrides: Partial<Scan> = {}): Scan {
  return {
    id: "s1", target_id: LAB.id, started_by: "u1", type: "security", status: "completed", progress_pct: 100,
    config: { active: true }, error_message: null, notes: ["19 findings"], queued_at: "2026-11-09T22:02:35Z",
    started_at: "2026-11-09T22:02:37Z", finished_at: "2026-11-09T22:07:51Z", ...overrides,
  };
}

export function overview(overrides: Partial<Overview> = {}): Overview {
  return {
    targets: 1,
    scans: { total: 3, by_status: { queued: 0, running: 0, completed: 3, failed: 0, cancelled: 0 }, by_type: { crawl: 1, qa: 1, security: 1, full: 0 } },
    findings: {
      scans_counted: 1, total: 33, open: 18,
      by_severity: { critical: 0, high: 1, medium: 10, low: 7, info: 15 },
      by_status: { suspected: 10, confirmed: 8, informational: 15, false_positive: 0 },
    },
    tests: { scans_counted: 1, total: 46, passed: 45, failed: 1, skipped: 0, error: 0, pass_rate: 0.9783 },
    recent_scans: [scan()],
    ...overrides,
  };
}

/** Render a page inside the real auth provider and a router, starting at `path`. */
export function renderApp(element: ReactElement, path = "/", routePath = "*") {
  return render(
    <MemoryRouter initialEntries={[path]} future={ROUTER_FUTURE}>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<p>Login page</p>} />
          <Route path={routePath} element={element} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

export const ADMIN: User = { ...USER, id: "admin-1", email: "admin@sentinelqa.io", role: "admin" };

export function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "f1", scan_id: "s1", source: "zap", title: "SQL Injection", category: "dast", severity: "high", confidence: "low",
    status: "suspected", url: "http://juice-shop:3000/rest/products/search?q=%27%28", parameter: "q",
    evidence: { attack: "'(", evidence: "HTTP/1.1 500 Internal Server Error" },
    reproduction_steps: "1. Send GET ...", remediation: "Use parameterised queries.", verification_guidance: "Repeat the request.",
    cwe: "CWE-89", owasp_category: "A03:2021-Injection", verified_by: null, verified_at: null, ...overrides,
  };
}

export function testResult(overrides: Partial<TestResult> = {}): TestResult {
  return {
    id: "r1", key: "juice_shop/test_login.py::test_valid_login", module: "juice_shop", kind: "positive",
    description: "A registered user can log in", outcome: "passed", duration_ms: 2300, failure_message: null,
    has_screenshot: false, diagnostics: {}, ...overrides,
  };
}
