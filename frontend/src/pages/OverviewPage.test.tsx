import { screen } from "@testing-library/react";

import { OverviewPage } from "./OverviewPage";
import { fakeApi, json, overview, renderApp, USER } from "../test/helpers";

it("shows the totals from the server", async () => {
  fakeApi({ "GET /auth/me": USER, "GET /stats/overview": overview() });
  renderApp(<OverviewPage />);
  expect(await screen.findByText("98%")).toBeInTheDocument();
  expect(screen.getByText("18")).toBeInTheDocument(); // open findings
  expect(screen.getByText("8 confirmed, 10 suspected")).toBeInTheDocument();
  expect(screen.getByText("45 of 46 tests passed")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Vulnerability Assessment/ })).toHaveAttribute("href", "/scans/s1");
});

it("shows honest empty states instead of fake numbers", async () => {
  const empty = overview({
    targets: 0,
    findings: { scans_counted: 0, total: 0, open: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, by_status: { suspected: 0, confirmed: 0, informational: 0, false_positive: 0 } },
    tests: { scans_counted: 0, total: 0, passed: 0, failed: 0, skipped: 0, error: 0, pass_rate: null },
    recent_scans: [],
  });
  fakeApi({ "GET /auth/me": USER, "GET /stats/overview": empty });
  renderApp(<OverviewPage />);
  expect(await screen.findByText("No findings yet")).toBeInTheDocument();
  expect(screen.getAllByText("No test runs yet").length).toBeGreaterThan(0);
  expect(screen.getByText("—")).toBeInTheDocument(); // pass rate is unknown, not 0%
  expect(screen.getByText("No scans yet")).toBeInTheDocument();
});

it("offers a retry when the API fails", async () => {
  fakeApi({ "GET /auth/me": USER, "GET /stats/overview": json({ detail: "Internal Server Error" }, 500) });
  renderApp(<OverviewPage />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Internal Server Error");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

it("shows each website's security grade and the live activity", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /stats/overview": overview(),
    "GET /stats/scores": [
      { target_id: "t-lab", target_name: "Juice Shop", grade: "F", score: 12, scan_id: "s1", scanned_at: "2026-11-09T22:07:51Z",
        open_by_severity: { critical: 0, high: 1, medium: 10, low: 7, info: 0 } },
      { target_id: "t-new", target_name: "New site", grade: null, score: null, scan_id: null, scanned_at: null,
        open_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    ],
    "GET /stats/activity?limit=8": [
      { kind: "finding_confirmed", at: "2026-11-10T00:28:00Z", text: "SQL Injection confirmed", link: "/findings/f1", severity: "high" },
      { kind: "scan_completed", at: "2026-11-09T22:07:51Z", text: "Security scan of Juice Shop finished", link: "/scans/s1", severity: null },
    ],
  });
  renderApp(<OverviewPage />);
  expect(await screen.findByRole("img", { name: "Security grade F, 12 out of 100" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "No security grade yet" })).toBeInTheDocument();
  expect(await screen.findByRole("link", { name: "SQL Injection confirmed" })).toHaveAttribute("href", "/findings/f1");
  expect(screen.getByRole("link", { name: "Security scan of Juice Shop finished" })).toHaveAttribute("href", "/scans/s1");
});
