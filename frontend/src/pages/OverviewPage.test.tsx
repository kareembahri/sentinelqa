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
  expect(screen.getByRole("link", { name: /Security scan/ })).toHaveAttribute("href", "/scans/s1");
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
