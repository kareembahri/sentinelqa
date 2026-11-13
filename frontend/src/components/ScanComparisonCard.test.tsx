import { screen } from "@testing-library/react";

import { ScanComparisonCard } from "./ScanComparisonCard";
import { fakeApi, renderApp, USER } from "../test/helpers";

it("shows what is new, fixed and still open since the previous scan", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /scans/s2/compare": {
      scan_id: "s2", previous_scan_id: "s1", previous_finished_at: "2026-11-01T12:05:00Z",
      new: [{ id: "f3", title: "Cookie without HttpOnly", severity: "low", status: "suspected", url: "http://juice-shop:3000/login" }],
      fixed: [{ id: "f1", title: "Missing CSP", severity: "medium", status: "suspected", url: "http://juice-shop:3000/" }],
      still_open: [{ id: "f2", title: "SQL Injection", severity: "high", status: "confirmed", url: "http://juice-shop:3000/rest/search" }],
    },
  });
  renderApp(<ScanComparisonCard scanId="s2" />);
  expect(await screen.findByRole("link", { name: "Missing CSP" })).toHaveAttribute("href", "/findings/f1");
  expect(screen.getByRole("link", { name: "Cookie without HttpOnly" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "SQL Injection" })).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "previous security scan" })).toHaveAttribute("href", "/scans/s1");
});

it("explains that the first scan has nothing to compare with", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /scans/s1/compare": { scan_id: "s1", previous_scan_id: null, previous_finished_at: null, new: [], fixed: [], still_open: [] },
  });
  renderApp(<ScanComparisonCard scanId="s1" />);
  expect(await screen.findByText(/first security scan of this website/)).toBeInTheDocument();
});
