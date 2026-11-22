import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { FindingsPage } from "./FindingsPage";
import { fakeApi, finding, LAB, renderApp, scan, USER } from "../test/helpers";

const OLDER = scan({ id: "old", queued_at: "2026-11-09T22:02:35Z", config: { active: true } });
const NEWER = scan({ id: "new", queued_at: "2026-11-09T22:12:11Z", config: { active: true } });
const RUNNING = scan({ id: "running", status: "running", queued_at: "2026-11-10T09:00:00Z" });

it("opens on the newest completed security scan", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=security&limit=200": [RUNNING, NEWER, OLDER],
    "GET /targets?limit=200": [LAB],
    "GET /findings?limit=500&scan_id=new": [finding()],
  });
  renderApp(<FindingsPage />, "/findings");
  // Each finding appears twice: as a card (phones) and as a table row (larger screens).
  const links = await screen.findAllByRole("link", { name: /SQL Injection/ });
  expect(links).toHaveLength(2);
  links.forEach((link) => expect(link).toHaveAttribute("href", "/findings/f1"));
  expect(calls.some((c) => c.path === "/findings?limit=500&scan_id=new")).toBe(true);
  expect(screen.getByText("1 finding, most severe first")).toBeInTheDocument();
  expect(screen.getAllByText("CWE-89")).toHaveLength(2); // card and table row
});

it("sends the chosen filters to the server", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=security&limit=200": [NEWER],
    "GET /targets?limit=200": [LAB],
    "GET /findings?limit=500&scan_id=new": [finding()],
    "GET /findings?limit=500&scan_id=new&severity=high": [finding()],
    "GET /findings?limit=500&scan_id=new&severity=high&q=sql": [],
  });
  renderApp(<FindingsPage />, "/findings");
  const user = userEvent.setup();
  await screen.findAllByRole("link", { name: /SQL Injection/ });
  await user.selectOptions(screen.getByLabelText("Severity"), "high");
  await waitFor(() => expect(calls.at(-1)?.path).toBe("/findings?limit=500&scan_id=new&severity=high"));
  await user.type(screen.getByLabelText("Search findings"), "sql");
  await user.click(screen.getByRole("button", { name: "Search" }));
  expect(await screen.findByText("No findings match these filters.")).toBeInTheDocument();
});

it("ignores a scan id from the address that is not a security scan", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=security&limit=200": [NEWER],
    "GET /targets?limit=200": [LAB],
    "GET /findings?limit=500&scan_id=new": [finding()],
  });
  renderApp(<FindingsPage />, "/findings?scan=some-qa-scan");
  expect((await screen.findAllByRole("link", { name: /SQL Injection/ })).length).toBeGreaterThan(0);
  expect(screen.getByLabelText("Assessment")).toHaveValue("new");
  expect(calls.some((c) => c.path.includes("some-qa-scan"))).toBe(false);
});

it("uses the scan from the address when given", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=security&limit=200": [NEWER, OLDER],
    "GET /targets?limit=200": [LAB],
    "GET /findings?limit=500&scan_id=old": [],
  });
  renderApp(<FindingsPage />, "/findings?scan=old");
  expect(await screen.findByText("No findings for this scan.")).toBeInTheDocument();
  expect(calls.some((c) => c.path.includes("scan_id=new"))).toBe(false);
});
