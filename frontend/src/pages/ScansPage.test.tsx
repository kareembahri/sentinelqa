import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { buildScanRequest, ScansPage } from "./ScansPage";
import { fakeApi, LAB, PUBLIC, renderApp, scan, USER } from "../test/helpers";

describe("buildScanRequest", () => {
  const choices = { profile: "juice_shop" as const, active: true, ajaxSpider: true };

  it("never asks for active attacks or the data-changing profile on a non-lab target", () => {
    expect(buildScanRequest(PUBLIC, "security", choices).options).toEqual({ active: false });
    expect(buildScanRequest(PUBLIC, "qa", choices).options).toEqual({ profile: "generic" });
  });

  it("passes the lab choices through", () => {
    expect(buildScanRequest(LAB, "security", choices)).toEqual({
      target_id: LAB.id, type: "security", options: { active: true, zap_ajax_spider: true },
    });
    expect(buildScanRequest(LAB, "qa", choices).options).toEqual({ profile: "juice_shop" });
    expect(buildScanRequest(LAB, "crawl", choices).options).toEqual({});
  });
});

async function openNewScanForm(user: ReturnType<typeof userEvent.setup>) {
  const button = await screen.findByRole("button", { name: "New scan" });
  await waitFor(() => expect(button).toBeEnabled()); // enabled once the targets have loaded
  await user.click(button);
}

describe("ScansPage", () => {
  it("lists scans with their target name and status", async () => {
    fakeApi({
      "GET /auth/me": USER,
      "GET /targets?limit=200": [LAB],
      "GET /scans?limit=100": [scan(), scan({ id: "s2", type: "crawl", status: "failed", progress_pct: 40, config: {} })],
    });
    renderApp(<ScansPage />, "/scans");
    const rows = await screen.findAllByRole("row");
    expect(rows).toHaveLength(3); // header + 2 scans
    expect(within(rows[1]).getByText("Vulnerability Assessment")).toBeInTheDocument();
    expect(within(rows[1]).getByText("active")).toBeInTheDocument();
    expect(await within(rows[1]).findByText("Juice Shop")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Failed")).toBeInTheDocument();
  });

  it("starts an active security scan on a lab target", async () => {
    const { calls } = fakeApi({
      "GET /auth/me": USER,
      "GET /targets?limit=200": [PUBLIC, LAB],
      "GET /scans?limit=100": [],
      "GET /auth/csrf": { csrf_token: "tok" },
      "POST /scans": scan({ id: "new-scan", status: "queued", progress_pct: 0 }),
    });
    renderApp(<ScansPage />, "/scans");
    const user = userEvent.setup();
    await openNewScanForm(user);
    await user.selectOptions(screen.getByLabelText("What to run"), "security");

    const activeBox = screen.getByRole("checkbox", { name: /Active scan with OWASP ZAP/ });
    expect(activeBox).toBeDisabled(); // the public target is selected first
    await user.selectOptions(screen.getByLabelText("Target"), LAB.id);
    expect(activeBox).toBeEnabled();
    await user.click(activeBox);
    await user.click(screen.getByRole("button", { name: "Start scan" }));

    const post = calls.find((c) => c.method === "POST" && c.path === "/scans");
    expect(post?.body).toEqual({ target_id: LAB.id, type: "security", options: { active: true, zap_ajax_spider: true } });
  });

  it("shows the server's reason when a scan is refused", async () => {
    fakeApi({
      "GET /auth/me": USER,
      "GET /targets?limit=200": [LAB],
      "GET /scans?limit=100": [],
      "GET /auth/csrf": { csrf_token: "tok" },
      "POST /scans": new Response(JSON.stringify({ detail: "You already have 3 scans queued or running" }), { status: 409 }),
    });
    renderApp(<ScansPage />, "/scans");
    const user = userEvent.setup();
    await openNewScanForm(user);
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("You already have 3 scans queued or running");
  });

  it("hides the New scan button from viewers", async () => {
    fakeApi({ "GET /auth/me": { ...USER, role: "viewer" }, "GET /targets?limit=200": [LAB], "GET /scans?limit=100": [] });
    renderApp(<ScansPage />, "/scans");
    expect(await screen.findByText("No scans yet.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New scan" })).not.toBeInTheDocument();
  });
});

describe("Scheduled scans", () => {
  const weekly = {
    id: "sch1", target_id: LAB.id, target_name: "Juice Shop", type: "security", frequency: "weekly", options: { active: false },
    enabled: true, next_run_at: "2099-01-01T00:00:00Z", last_run_at: null, last_scan_id: null, last_error: null,
    created_at: "2026-11-13T00:00:00Z",
  };

  it("lists schedules and lets a tester add one with the same safe options as a normal scan", async () => {
    const user = userEvent.setup();
    const { calls } = fakeApi({
      "GET /auth/me": USER,
      "GET /targets?limit=200": [PUBLIC],
      "GET /scans?limit=100": [],
      "GET /schedules": [weekly],
      "GET /auth/csrf": { csrf_token: "t" },
      "POST /schedules": { ...weekly, id: "sch2" },
    });
    renderApp(<ScansPage />, "/scans");
    expect(await screen.findByText("Vulnerability Assessment of Juice Shop")).toBeInTheDocument();
    expect(screen.getByText(/Every week/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Add schedule" }));
    await user.selectOptions(screen.getByLabelText("How often"), "daily");
    await user.click(screen.getByRole("button", { name: "Save schedule" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST" && call.path === "/schedules")).toBe(true));
    const sent = calls.find((call) => call.method === "POST" && call.path === "/schedules");
    // a public website never gets the attack test, even from a schedule
    expect(sent?.body).toEqual({ target_id: PUBLIC.id, type: "security", options: { active: false }, frequency: "daily" });
  });

  it("does not let viewers change schedules", async () => {
    fakeApi({ "GET /auth/me": { ...USER, role: "viewer" }, "GET /targets?limit=200": [LAB], "GET /scans?limit=100": [], "GET /schedules": [weekly] });
    renderApp(<ScansPage />, "/scans");
    expect(await screen.findByText("Vulnerability Assessment of Juice Shop")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add schedule" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Pause" })).not.toBeInTheDocument();
  });
});
