import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { TestResultsPage } from "./TestResultsPage";
import { fakeApi, LAB, renderApp, scan, testResult, USER } from "../test/helpers";

const QA = scan({ id: "qa1", type: "qa", config: { profile: "juice_shop" } });

it("opens failed tests with their message and screenshot", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=qa&limit=200": [QA],
    "GET /targets?limit=200": [LAB],
    "GET /scans/qa1/tests?limit=1000": [
      testResult(),
      testResult({
        id: "r2", description: "The start page has no JavaScript errors", outcome: "failed",
        failure_message: "cookieconsent is not defined", has_screenshot: true, diagnostics: { blocked_requests: ["https://cdnjs.cloudflare.com/x.js"] },
      }),
    ],
  });
  renderApp(<TestResultsPage />, "/tests");
  expect(await screen.findByText("1 failed · 1 passed")).toBeInTheDocument();
  expect(screen.getByText("cookieconsent is not defined")).toBeInTheDocument();
  expect(screen.getByRole("img", { name: /The start page has no JavaScript errors/ })).toHaveAttribute("src", "/api/scans/qa1/tests/r2/screenshot");
  expect(screen.getByText("https://cdnjs.cloudflare.com/x.js")).toBeInTheDocument();
  // passed tests stay closed and have nothing to open
  expect(screen.getAllByRole("button", { name: "Hide details" })).toHaveLength(1);
});

it("filters by result on the server", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /scans?type=qa&limit=200": [QA],
    "GET /targets?limit=200": [LAB],
    "GET /scans/qa1/tests?limit=1000": [testResult()],
    "GET /scans/qa1/tests?limit=1000&outcome=failed": [],
  });
  renderApp(<TestResultsPage />, "/tests");
  const user = userEvent.setup();
  await screen.findByText("A registered user can log in");
  await user.selectOptions(screen.getByLabelText("Result"), "failed");
  expect(await screen.findByText("No tests with this result.")).toBeInTheDocument();
  expect(calls.at(-1)?.path).toBe("/scans/qa1/tests?limit=1000&outcome=failed");
});

it("explains when there are no QA scans", async () => {
  fakeApi({ "GET /auth/me": USER, "GET /scans?type=qa&limit=200": [], "GET /targets?limit=200": [LAB] });
  renderApp(<TestResultsPage />, "/tests");
  expect(await screen.findByText("No QA scans yet")).toBeInTheDocument();
});
