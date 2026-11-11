import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { AI_LABEL, AiPanel } from "./AiPanel";
import { fakeApi, renderApp, USER } from "../test/helpers";

const ANSWER = {
  id: "i1", scan_id: "s1", finding_id: "f1", kind: "explanation", model: "claude-sonnet-5-5", created_at: "2026-11-11T20:00:00Z",
  content: "What it is: user input reaches the database.\n<img src=x onerror=\"window.__aiXss=1\">",
};

it("shows a greyed-out button when AI is not switched on, and never calls it", async () => {
  const { calls } = fakeApi({ "GET /auth/me": USER });
  renderApp(<AiPanel mode="explanation" scanId="s1" findingId="f1" canGenerate />);
  const button = await screen.findByRole("button", { name: "Not switched on yet" });
  expect(button).toBeDisabled();
  expect(screen.getByText("Add an AI key to the server settings to switch this on.")).toBeInTheDocument();
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

it("asks the AI and shows the answer as labelled plain text", async () => {
  let stored: unknown[] = [];
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /ai/status": { enabled: true, model: "claude-sonnet-5-5" },
    "GET /ai/insights?finding_id=f1": () => new Response(JSON.stringify(stored), { status: 200 }),
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /ai/findings/f1/explanation": () => {
      stored = [ANSWER];
      return new Response(JSON.stringify(ANSWER), { status: 201 });
    },
  });
  renderApp(<AiPanel mode="explanation" scanId="s1" findingId="f1" canGenerate />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Explain with AI" }));

  expect(await screen.findByText(AI_LABEL)).toBeInTheDocument();
  expect(screen.getByText(/user input reaches the database/)).toBeInTheDocument();
  expect(document.querySelector('img[src="x"]')).toBeNull(); // shown as text, never run
  expect((window as unknown as { __aiXss?: number }).__aiXss).toBeUndefined();
  expect(calls.find((c) => c.method === "POST")?.headers["X-CSRF-Token"]).toBe("tok");
  expect(screen.getByRole("button", { name: "Ask again" })).toBeInTheDocument();
});

it("shows the AI service's error", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /ai/status": { enabled: true, model: "m" },
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /ai/scans/s1/summary": new Response(JSON.stringify({ detail: "The AI service is busy" }), { status: 502 }),
  });
  renderApp(<AiPanel mode="summary" scanId="s1" canGenerate />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Summarize with AI" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The AI service is busy");
});

it("lets viewers read earlier answers but not ask", async () => {
  fakeApi({
    "GET /auth/me": { ...USER, role: "viewer" },
    "GET /ai/status": { enabled: true, model: "m" },
    "GET /ai/insights?finding_id=f1": [ANSWER],
  });
  renderApp(<AiPanel mode="explanation" scanId="s1" findingId="f1" canGenerate={false} />);
  expect(await screen.findByText(AI_LABEL)).toBeInTheDocument();
  expect(screen.getByText("Testers and admins can ask the AI.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /AI|Ask again/ })).not.toBeInTheDocument();
});

it("waits for a running scan to finish", async () => {
  fakeApi({ "GET /auth/me": USER, "GET /ai/status": { enabled: true, model: "m" } });
  renderApp(<AiPanel mode="summary" scanId="s1" canGenerate unavailableReason="Available when the scan has completed." />);
  await waitFor(() => expect(screen.getByRole("button", { name: "Summarize with AI" })).toBeDisabled());
  expect(screen.getByText("Available when the scan has completed.")).toBeInTheDocument();
});
