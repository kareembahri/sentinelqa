import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { FindingDetailPage, noteRequired } from "./FindingDetailPage";
import { fakeApi, finding, renderApp, USER } from "../test/helpers";

function renderFinding() {
  return renderApp(<FindingDetailPage />, "/findings/f1", "/findings/:findingId");
}

it("shows the evidence as plain text, never as HTML", async () => {
  const payload = '<img src=x onerror="window.__xss=1">';
  fakeApi({ "GET /auth/me": USER, "GET /findings/f1": finding({ evidence: { attack: payload } }) });
  renderFinding();
  expect(await screen.findByText(payload)).toBeInTheDocument();
  expect(document.querySelector('img[src="x"]')).toBeNull();
  expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
});

it("lets a tester confirm a finding with a note", async () => {
  let current = finding();
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /findings/f1": () => new Response(JSON.stringify(current), { status: 200 }),
    "GET /auth/csrf": { csrf_token: "tok" },
    "PATCH /findings/f1": () => {
      current = finding({ status: "confirmed", verified_by: USER.id, verified_at: "2026-11-10T00:28:00Z" });
      return new Response(JSON.stringify(current), { status: 200 });
    },
  });
  renderFinding();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("radio", { name: /Confirmed/ }));
  const save = screen.getByRole("button", { name: "Save verdict" });
  expect(save).toBeDisabled(); // a confirmation needs a reason
  await user.type(screen.getByLabelText(/Note/), "q=qwert')) OR 1=1-- returns all products");
  await user.click(save);

  expect(await screen.findByText("Verdict saved.")).toBeInTheDocument();
  const patch = calls.find((c) => c.method === "PATCH");
  expect(patch?.body).toEqual({ status: "confirmed", note: "q=qwert')) OR 1=1-- returns all products" });
  expect(patch?.headers["X-CSRF-Token"]).toBe("tok");
  expect(await screen.findByText(/Verified by you/)).toBeInTheDocument();
});

it("shows the server's refusal", async () => {
  fakeApi({
    "GET /auth/me": USER,
    "GET /findings/f1": finding(),
    "GET /auth/csrf": { csrf_token: "tok" },
    "PATCH /findings/f1": new Response(JSON.stringify({ detail: "Requires role tester" }), { status: 403 }),
  });
  renderFinding();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("radio", { name: /Informational/ }));
  await user.click(screen.getByRole("button", { name: "Save verdict" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Requires role tester");
});

it("does not offer the verdict form to viewers", async () => {
  fakeApi({ "GET /auth/me": { ...USER, role: "viewer" }, "GET /findings/f1": finding() });
  renderFinding();
  expect(await screen.findByText(/Viewers can read findings/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save verdict" })).not.toBeInTheDocument();
});

it("explains why viewers do not see the evidence", async () => {
  const hidden = finding({ evidence: {}, reproduction_steps: null, verification_guidance: null, details_hidden: true });
  fakeApi({ "GET /auth/me": { ...USER, role: "viewer" }, "GET /findings/f1": hidden });
  renderFinding();
  expect(await screen.findByText(/shown to testers and admins only/)).toBeInTheDocument();
  expect(screen.queryByText("How to reproduce")).not.toBeInTheDocument();
  expect(screen.getByText("Use parameterised queries.")).toBeInTheDocument(); // how to fix stays visible
});

it("requires a note only for final verdicts", () => {
  expect(noteRequired("confirmed")).toBe(true);
  expect(noteRequired("false_positive")).toBe(true);
  expect(noteRequired("suspected")).toBe(false);
});
