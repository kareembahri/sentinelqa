import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { ActivityPage } from "./ActivityPage";
import { SettingsPage } from "./SettingsPage";
import { ADMIN, fakeApi, renderApp, USER } from "../test/helpers";

const LOCKED = { ...USER, id: "u2", email: "locked@sentinelqa.io", locked_until: "2099-01-01T00:00:00Z" };

it("shows testers their account but no user management", async () => {
  fakeApi({ "GET /auth/me": USER });
  renderApp(<SettingsPage />);
  expect(await screen.findByText("kareem@sentinelqa.io")).toBeInTheDocument();
  expect(screen.queryByText("Users")).not.toBeInTheDocument();
});

it("lets an admin add a user", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": ADMIN,
    "GET /users?limit=200": [ADMIN],
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /users": { ...USER, id: "u9", email: "new@sentinelqa.io", role: "tester" },
  });
  renderApp(<SettingsPage />);
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "new@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "short");
  const add = screen.getByRole("button", { name: "Add user" });
  expect(add).toBeDisabled(); // under 12 characters
  await user.type(screen.getByLabelText("Password"), "-but-now-long-enough");
  await user.selectOptions(screen.getByLabelText("Role"), "tester");
  await user.click(add);
  expect(await screen.findByText("new@sentinelqa.io can now log in as tester.")).toBeInTheDocument();
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ email: "new@sentinelqa.io", password: "short-but-now-long-enough", role: "tester" });
});

it("unlocks a locked account and protects the admin's own row", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": ADMIN,
    "GET /users?limit=200": [ADMIN, LOCKED],
    "GET /auth/csrf": { csrf_token: "tok" },
    "PATCH /users/u2": { ...LOCKED, locked_until: null },
  });
  renderApp(<SettingsPage />);
  const user = userEvent.setup();
  const lockedRow = (await screen.findByText("locked@sentinelqa.io")).closest("tr")!;
  await user.click(within(lockedRow).getByRole("button", { name: "Unlock" }));
  expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ unlock: true });

  const ownRow = screen.getByText("admin@sentinelqa.io", { selector: "td" }).closest("tr")!; // the account card shows it too
  expect(within(ownRow).getByLabelText(/Role of/)).toBeDisabled();
  expect(within(ownRow).queryByRole("button", { name: "Deactivate" })).not.toBeInTheDocument();
});

it("shows the activity log to admins with user emails", async () => {
  fakeApi({
    "GET /auth/me": ADMIN,
    "GET /audit?limit=500": [
      { id: 2, user_id: "admin-1", action: "finding.status_changed", object_type: "finding", object_id: "f1", ip: "172.18.0.1",
        details: { from: "suspected", to: "confirmed" }, created_at: "2026-11-10T00:28:00Z" },
    ],
    "GET /users?limit=200": [ADMIN],
  });
  renderApp(<ActivityPage />);
  expect(await screen.findByText("finding.status_changed", { selector: "td" })).toBeInTheDocument();
  expect(await screen.findByText("admin@sentinelqa.io")).toBeInTheDocument();
  expect(screen.getByText(/"to": "confirmed"/)).toBeInTheDocument();
});

it("refuses the activity log to non-admins without calling the API", async () => {
  const { calls } = fakeApi({ "GET /auth/me": USER });
  renderApp(<ActivityPage />);
  expect(await screen.findByText("Only admins can read the activity log.")).toBeInTheDocument();
  expect(calls.some((c) => c.path.startsWith("/audit"))).toBe(false);
});

it("saves the name shown on reports", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /auth/csrf": { csrf_token: "tok" },
    "PATCH /auth/me": { ...USER, display_name: "Kareem Bahri" },
  });
  renderApp(<SettingsPage />);
  const user = userEvent.setup();
  const input = await screen.findByLabelText("Your name (shown on reports)");
  await user.type(input, "  Kareem Bahri ");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Saved.")).toBeInTheDocument();
  expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ display_name: "Kareem Bahri" });
  expect(input).toHaveValue("Kareem Bahri");
  expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
});
