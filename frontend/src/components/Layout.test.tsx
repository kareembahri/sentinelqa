import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { Layout } from "./Layout";
import { fakeApi, json, renderApp, USER } from "../test/helpers";

function setup() {
  const api = fakeApi({
    "GET /auth/me": { ...USER, display_name: "Kareem Bahri" },
    "GET /auth/csrf": { csrf_token: "token" },
    "POST /auth/logout": json(null, 204),
  });
  renderApp(<Layout />);
  return api;
}

it("shows your name instead of your email when you have set one", async () => {
  setup();
  expect(await screen.findByText("Kareem Bahri")).toBeInTheDocument();
  expect(screen.queryByText("kareem@sentinelqa.io")).not.toBeInTheDocument();
});

it("asks before logging out, and Cancel keeps you logged in", async () => {
  const user = userEvent.setup();
  const { calls } = setup();
  await user.click(await screen.findByRole("button", { name: "Log out" }));

  const dialog = screen.getByRole("dialog", { name: "Log out of SentinelQA?" });
  expect(dialog).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus(); // Enter by accident does nothing harmful

  await user.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Log out" }));
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(calls.some((call) => call.path === "/auth/logout")).toBe(false);
});

it("logs out after you confirm", async () => {
  const user = userEvent.setup();
  const { calls } = setup();
  await user.click(await screen.findByRole("button", { name: "Log out" }));
  const dialog = screen.getByRole("dialog");
  await user.click(within(dialog).getByRole("button", { name: "Log out" }));

  await waitFor(() => expect(calls.some((call) => call.method === "POST" && call.path === "/auth/logout")).toBe(true));
  expect(await screen.findByText("Login page")).toBeInTheDocument();
});
