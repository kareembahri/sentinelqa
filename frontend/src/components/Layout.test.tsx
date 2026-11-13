import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import userEvent from "@testing-library/user-event";

import { Layout } from "./Layout";
import { AuthProvider } from "../auth/AuthContext";
import { fakeApi, finding, json, renderApp, ROUTER_FUTURE, USER } from "../test/helpers";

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

function renderWithPages() {
  render(
    <MemoryRouter initialEntries={["/"]} future={ROUTER_FUTURE}>
      <AuthProvider>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<p>Home page</p>} />
            <Route path="findings" element={<p>Findings page</p>} />
            <Route path="findings/:id" element={<p>One finding</p>} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

it("Ctrl + K opens a search box that jumps to a page", async () => {
  fakeApi({ "GET /auth/me": USER });
  renderWithPages();
  const user = userEvent.setup();
  await screen.findByText("Home page");

  await user.keyboard("{Control>}k{/Control}");
  const dialog = await screen.findByRole("dialog", { name: "Search SentinelQA" });
  await user.type(within(dialog).getByRole("combobox", { name: "Search" }), "findi");
  expect(within(dialog).getByRole("option", { name: /Findings/ })).toHaveAttribute("aria-selected", "true");
  await user.keyboard("{Enter}");

  expect(await screen.findByText("Findings page")).toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("the search box also finds findings by title", async () => {
  fakeApi({ "GET /auth/me": USER, "GET /findings?q=sql&limit=6": [finding()] });
  renderWithPages();
  const user = userEvent.setup();
  await screen.findByText("Home page");

  await user.click(screen.getByRole("button", { name: "Search" }));
  await user.type(screen.getByRole("combobox", { name: "Search" }), "sql");
  await user.click(await screen.findByRole("option", { name: /SQL Injection/ }));
  expect(await screen.findByText("One finding")).toBeInTheDocument();
});
