import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { render } from "@testing-library/react";

import { AuthProvider } from "../auth/AuthContext";
import { RequireAuth } from "../auth/RequireAuth";
import { fakeApi, json, ROUTER_FUTURE, USER } from "../test/helpers";
import { LoginPage } from "./LoginPage";

function renderLogin(start: string | { pathname: string; state: unknown } = "/login") {
  return render(
    <MemoryRouter initialEntries={[start]} future={ROUTER_FUTURE}>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<RequireAuth><p>Dashboard home</p></RequireAuth>} />
          <Route path="/scans" element={<RequireAuth><p>Scans page</p></RequireAuth>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

it("sends people who are not logged in to the login page", async () => {
  fakeApi({ "GET /auth/me": json({ detail: "Not authenticated" }, 401) });
  renderLogin("/scans");
  expect(await screen.findByRole("button", { name: "Log in" })).toBeInTheDocument();
});

it("logs in and returns to the page the user wanted", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /auth/login": USER,
  });
  renderLogin("/scans");
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "kareem@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "Correct-Horse-Battery-9");
  await user.click(screen.getByRole("button", { name: "Log in" }));

  expect(await screen.findByText("Scans page")).toBeInTheDocument();
  const loginCall = calls.find((c) => c.path === "/auth/login");
  expect(loginCall?.body).toEqual({ email: "kareem@sentinelqa.io", password: "Correct-Horse-Battery-9" });
  expect(loginCall?.headers["X-CSRF-Token"]).toBe("tok");
});

it("shows one generic message for a wrong password and clears the field", async () => {
  fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /auth/login": json({ detail: "Invalid email or password" }, 401),
  });
  renderLogin();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "kareem@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "wrong");
  await user.click(screen.getByRole("button", { name: "Log in" }));

  expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
  await waitFor(() => expect(screen.getByLabelText("Password")).toHaveValue(""));
});

it("explains the rate limit", async () => {
  fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /auth/login": json({ detail: "Too many requests" }, 429),
  });
  renderLogin();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "a@b.io");
  await user.type(screen.getByLabelText("Password"), "x");
  await user.click(screen.getByRole("button", { name: "Log in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Too many login attempts");
});

it("skips the login page when the session cookie is still valid", async () => {
  fakeApi({ "GET /auth/me": USER });
  renderLogin("/login");
  expect(await screen.findByText("Dashboard home")).toBeInTheDocument();
});

it("never sends the user to another website after login", async () => {
  fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "tok" },
    "POST /auth/login": USER,
  });
  renderLogin({ pathname: "/login", state: { from: "/\\evil.example" } });
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "kareem@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "Correct-Horse-Battery-9");
  await user.click(screen.getByRole("button", { name: "Log in" }));
  expect(await screen.findByText("Dashboard home")).toBeInTheDocument();
});

it("lets you show and hide the password to check what you typed", async () => {
  fakeApi({ "GET /auth/me": json({ detail: "Not authenticated" }, 401) });
  renderLogin();
  const user = userEvent.setup();
  const field = await screen.findByLabelText("Password");
  await user.type(field, "Correct-Horse-Battery-9");
  expect(field).toHaveAttribute("type", "password"); // hidden by default

  await user.click(screen.getByRole("button", { name: "Show password" }));
  expect(field).toHaveAttribute("type", "text");
  expect(field).toHaveValue("Correct-Horse-Battery-9");

  await user.click(screen.getByRole("button", { name: "Hide password" }));
  expect(field).toHaveAttribute("type", "password");
});

it("asks for the authenticator code when the account uses two-factor login", async () => {
  const { calls } = fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "t" },
    "POST /auth/login": { two_factor_required: true, challenge: "challenge-token" },
    "POST /auth/login/2fa": USER,
  });
  renderLogin();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Email"), "kareem@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "Correct-Horse-Battery-9");
  await user.click(screen.getByRole("button", { name: "Log in" }));

  expect(await screen.findByRole("heading", { name: "Enter your code" })).toBeInTheDocument();
  await user.type(screen.getByLabelText("Code"), "123456");
  await user.click(screen.getByRole("button", { name: "Verify and log in" }));

  expect(await screen.findByText("Dashboard home")).toBeInTheDocument();
  expect(calls.find((call) => call.path === "/auth/login/2fa")?.body).toEqual({ challenge: "challenge-token", code: "123456" });
});
