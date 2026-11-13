import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { RegisterPage } from "./RegisterPage";
import { fakeApi, json, renderApp } from "../test/helpers";

const RECEIVED = "Thank you. An administrator will review your request; you can log in once it is approved.";

function setup() {
  const api = fakeApi({
    "GET /auth/me": json({ detail: "Not authenticated" }, 401),
    "GET /auth/csrf": { csrf_token: "token" },
    "POST /auth/register": json({ detail: RECEIVED }, 202),
  });
  renderApp(<RegisterPage />, "/register");
  return api;
}

it("sends a request and explains that an admin must approve it", async () => {
  const user = userEvent.setup();
  const { calls } = setup();
  await user.type(await screen.findByLabelText("Your name"), "Sara Haddad");
  await user.type(screen.getByLabelText("Email"), "sara@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "Correct-Horse-Battery-9");
  await user.type(screen.getByLabelText("Repeat the password"), "Correct-Horse-Battery-9");
  await user.click(screen.getByRole("button", { name: "Request an account" }));

  expect(await screen.findByRole("status")).toHaveTextContent("An administrator will review your request");
  const sent = calls.find((call) => call.method === "POST");
  expect(sent?.body).toEqual({ display_name: "Sara Haddad", email: "sara@sentinelqa.io", password: "Correct-Horse-Battery-9" });
  expect(sent?.body).not.toHaveProperty("role"); // the rights are decided by the server, never by the form
});

it("waits for a long enough, matching password", async () => {
  const user = userEvent.setup();
  setup();
  await user.type(await screen.findByLabelText("Your name"), "Sara");
  await user.type(screen.getByLabelText("Email"), "sara@sentinelqa.io");
  await user.type(screen.getByLabelText("Password"), "short");
  const button = screen.getByRole("button", { name: "Request an account" });
  expect(button).toBeDisabled();

  await user.clear(screen.getByLabelText("Password"));
  await user.type(screen.getByLabelText("Password"), "Correct-Horse-Battery-9");
  await user.type(screen.getByLabelText("Repeat the password"), "Something-else-123");
  expect(screen.getByText("The passwords do not match.")).toBeInTheDocument();
  expect(button).toBeDisabled();
});
