import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { TwoFactorCard } from "./TwoFactorCard";
import { fakeApi, renderApp, USER } from "../test/helpers";

it("turns on two-factor login with a QR code and shows the recovery codes once", async () => {
  const codes = Array.from({ length: 10 }, (_, i) => `abcd-efgh-${String(i).padStart(4, "0")}`);
  const { calls } = fakeApi({
    "GET /auth/me": USER,
    "GET /auth/csrf": { csrf_token: "t" },
    "POST /auth/2fa/setup": { secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/SentinelQA:Kareem?secret=JBSWY3DPEHPK3PXP&issuer=SentinelQA" },
    "POST /auth/2fa/enable": { recovery_codes: codes },
  });
  renderApp(<TwoFactorCard user={USER} />);
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Set up two-factor login" }));

  expect(await screen.findByRole("img", { name: /QR code/ })).toBeInTheDocument();
  expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
  await user.type(screen.getByLabelText("6-digit code"), "12a3456");  // letters are ignored
  await user.click(screen.getByRole("button", { name: "Turn on" }));

  expect(await screen.findByText("Save these recovery codes now")).toBeInTheDocument();
  expect(screen.getAllByRole("listitem")).toHaveLength(10);
  await waitFor(() => expect(calls.find((call) => call.path === "/auth/2fa/enable")?.body).toEqual({ code: "123456" }));
});

it("needs the password and a code to turn it off", async () => {
  fakeApi({ "GET /auth/me": { ...USER, totp_enabled: true } });
  renderApp(<TwoFactorCard user={{ ...USER, totp_enabled: true }} />);
  const button = await screen.findByRole("button", { name: "Turn off two-factor login" });
  expect(button).toBeDisabled();
  expect(screen.getByText("On")).toBeInTheDocument();
});
