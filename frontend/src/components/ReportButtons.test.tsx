import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { ReportButtons } from "./ReportButtons";

function stubDownloads() {
  const created = vi.fn(() => "blob:report");
  URL.createObjectURL = created;
  URL.revokeObjectURL = vi.fn();
  const clicked: HTMLAnchorElement[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    clicked.push(this);
  });
  return { created, clicked };
}

afterEach(() => vi.restoreAllMocks());

it("downloads the chosen format with the server's file name", async () => {
  const { created, clicked } = stubDownloads();
  const fetchMock = vi.fn(async () =>
    new Response("%PDF-1.7", { status: 200, headers: { "Content-Disposition": 'attachment; filename="sentinelqa-juice-shop-security-2026-11-11.pdf"' } }),
  );
  vi.stubGlobal("fetch", fetchMock);
  render(<ReportButtons path="/reports/scans/s1" />);
  await userEvent.setup().click(screen.getByRole("button", { name: "PDF" }));

  expect(await screen.findByRole("status")).toHaveTextContent("sentinelqa-juice-shop-security-2026-11-11.pdf");
  expect(fetchMock).toHaveBeenCalledWith("/api/reports/scans/s1?format=pdf", { credentials: "same-origin" });
  expect(created).toHaveBeenCalledOnce();
  expect(clicked[0].download).toBe("sentinelqa-juice-shop-security-2026-11-11.pdf");
});

it("shows the server's reason instead of saving an error page", async () => {
  const { clicked } = stubDownloads();
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ detail: "This target has no completed scans yet" }), { status: 404 }),
  ));
  render(<ReportButtons path="/reports/targets/t1" compact />);
  await userEvent.setup().click(screen.getByRole("button", { name: "JSON" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("This target has no completed scans yet");
  expect(clicked).toHaveLength(0);
});
