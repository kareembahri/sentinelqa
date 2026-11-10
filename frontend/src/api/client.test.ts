import { ApiError, apiRequest, CSRF_HEADER, errorMessage, UNAUTHORIZED_EVENT } from "./client";
import { fakeApi, json } from "../test/helpers";

describe("apiRequest", () => {
  it("sends GET requests without a CSRF token", async () => {
    const { calls } = fakeApi({ "GET /targets": [] });
    await expect(apiRequest("/targets")).resolves.toEqual([]);
    expect(calls).toHaveLength(1);
    expect(calls[0].headers[CSRF_HEADER]).toBeUndefined();
  });

  it("fetches a CSRF token before the first POST and sends it in the header", async () => {
    const { calls } = fakeApi({ "GET /auth/csrf": { csrf_token: "tok-1" }, "POST /scans": { id: "s1" } });
    await apiRequest("/scans", { method: "POST", body: { type: "crawl" } });
    expect(calls.map((c) => `${c.method} ${c.path}`)).toEqual(["GET /auth/csrf", "POST /scans"]);
    expect(calls[1].headers[CSRF_HEADER]).toBe("tok-1");
    expect(calls[1].body).toEqual({ type: "crawl" });
  });

  it("reuses the token from the readable cookie", async () => {
    document.cookie = "sqa_csrf=from-cookie; path=/";
    const { calls } = fakeApi({ "POST /scans": { id: "s1" } });
    await apiRequest("/scans", { method: "POST", body: {} });
    expect(calls).toHaveLength(1);
    expect(calls[0].headers[CSRF_HEADER]).toBe("from-cookie");
  });

  it("gets a fresh token and retries once when the server rejects the old one", async () => {
    document.cookie = "sqa_csrf=old; path=/";
    let attempts = 0;
    const { calls } = fakeApi({
      "GET /auth/csrf": { csrf_token: "new" },
      "POST /scans": () => (++attempts === 1 ? json({ detail: "CSRF token missing or invalid" }, 403) : json({ id: "s1" })),
    });
    await expect(apiRequest("/scans", { method: "POST", body: {} })).resolves.toEqual({ id: "s1" });
    expect(calls.filter((c) => c.method === "POST").map((c) => c.headers[CSRF_HEADER])).toEqual(["old", "new"]);
  });

  it("does not retry a 403 that is about permissions", async () => {
    document.cookie = "sqa_csrf=tok; path=/";
    const { calls } = fakeApi({ "POST /users": json({ detail: "Requires role admin" }, 403) });
    await expect(apiRequest("/users", { method: "POST", body: {} })).rejects.toMatchObject({ status: 403, message: "Requires role admin" });
    expect(calls).toHaveLength(1);
  });

  it("announces an ended session on 401", async () => {
    fakeApi({ "GET /scans": json({ detail: "Not authenticated" }, 401) });
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    await expect(apiRequest("/scans")).rejects.toBeInstanceOf(ApiError);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    expect(listener).toHaveBeenCalledOnce();
  });

  it("returns undefined for 204 No Content", async () => {
    document.cookie = "sqa_csrf=tok; path=/";
    fakeApi({ "POST /auth/logout": json(null, 204) });
    await expect(apiRequest("/auth/logout", { method: "POST" })).resolves.toBeUndefined();
  });

  it("explains when the API cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("Failed to fetch"); }));
    await expect(apiRequest("/targets")).rejects.toMatchObject({ status: 0, message: expect.stringContaining("docker compose ps") });
  });
});

describe("errorMessage", () => {
  it("reads FastAPI's string and list details", () => {
    expect(errorMessage(400, { detail: "Active scanning needs OWASP ZAP" })).toBe("Active scanning needs OWASP ZAP");
    expect(errorMessage(422, { detail: [{ msg: "Value error, Invalid options for a qa scan" }, { msg: "Field required" }] }))
      .toBe("Invalid options for a qa scan; Field required");
    expect(errorMessage(502, null)).toContain("docker compose logs api");
  });
});
