// The one place that talks to the SentinelQA API.
//
// - Cookies are sent automatically (same origin, "same-origin" credentials).
// - Requests that change something (POST, PATCH, DELETE) carry the CSRF token:
//   the server set it in the readable "sqa_csrf" cookie, and we copy it into the
//   X-CSRF-Token header. Another website cannot read our cookie, so it cannot do this.
// - A 401 means the session ended: we announce it so the app can show the login page.

export const CSRF_COOKIE = "sqa_csrf";
export const CSRF_HEADER = "X-CSRF-Token";
export const UNAUTHORIZED_EVENT = "sqa:unauthorized";

const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function isAbortError(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { name?: string }).name === "AbortError";
}

export function readCookie(name: string): string | null {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

async function csrfToken(forceNew: boolean): Promise<string> {
  const existing = forceNew ? null : readCookie(CSRF_COOKIE);
  if (existing) return existing;
  const response = await fetch("/api/auth/csrf", { credentials: "same-origin", headers: { Accept: "application/json" } });
  if (!response.ok) throw new ApiError(response.status, "Could not get a security token from the server.");
  // The server just set the cookie to this same value; use it directly, so a stale
  // cookie can never win over the token we were just given.
  const body = (await response.json()) as { csrf_token: string };
  return body.csrf_token;
}

/** Turn FastAPI's error body into one readable sentence. */
export function errorMessage(status: number, body: unknown): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    return detail
      .map((item) => String((item as { msg?: unknown }).msg ?? "Invalid value").replace(/^Value error, /, ""))
      .join("; ");
  }
  if (status >= 500) return `The server had a problem (HTTP ${status}). Check "docker compose logs api".`;
  return `Request failed (HTTP ${status}).`;
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const changesSomething = !SAFE_METHODS.includes(method);

  const send = async (newToken: boolean): Promise<Response> => {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (changesSomething) headers[CSRF_HEADER] = await csrfToken(newToken);
    return fetch(`/api${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal,
    });
  };

  let response: Response;
  try {
    response = await send(false);
    if (changesSomething && response.status === 403) {
      const text = await response.clone().text();
      if (text.includes("CSRF")) response = await send(true); // the token expired: get a new one, try once more
    }
  } catch (error) {
    if (isAbortError(error) || error instanceof ApiError) throw error;
    throw new ApiError(0, 'Cannot reach the SentinelQA API. Is Docker running? Check with "docker compose ps".');
  }

  if (response.status === 401 && path !== "/auth/login") {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (!response.ok) {
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    throw new ApiError(response.status, errorMessage(response.status, body));
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}
