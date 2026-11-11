import { ApiError, errorMessage, UNAUTHORIZED_EVENT } from "../api/client";

/**
 * Download a file from the API and save it with the name the server chose.
 * Done with fetch (not a plain link) so errors such as "no completed scans yet"
 * appear as a readable message instead of a broken download.
 */
export async function downloadFile(path: string): Promise<string> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { credentials: "same-origin" });
  } catch {
    throw new ApiError(0, 'Cannot reach the SentinelQA API. Is Docker running? Check with "docker compose ps".');
  }
  if (response.status === 401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  if (!response.ok) {
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    throw new ApiError(response.status, errorMessage(response.status, body));
  }
  const blob = await response.blob();
  const match = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "");
  const name = match?.[1] ?? "sentinelqa-report";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
  return name;
}
