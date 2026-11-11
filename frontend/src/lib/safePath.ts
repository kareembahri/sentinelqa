/**
 * After login we return to the page the user wanted. That page comes from the
 * address bar, which anyone can craft, so only plain paths inside SentinelQA are
 * accepted. "//evil.example" and "/\evil.example" look like paths but browsers
 * treat them as other websites (an "open redirect"), so they fall back to "/".
 */
export function safeInternalPath(value: unknown, fallback = "/"): string {
  if (typeof value !== "string" || value.length > 2000) return fallback;
  if (!value.startsWith("/") || value.startsWith("//")) return fallback;
  if (value.includes("\\") || /[\u0000-\u001f\u007f]/.test(value)) return fallback;
  return value;
}
