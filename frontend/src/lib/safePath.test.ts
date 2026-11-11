import { safeInternalPath } from "./safePath";

it("keeps normal pages inside SentinelQA", () => {
  expect(safeInternalPath("/scans")).toBe("/scans");
  expect(safeInternalPath("/findings?scan=abc&severity=high")).toBe("/findings?scan=abc&severity=high");
});

it.each([
  "//evil.example",
  "/\\evil.example",
  "\\\\evil.example",
  "https://evil.example/",
  "javascript:alert(1)",
  "/scans\n//evil.example",
  "",
  undefined,
  42,
])("refuses %j and goes to the overview instead", (value) => {
  expect(safeInternalPath(value)).toBe("/");
});
