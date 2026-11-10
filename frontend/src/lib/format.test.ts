import { formatDuration, percent } from "./format";

describe("formatDuration", () => {
  it("formats seconds, minutes and hours", () => {
    expect(formatDuration("2026-11-09T22:00:00Z", "2026-11-09T22:00:45Z")).toBe("45 s");
    expect(formatDuration("2026-11-09T22:02:37Z", "2026-11-09T22:07:51Z")).toBe("5 min 14 s");
    expect(formatDuration("2026-11-09T20:00:00Z", "2026-11-09T21:03:00Z")).toBe("1 h 3 min");
  });

  it("counts up to now while a scan is running, and shows a dash before it starts", () => {
    expect(formatDuration("2026-11-09T22:00:00Z", null, new Date("2026-11-09T22:01:30Z"))).toBe("1 min 30 s");
    expect(formatDuration(null, null)).toBe("—");
  });
});

describe("percent", () => {
  it("never invents a value", () => {
    expect(percent(0.9783)).toBe("98%");
    expect(percent(null)).toBe("—");
  });
});
