import { estimateRemaining, formatDuration, percent, timeAgo } from "./format";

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

describe("timeAgo", () => {
  const now = new Date("2026-11-13T12:00:00Z");
  it("says how long ago, or how long until", () => {
    expect(timeAgo("2026-11-13T11:59:50Z", now)).toBe("just now");
    expect(timeAgo("2026-11-13T11:55:00Z", now)).toBe("5 min ago");
    expect(timeAgo("2026-11-13T09:00:00Z", now)).toBe("3 h ago");
    expect(timeAgo("2026-11-11T12:00:00Z", now)).toBe("2 days ago");
    expect(timeAgo("2026-11-20T12:00:00Z", now)).toBe("in 7 days");
    expect(timeAgo(null, now)).toBe("—");
  });
});

describe("estimateRemaining", () => {
  const started = "2026-11-22T10:00:00Z";
  const after = (seconds: number) => new Date(Date.parse(started) + seconds * 1000);

  it("estimates from real progress and says so plainly", () => {
    expect(estimateRemaining(started, 50, after(600))).toBe("about 10 min left");
    expect(estimateRemaining(started, 50, after(20))).toBe("less than a minute left");
  });

  it("does not guess at the start, at the end, or while the worker is finishing up", () => {
    expect(estimateRemaining(started, 2, after(600))).toBeNull();
    expect(estimateRemaining(started, 100, after(600))).toBeNull();
    expect(estimateRemaining(started, 99, after(600))).toBe("finishing up");
    expect(estimateRemaining(null, 50, after(600))).toBeNull();
  });
});
