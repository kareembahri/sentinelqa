import "@testing-library/jest-dom/vitest";

// jsdom has no ResizeObserver; the charts library needs one to measure its box.
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver;

afterEach(() => {
  vi.unstubAllGlobals();
  document.cookie = "sqa_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
});
