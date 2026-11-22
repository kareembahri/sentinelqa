import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { initialTheme, THEME_KEY, ThemeProvider, ThemeToggle } from "./theme";

function setSystemDark(dark: boolean) {
  window.matchMedia = vi.fn().mockReturnValue({ matches: dark }) as unknown as typeof window.matchMedia;
}

afterEach(() => {
  window.localStorage.clear();
  document.documentElement.classList.remove("dark");
  vi.restoreAllMocks();
});

it("starts dark until the user chooses, whatever the computer's setting", () => {
  setSystemDark(false);
  expect(initialTheme()).toBe("dark");
  window.localStorage.setItem(THEME_KEY, "light");
  expect(initialTheme()).toBe("light"); // a saved choice wins
});

it("switches the whole page and remembers the choice", async () => {
  setSystemDark(false);
  render(<ThemeProvider><ThemeToggle /></ThemeProvider>);
  const button = screen.getByRole("button", { name: "Switch to light mode" });
  expect(document.documentElement).toHaveClass("dark");

  await userEvent.setup().click(button);
  expect(document.documentElement).not.toHaveClass("dark");
  expect(window.localStorage.getItem(THEME_KEY)).toBe("light");
  expect(screen.getByRole("button", { name: "Switch to dark mode" })).toHaveAttribute("aria-pressed", "false");
});

it("still works when the browser blocks storage", async () => {
  setSystemDark(false);
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
  render(<ThemeProvider><ThemeToggle /></ThemeProvider>);
  await userEvent.setup().click(screen.getByRole("button", { name: "Switch to light mode" }));
  expect(document.documentElement).not.toHaveClass("dark");
});
