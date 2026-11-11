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

it("follows the computer's setting until the user chooses", () => {
  setSystemDark(true);
  expect(initialTheme()).toBe("dark");
  setSystemDark(false);
  expect(initialTheme()).toBe("light");
  window.localStorage.setItem(THEME_KEY, "dark");
  expect(initialTheme()).toBe("dark"); // a saved choice wins
});

it("switches the whole page and remembers the choice", async () => {
  setSystemDark(false);
  render(<ThemeProvider><ThemeToggle /></ThemeProvider>);
  const button = screen.getByRole("button", { name: "Switch to dark mode" });
  expect(document.documentElement).not.toHaveClass("dark");

  await userEvent.setup().click(button);
  expect(document.documentElement).toHaveClass("dark");
  expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");
  expect(screen.getByRole("button", { name: "Switch to light mode" })).toHaveAttribute("aria-pressed", "true");
});

it("still works when the browser blocks storage", async () => {
  setSystemDark(false);
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
  render(<ThemeProvider><ThemeToggle /></ThemeProvider>);
  await userEvent.setup().click(screen.getByRole("button", { name: "Switch to dark mode" }));
  expect(document.documentElement).toHaveClass("dark");
});
