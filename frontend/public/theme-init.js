// Apply the saved theme before the page is drawn, so dark mode does not flash white.
// A separate file (not inline) so the strict Content-Security-Policy can forbid inline scripts.
try {
  var saved = localStorage.getItem("sentinelqa-theme");
  var dark = saved ? saved === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  if (dark) document.documentElement.classList.add("dark");
} catch (e) {}
