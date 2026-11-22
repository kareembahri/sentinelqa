// Apply the theme before the page is drawn, so the screen does not flash.
// Dark is the default; a choice made with the theme switch is remembered.
// A separate file (not inline) so the strict Content-Security-Policy can forbid inline scripts.
try {
  var saved = localStorage.getItem("sentinelqa-theme");
  if (saved !== "light") document.documentElement.classList.add("dark");
} catch (e) {
  document.documentElement.classList.add("dark");
}
