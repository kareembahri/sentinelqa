import colors from "tailwindcss/colors";
import plugin from "tailwindcss/plugin";

/*
 * Light and dark mode with one set of class names.
 *
 * Each palette below is a list of CSS variables. In light mode they hold the normal
 * Tailwind colors; with <html class="dark"> the scale is flipped (50 <-> 950, 100 <-> 900 ...).
 * So "bg-slate-50 text-slate-900" is light-grey-on-black in light mode and
 * near-black-on-white-ish in dark mode, without writing every class twice.
 *
 * Colors that must NOT flip: "ink" (the login page), "accent" (the emerald brand of the login
 * page), "threat" (red: threats and the most important actions in the dashboard), white/black.
 */
const FLIPPING = ["slate", "red", "amber", "emerald", "blue", "violet", "sky"];
const SHADES = ["50", "100", "200", "300", "400", "500", "600", "700", "800", "900", "950"];

function rgb(hex) {
  const value = parseInt(hex.slice(1), 16);
  return `${(value >> 16) & 255} ${(value >> 8) & 255} ${value & 255}`;
}

function variablePalette(name) {
  return Object.fromEntries(SHADES.map((shade) => [shade, `rgb(var(--c-${name}-${shade}) / <alpha-value>)`]));
}

const themeVariables = plugin(({ addBase }) => {
  const light = {};
  const dark = {};
  for (const name of FLIPPING) {
    SHADES.forEach((shade, index) => {
      light[`--c-${name}-${shade}`] = rgb(colors[name][shade]);
      dark[`--c-${name}-${shade}`] = rgb(colors[name][SHADES[SHADES.length - 1 - index]]);
    });
  }
  light["--c-surface"] = "255 255 255"; // inputs, dialogs, the login card
  dark["--c-surface"] = rgb(colors.slate["900"]);
  // The dashboard: a security operations room. Near-black blue page, panels one step lighter.
  light["--c-canvas"] = "236 239 244";
  dark["--c-canvas"] = "5 7 13";
  light["--c-panel"] = "255 255 255";
  dark["--c-panel"] = "10 14 24";
  light["--c-rail"] = "247 248 250";
  dark["--c-rail"] = "7 10 18";
  addBase({ ":root": light, ".dark": { ...dark, colorScheme: "dark" } });
});

/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        ...Object.fromEntries(FLIPPING.map((name) => [name, variablePalette(name)])),
        surface: "rgb(var(--c-surface) / <alpha-value>)",
        canvas: "rgb(var(--c-canvas) / <alpha-value>)",
        rail: "rgb(var(--c-rail) / <alpha-value>)",
        panel: "rgb(var(--c-panel) / <alpha-value>)",
        ink: colors.slate,
        accent: colors.emerald,
        threat: colors.red,
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "-apple-system", '"Segoe UI"', "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      boxShadow: {
        // A soft lift for panels, and an emerald halo for the main button and focused fields.
        panel: "0 1px 0 0 rgb(255 255 255 / 0.04) inset, 0 1px 2px 0 rgb(2 6 23 / 0.06), 0 8px 24px -12px rgb(2 6 23 / 0.18)",
        glow: "0 0 0 1px rgb(16 185 129 / 0.35), 0 8px 24px -8px rgb(16 185 129 / 0.45)",
        // Things that float above the page: the sidebar, the phone tab bar, sheets.
        float: "0 1px 0 0 rgb(255 255 255 / 0.04) inset, 0 0 0 1px rgb(15 23 42 / 0.06), 0 16px 48px -16px rgb(0 0 0 / 0.55)",
        // A red halo for critical items and the main action.
        threat: "0 0 0 1px rgb(239 68 68 / 0.45), 0 0 24px -6px rgb(239 68 68 / 0.55)",
      },
      borderRadius: {
        // Sharp, instrument-like corners: panels 10px, the threat panel 12px, controls 6px.
        hero: "0.75rem",
        card: "0.625rem",
      },
      keyframes: {
        "fade-in": { from: { opacity: "0", transform: "translateY(6px)" }, to: { opacity: "1", transform: "none" } },
        // The one signature moment: a scan line passes once over the Overview summary.
        sweep: {
          "0%": { transform: "translateX(-10%)", opacity: "0" },
          "15%": { opacity: "1" },
          "85%": { opacity: "1" },
          "100%": { transform: "translateX(1100%)", opacity: "0" },
        },
        // Running scans: light moving along the progress bar, so "still working" is visible.
        shimmer: { from: { transform: "translateX(-100%)" }, to: { transform: "translateX(100%)" } },
        // The phone "More" sheet slides up from the tab bar.
        "sheet-up": { from: { transform: "translateY(24px)", opacity: "0" }, to: { transform: "none", opacity: "1" } },
        "pop-in": { from: { transform: "scale(0.96)", opacity: "0" }, to: { transform: "none", opacity: "1" } },
        // The radar on the Overview: a sweep that turns, and found problems that blink as it passes.
        "radar-spin": { to: { transform: "rotate(360deg)" } },
        blip: { "0%, 100%": { opacity: "0.35" }, "50%": { opacity: "1" } },
        // Critical and high findings: their red edge breathes slowly.
        "threat-pulse": { "0%, 100%": { opacity: "1" }, "50%": { opacity: "0.35" } },
        // The live log's cursor.
        caret: { "0%, 49%": { opacity: "1" }, "50%, 100%": { opacity: "0" } },
      },
      animation: {
        "sheet-up": "sheet-up 320ms cubic-bezier(0.16, 1, 0.3, 1)",
        "pop-in": "pop-in 220ms cubic-bezier(0.16, 1, 0.3, 1)",
        "radar-spin": "radar-spin 6s linear infinite",
        blip: "blip 3s ease-in-out infinite",
        "threat-pulse": "threat-pulse 2.4s ease-in-out infinite",
        caret: "caret 1.1s step-end infinite",
        "fade-in": "fade-in 280ms cubic-bezier(0.16, 1, 0.3, 1)",
        sweep: "sweep 1.6s cubic-bezier(0.65, 0, 0.35, 1) 250ms 1 both",
        shimmer: "shimmer 1.4s ease-in-out infinite",
      },
    },
  },
  plugins: [themeVariables],
};
