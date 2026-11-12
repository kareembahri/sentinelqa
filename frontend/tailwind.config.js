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
 * Colors that must NOT flip: "ink" (the dark sidebar), "accent" (emerald buttons with
 * white text), and white/black.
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
  light["--c-surface"] = "255 255 255"; // cards, tables, inputs
  dark["--c-surface"] = rgb(colors.slate["900"]);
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
        ink: colors.slate,
        accent: colors.emerald,
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "-apple-system", '"Segoe UI"', "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      boxShadow: {
        // A soft lift for panels, and an emerald halo for the main button and focused fields.
        panel: "0 1px 0 0 rgb(255 255 255 / 0.04) inset, 0 1px 2px 0 rgb(2 6 23 / 0.06), 0 8px 24px -12px rgb(2 6 23 / 0.18)",
        glow: "0 0 0 1px rgb(16 185 129 / 0.35), 0 8px 24px -8px rgb(16 185 129 / 0.45)",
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
      },
      animation: {
        "fade-in": "fade-in 280ms cubic-bezier(0.16, 1, 0.3, 1)",
        sweep: "sweep 1.6s cubic-bezier(0.65, 0, 0.35, 1) 250ms 1 both",
        shimmer: "shimmer 1.4s ease-in-out infinite",
      },
    },
  },
  plugins: [themeVariables],
};
