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
      keyframes: {
        "fade-in": { from: { opacity: "0", transform: "translateY(4px)" }, to: { opacity: "1", transform: "none" } },
      },
      animation: { "fade-in": "fade-in 180ms ease-out" },
    },
  },
  plugins: [themeVariables],
};
