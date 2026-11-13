import { useCallback, useEffect, useMemo, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";

import { canEdit, isAdmin } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { ThemeToggle, useTheme } from "../lib/theme";
import { CommandPalette, type PaletteItem } from "./CommandPalette";
import { ConfirmDialog } from "./ConfirmDialog";

// Simple line icons (24x24), drawn inline so the dashboard loads nothing from other sites.
const ICONS: Record<string, string> = {
  overview: "M4 13h6V4H4zM14 20h6v-9h-6zM14 4v4h6V4zM4 20h6v-3H4z",
  targets: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12h.01",
  scans: "M3 12h3l3-7 4 14 3-7h5",
  findings: "M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3zM12 8v4M12 16h.01",
  tests: "M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3M7.5 15h9",
  activity: "M12 7v5l3 2M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
  settings: "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4",
};

const NAV = [
  { to: "/", label: "Overview", icon: "overview", end: true, adminOnly: false },
  { to: "/targets", label: "Targets", icon: "targets", end: false, adminOnly: false },
  { to: "/scans", label: "Scans", icon: "scans", end: false, adminOnly: false },
  { to: "/findings", label: "Findings", icon: "findings", end: false, adminOnly: false },
  { to: "/tests", label: "Test results", icon: "tests", end: false, adminOnly: false },
  { to: "/activity", label: "Activity log", icon: "activity", end: false, adminOnly: true },
  { to: "/settings", label: "Settings", icon: "settings", end: false, adminOnly: false },
];

function NavIcon({ name }: { name: string }) {
  return (
    <svg viewBox="0 0 24 24" className="h-[18px] w-[18px] shrink-0" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={ICONS[name]} />
    </svg>
  );
}

function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <span className="grid h-8 w-8 place-items-center rounded-lg bg-accent-500/15 ring-1 ring-inset ring-accent-400/30">
        <svg viewBox="0 0 24 24" className="h-[18px] w-[18px] text-accent-400" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" />
          <path d="M9 12l2 2 4-4" />
        </svg>
      </span>
      <span className="text-[1.0625rem] font-semibold tracking-tight text-white">SentinelQA</span>
    </div>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [confirmingLogout, setConfirmingLogout] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const cancelLogout = useCallback(() => setConfirmingLogout(false), []);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const closePalette = useCallback(() => setPaletteOpen(false), []);
  const { theme, toggle: toggleTheme } = useTheme();

  // Ctrl + K (Cmd + K on a Mac) opens the search box from anywhere.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const paletteItems = useMemo<PaletteItem[]>(() => {
    const pages: PaletteItem[] = NAV.filter((item) => !item.adminOnly || isAdmin(user)).map((item) => ({
      id: `page-${item.to}`, label: item.label, hint: "Page", group: "Go to" as const, run: () => navigate(item.to),
    }));
    const actions: PaletteItem[] = [
      ...(canEdit(user)
        ? [{ id: "new-scan", label: "Start a scan", hint: "Scans", group: "Actions" as const, run: () => navigate("/scans") }]
        : []),
      {
        id: "theme", label: theme === "dark" ? "Switch to light mode" : "Switch to dark mode", hint: "Appearance",
        group: "Actions", run: toggleTheme,
      },
      { id: "logout", label: "Log out", hint: "Account", group: "Actions", run: () => setConfirmingLogout(true) },
    ];
    return [...pages, ...actions];
  }, [user, navigate, theme, toggleTheme]);

  const onLogout = async () => {
    setLogoutError(null);
    setLoggingOut(true);
    try {
      await logout();
      navigate("/login", { replace: true });
    } catch (error) {
      setConfirmingLogout(false);
      setLogoutError(error instanceof Error ? error.message : "Logout failed");
    } finally {
      setLoggingOut(false);
    }
  };

  const search = (
    <button
      type="button"
      onClick={() => setPaletteOpen(true)}
      className="flex w-full items-center gap-3 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-ink-400 transition-colors hover:bg-white/[0.06] hover:text-ink-200"
    >
      <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" aria-hidden>
        <circle cx="11" cy="11" r="7" />
        <path d="M20 20l-3.5-3.5" />
      </svg>
      <span className="flex-1 text-left">Search</span>
      <kbd className="rounded border border-white/15 px-1.5 font-sans text-[11px] text-ink-400" aria-hidden>Ctrl K</kbd>
    </button>
  );

  const links = (
    <nav className="flex flex-col gap-0.5" aria-label="Main">
      {NAV.filter((item) => !item.adminOnly || isAdmin(user)).map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          onClick={() => setMenuOpen(false)}
          className={({ isActive }) =>
            `group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors duration-150 focus-visible:outline-offset-[-2px] ${isActive ? "bg-white/[0.06] text-white" : "text-ink-400 hover:bg-white/[0.04] hover:text-ink-100"}`
          }
        >
          {({ isActive }) => (
            <>
              {/* The emerald bar marks the page you are on. */}
              <span className={`absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-accent-400 transition-opacity duration-200 ${isActive ? "opacity-100" : "opacity-0"}`} aria-hidden />
              <span className={isActive ? "text-accent-400" : "text-ink-500 transition-colors group-hover:text-ink-300"}>
                <NavIcon name={item.icon} />
              </span>
              {item.label}
            </>
          )}
        </NavLink>
      ))}
    </nav>
  );

  const account = (
    <div className="border-t border-white/[0.06] pt-4 text-sm">
      <div className="mb-3 flex items-center gap-3">
        <span className="grid h-9 w-9 shrink-0 place-items-center rounded-full bg-gradient-to-br from-accent-400 to-accent-700 text-sm font-semibold text-white" aria-hidden>
          {(user?.display_name || user?.email || "?").trim().charAt(0).toUpperCase()}
        </span>
        <div className="min-w-0">
          {/* Your name when you have set one (Settings), so screenshots do not show your email. */}
          <p className="truncate font-medium text-ink-100" title={user?.email}>{user?.display_name || user?.email}</p>
          <p className="text-xs capitalize text-ink-400">{user?.role}</p>
        </div>
      </div>
      <div className="flex flex-col gap-2">
        <ThemeToggle className="w-full justify-center" />
        <button type="button" onClick={() => setConfirmingLogout(true)} className="w-full rounded-lg border border-white/10 px-3 py-1.5 text-ink-300 transition-colors hover:bg-white/[0.05] hover:text-white">
          Log out
        </button>
      </div>
      {logoutError && <p role="alert" className="mt-2 text-xs text-red-300">{logoutError}</p>}
    </div>
  );

  return (
    <div className="min-h-screen lg:flex">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col justify-between border-r border-white/[0.06] bg-ink-950 bg-gradient-to-b from-ink-900 to-ink-950 p-4 lg:flex">
        <div className="space-y-6">
          <Logo />
          {search}
          {links}
        </div>
        {account}
      </aside>

      {/* Phone / tablet top bar */}
      <header className="sticky top-0 z-30 flex items-center justify-between border-b border-white/[0.06] bg-ink-950/85 px-4 py-3 backdrop-blur-md lg:hidden">
        <Logo />
        <button
          type="button"
          onClick={() => setMenuOpen((open) => !open)}
          aria-expanded={menuOpen}
          aria-controls="mobile-menu"
          className="rounded-lg border border-white/10 px-3 py-1.5 text-sm text-ink-200 transition-colors hover:bg-white/[0.05]"
        >
          {menuOpen ? "Close" : "Menu"}
        </button>
      </header>
      {menuOpen && (
        <div id="mobile-menu" className="sticky top-[57px] z-20 animate-fade-in space-y-4 border-b border-white/[0.06] bg-ink-950/95 px-4 pb-4 pt-2 backdrop-blur-md lg:hidden">
          {search}
          {links}
          {account}
        </div>
      )}

      <CommandPalette open={paletteOpen} onClose={closePalette} items={paletteItems} />

      {confirmingLogout && (
        <ConfirmDialog
          title="Log out of SentinelQA?"
          confirmLabel="Log out"
          busyLabel="Logging out…"
          busy={loggingOut}
          onConfirm={onLogout}
          onCancel={cancelLogout}
        >
          You will need your email and password to log in again. Scans that are running keep going.
        </ConfirmDialog>
      )}

      <main className="min-w-0 flex-1 px-4 py-8 sm:px-6 lg:px-10 lg:py-10">
        <div key={location.pathname} className="mx-auto max-w-7xl animate-fade-in">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
