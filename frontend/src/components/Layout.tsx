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
  more: "M5 12h.01M12 12h.01M19 12h.01",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-3.5-3.5",
  logout: "M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H4",
};

interface NavItem {
  to: string;
  label: string;
  short: string; // the name under the icon on the phone tab bar
  icon: string;
  end: boolean;
  adminOnly: boolean;
  tab: boolean; // one of the four tabs on phones; the rest live under "More"
}

const NAV: NavItem[] = [
  { to: "/", label: "Overview", short: "Overview", icon: "overview", end: true, adminOnly: false, tab: true },
  { to: "/targets", label: "Targets", short: "Targets", icon: "targets", end: false, adminOnly: false, tab: true },
  { to: "/scans", label: "Scans", short: "Scans", icon: "scans", end: false, adminOnly: false, tab: true },
  { to: "/findings", label: "Findings", short: "Findings", icon: "findings", end: false, adminOnly: false, tab: true },
  { to: "/tests", label: "Test results", short: "Tests", icon: "tests", end: false, adminOnly: false, tab: false },
  { to: "/activity", label: "Activity log", short: "Activity", icon: "activity", end: false, adminOnly: true, tab: false },
  { to: "/settings", label: "Settings", short: "Settings", icon: "settings", end: false, adminOnly: false, tab: false },
];

function Icon({ name, className = "h-[18px] w-[18px]" }: { name: string; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={`shrink-0 ${className}`} fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={ICONS[name]} />
    </svg>
  );
}

function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <span className="relative grid h-8 w-8 place-items-center rounded-md bg-threat-600 shadow-threat">
        <svg viewBox="0 0 24 24" className="h-[17px] w-[17px] text-white" fill="none" stroke="currentColor" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" />
          <path d="M12 8v4M12 16h.01" />
        </svg>
      </span>
      <span className="text-base font-semibold tracking-tight text-slate-900">
        Sentinel<span className="text-red-600">QA</span>
      </span>
    </div>
  );
}

function Avatar({ name }: { name: string }) {
  return (
    <span className="grid h-8 w-8 shrink-0 place-items-center rounded-md bg-slate-200 font-mono text-sm font-semibold text-slate-900 ring-1 ring-slate-300" aria-hidden>
      {name.trim().charAt(0).toUpperCase() || "?"}
    </span>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [moreOpen, setMoreOpen] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [confirmingLogout, setConfirmingLogout] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const cancelLogout = useCallback(() => setConfirmingLogout(false), []);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const closePalette = useCallback(() => setPaletteOpen(false), []);
  const { theme, toggle: toggleTheme } = useTheme();
  const items = NAV.filter((item) => !item.adminOnly || isAdmin(user));
  const name = user?.display_name || user?.email || "";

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

  // The "More" sheet closes when you go to another page or press Escape.
  useEffect(() => setMoreOpen(false), [location.pathname]);
  useEffect(() => {
    if (!moreOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMoreOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [moreOpen]);

  // Each new page starts at the top.
  useEffect(() => {
    document.documentElement.scrollTop = 0;
  }, [location.pathname]);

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

  const moreActive = items.some((item) => !item.tab && location.pathname.startsWith(item.to));

  return (
    <div className="app-shell min-h-[100dvh]">
      {/* Computers: a full-height command rail on the left. */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 flex-col border-r border-slate-200 bg-rail px-3 pb-3 pt-4 lg:flex">
        <div className="px-2 pb-5"><Logo /></div>

        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          className="mb-4 flex w-full items-center gap-3 rounded-md border border-slate-200 bg-canvas px-3 py-2 text-sm text-slate-500 transition-colors hover:border-slate-300 hover:text-slate-800"
        >
          <Icon name="search" className="h-4 w-4" />
          <span className="flex-1 text-left">Search</span>
          <kbd className="rounded border border-slate-300 px-1.5 font-mono text-[11px] text-slate-500" aria-hidden>Ctrl K</kbd>
        </button>

        <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto" aria-label="Main">
          {items.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `group relative flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors duration-150 ${isActive ? "bg-slate-100 text-slate-900" : "text-slate-500 hover:bg-slate-100/70 hover:text-slate-900"}`
              }
            >
              {({ isActive }) => (
                <>
                  {/* The red bar marks the page you are on. */}
                  <span className={`absolute inset-y-1.5 left-0 w-[3px] rounded-r bg-threat-500 transition-opacity ${isActive ? "opacity-100" : "opacity-0"}`} aria-hidden />
                  <span className={isActive ? "text-red-600" : "text-slate-400 transition-colors group-hover:text-slate-600"}>
                    <Icon name={item.icon} />
                  </span>
                  {item.label}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="mt-3 rounded-md border border-slate-200 bg-panel p-3 text-sm">
          <div className="mb-3 flex items-center gap-3">
            <Avatar name={name} />
            <div className="min-w-0">
              {/* Your name when you have set one (Settings), so screenshots do not show your email. */}
              <p className="truncate font-medium text-slate-900" title={user?.email}>{name}</p>
              <p className="text-xs capitalize text-slate-500">{user?.role}</p>
            </div>
          </div>
          <div className="grid grid-cols-[1fr_auto] gap-2">
            <ThemeToggle className="justify-center" />
            <button
              type="button"
              onClick={() => setConfirmingLogout(true)}
              className="inline-flex min-h-[2.375rem] items-center justify-center rounded-md border border-slate-200 px-3 text-slate-600 transition-colors hover:border-red-300 hover:bg-red-50 hover:text-red-700"
            >
              Log out
            </button>
          </div>
          {logoutError && <p role="alert" className="mt-2 text-xs text-red-600">{logoutError}</p>}
        </div>
      </aside>

      {/* Phones and tablets: a slim top bar... */}
      <header className="pt-safe sticky top-0 z-30 border-b border-slate-200 bg-rail/90 backdrop-blur-xl lg:hidden">
        <div className="flex h-14 items-center justify-between px-4">
          <Logo />
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            aria-label="Search SentinelQA"
            className="grid h-10 w-10 place-items-center rounded-md text-slate-600 transition-colors hover:bg-slate-100 active:scale-95"
          >
            <Icon name="search" className="h-5 w-5" />
          </button>
        </div>
      </header>

      {/* ...and a tab bar at the bottom, where your thumb is. */}
      <nav
        aria-label="Quick"
        className="pb-safe fixed inset-x-0 bottom-0 z-30 flex items-stretch justify-between border-t border-slate-200 bg-rail/95 px-2 pt-1.5 backdrop-blur-xl lg:hidden"
      >
        {items.filter((item) => item.tab).map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) =>
              `relative flex flex-1 flex-col items-center justify-center gap-0.5 rounded-md py-1.5 text-[11px] font-medium transition-colors duration-150 active:scale-95 ${isActive ? "text-red-600" : "text-slate-500"}`
            }
          >
            <Icon name={item.icon} className="h-[22px] w-[22px]" />
            {item.short}
          </NavLink>
        ))}
        <button
          type="button"
          onClick={() => setMoreOpen(true)}
          aria-expanded={moreOpen}
          aria-controls="more-sheet"
          className={`flex flex-1 flex-col items-center justify-center gap-0.5 rounded-md py-1.5 text-[11px] font-medium transition-colors duration-150 active:scale-95 ${moreActive || moreOpen ? "text-red-600" : "text-slate-500"}`}
        >
          <Avatar name={name} />
          <span className="sr-only">Open the menu: </span>More
        </button>
      </nav>

      {moreOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 animate-fade-in bg-ink-950/50 backdrop-blur-sm" onClick={() => setMoreOpen(false)} aria-hidden />
          <div
            id="more-sheet"
            role="dialog"
            aria-modal="true"
            aria-label="Menu"
            className="pb-safe absolute inset-x-0 bottom-0 animate-sheet-up rounded-t-xl border-t border-slate-200 bg-rail px-4 pt-2 shadow-float"
          >
            <div className="mx-auto mb-3 h-1.5 w-10 rounded-full bg-slate-300" aria-hidden />
            <div className="mb-4 flex items-center gap-3 px-1">
              <Avatar name={name} />
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium text-slate-900">{name}</p>
                <p className="text-xs capitalize text-slate-500">{user?.role}</p>
              </div>
              <button type="button" onClick={() => setMoreOpen(false)} className="rounded-md px-3 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100">
                Close
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2">
              {items.filter((item) => !item.tab).map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex flex-col items-center gap-2 rounded-md border px-2 py-4 text-xs font-medium transition-colors active:scale-95 ${isActive ? "border-threat-500/50 bg-threat-500/10 text-red-600" : "border-slate-200 bg-panel text-slate-700"}`
                  }
                >
                  <Icon name={item.icon} className="h-6 w-6" />
                  {item.label}
                </NavLink>
              ))}
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 pb-2">
              <ThemeToggle className="w-full justify-center" />
              <button
                type="button"
                onClick={() => { setMoreOpen(false); setConfirmingLogout(true); }}
                className="inline-flex min-h-[2.5rem] items-center justify-center gap-2 rounded-md border border-red-300 bg-red-50 px-3 text-sm font-medium text-red-700"
              >
                <Icon name="logout" className="h-4 w-4" />
                Log out
              </button>
            </div>
          </div>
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

      <main className="pb-tabbar min-w-0 px-4 pt-5 sm:px-6 lg:pb-12 lg:pl-[17rem] lg:pr-8 lg:pt-8">
        <div key={location.pathname} className="mx-auto max-w-7xl animate-fade-in">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
