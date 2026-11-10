import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

import { isAdmin } from "../api/types";
import { useAuth } from "../auth/AuthContext";

const NAV = [
  { to: "/", label: "Overview", end: true, adminOnly: false },
  { to: "/targets", label: "Targets", end: false, adminOnly: false },
  { to: "/scans", label: "Scans", end: false, adminOnly: false },
  { to: "/findings", label: "Findings", end: false, adminOnly: false },
  { to: "/tests", label: "Test results", end: false, adminOnly: false },
  { to: "/activity", label: "Activity log", end: false, adminOnly: true },
  { to: "/settings", label: "Settings", end: false, adminOnly: false },
];

function Logo() {
  return (
    <div className="flex items-center gap-2">
      <svg viewBox="0 0 24 24" className="h-6 w-6 text-emerald-400" fill="none" stroke="currentColor" strokeWidth={2} aria-hidden>
        <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" />
        <path d="M9 12l2 2 4-4" />
      </svg>
      <span className="text-lg font-semibold tracking-tight text-white">SentinelQA</span>
    </div>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);

  const onLogout = async () => {
    setLogoutError(null);
    try {
      await logout();
      navigate("/login", { replace: true });
    } catch (error) {
      setLogoutError(error instanceof Error ? error.message : "Logout failed");
    }
  };

  const links = (
    <nav className="flex flex-col gap-1" aria-label="Main">
      {NAV.filter((item) => !item.adminOnly || isAdmin(user)).map((item) => (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          onClick={() => setMenuOpen(false)}
          className={({ isActive }) =>
            `rounded-md px-3 py-2 text-sm font-medium ${isActive ? "bg-slate-800 text-white" : "text-slate-300 hover:bg-slate-800/60 hover:text-white"}`
          }
        >
          {item.label}
        </NavLink>
      ))}
    </nav>
  );

  const account = (
    <div className="border-t border-slate-800 pt-4 text-sm">
      <p className="truncate text-slate-200" title={user?.email}>{user?.email}</p>
      <p className="mb-3 text-xs capitalize text-slate-400">{user?.role}</p>
      <button type="button" onClick={onLogout} className="w-full rounded-md border border-slate-700 px-3 py-1.5 text-slate-200 hover:bg-slate-800">
        Log out
      </button>
      {logoutError && <p role="alert" className="mt-2 text-xs text-red-300">{logoutError}</p>}
    </div>
  );

  return (
    <div className="min-h-screen lg:flex">
      {/* Desktop sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col justify-between bg-slate-900 p-4 lg:flex">
        <div className="space-y-8">
          <Logo />
          {links}
        </div>
        {account}
      </aside>

      {/* Phone / tablet top bar */}
      <header className="flex items-center justify-between bg-slate-900 px-4 py-3 lg:hidden">
        <Logo />
        <button
          type="button"
          onClick={() => setMenuOpen((open) => !open)}
          aria-expanded={menuOpen}
          aria-controls="mobile-menu"
          className="rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-200"
        >
          {menuOpen ? "Close" : "Menu"}
        </button>
      </header>
      {menuOpen && (
        <div id="mobile-menu" className="space-y-4 bg-slate-900 px-4 pb-4 lg:hidden">
          {links}
          {account}
        </div>
      )}

      <main className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8">
        <Outlet />
      </main>
    </div>
  );
}
