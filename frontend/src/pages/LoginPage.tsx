import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { buttonClass, inputClass, labelClass } from "../components/ui";
import { safeInternalPath } from "../lib/safePath";

export function LoginPage() {
  const { user, login, sessionExpired } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = safeInternalPath((location.state as { from?: unknown } | null)?.from);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to={from} replace />;

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email.trim(), password);
      navigate(from, { replace: true });
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 429) {
        setError("Too many login attempts. Wait a minute, then try again.");
      } else if (caught instanceof ApiError && caught.status === 401) {
        setError("Invalid email or password. After 5 wrong attempts the account is locked for 15 minutes.");
      } else {
        setError(caught instanceof Error ? caught.message : "Login failed.");
      }
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  return (
    <div className="grid min-h-screen bg-ink-950 lg:grid-cols-[1.1fr_1fr]">
      {/* Left: what SentinelQA is. Hidden on phones, where the form comes first. */}
      <aside className="relative hidden overflow-hidden border-r border-white/[0.06] p-12 lg:flex lg:flex-col lg:justify-between">
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(rgb(148_163_184/0.16)_1px,transparent_1px)] [background-size:22px_22px] [mask-image:radial-gradient(ellipse_at_30%_40%,black,transparent_70%)]" aria-hidden />
        <Radar />
        <div className="relative flex items-center gap-2.5">
          <span className="grid h-9 w-9 place-items-center rounded-lg bg-accent-500/15 ring-1 ring-inset ring-accent-400/30">
            <img src="/favicon.svg" alt="" className="h-5 w-5" />
          </span>
          <span className="text-lg font-semibold tracking-tight text-white">SentinelQA</span>
        </div>
        <div className="relative max-w-md">
          <p className="text-3xl font-semibold leading-tight tracking-tight text-white">
            Test a website the way a careful tester would, and keep proof of everything you find.
          </p>
          <p className="mt-4 text-[0.9375rem] leading-relaxed text-ink-400">
            Crawls every page, runs real browser tests and security checks, and keeps what is proven apart from what is only suspected.
          </p>
        </div>
        <p className="relative text-xs text-ink-500">Only test websites you own or have written permission to test.</p>
      </aside>

      {/* Right: the login form. */}
      <main className="flex items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-sm animate-fade-in">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <span className="grid h-9 w-9 place-items-center rounded-lg bg-accent-500/15 ring-1 ring-inset ring-accent-400/30">
              <img src="/favicon.svg" alt="" className="h-5 w-5" />
            </span>
            <span className="text-lg font-semibold tracking-tight text-white">SentinelQA</span>
          </div>
          <div className="rounded-2xl border border-white/[0.08] bg-surface p-7 shadow-2xl shadow-black/40">
            <h1 className="text-xl font-semibold text-slate-900">Log in</h1>
            <p className="mb-6 mt-1 text-sm text-slate-500">Welcome back to your security &amp; QA dashboard.</p>
            {sessionExpired && (
              <p role="status" className="mb-4 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800">
                Your session ended. Please log in again.
              </p>
            )}
            <form onSubmit={onSubmit} className="space-y-4" noValidate>
              <div>
                <label htmlFor="email" className={labelClass}>Email</label>
                <input id="email" type="email" autoComplete="username" required value={email}
                  onChange={(e) => setEmail(e.target.value)} className={inputClass} />
              </div>
              <div>
                <label htmlFor="password" className={labelClass}>Password</label>
                <input id="password" type="password" autoComplete="current-password" required value={password}
                  onChange={(e) => setPassword(e.target.value)} className={inputClass} />
              </div>
              {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
              <button type="submit" disabled={busy || !email || !password} className={`${buttonClass} w-full py-2.5`}>
                {busy ? "Logging in…" : "Log in"}
              </button>
            </form>
          </div>
        </div>
      </main>
    </div>
  );
}

/** Quiet radar rings behind the welcome text: the product scans, so the art does too. */
function Radar() {
  return (
    <svg viewBox="0 0 400 400" className="pointer-events-none absolute -bottom-44 -right-44 h-[540px] w-[540px] text-accent-400 opacity-80" aria-hidden>
      <g fill="none" stroke="currentColor">
        <circle cx="200" cy="200" r="60" strokeOpacity="0.22" />
        <circle cx="200" cy="200" r="110" strokeOpacity="0.15" />
        <circle cx="200" cy="200" r="160" strokeOpacity="0.1" />
        <circle cx="200" cy="200" r="198" strokeOpacity="0.06" />
        <path d="M200 0v400M0 200h400" strokeOpacity="0.06" />
      </g>
      <g className="origin-center animate-[spin_9s_linear_infinite] motion-reduce:animate-none" style={{ transformOrigin: "200px 200px" }}>
        <path d="M200 200 L200 2 A198 198 0 0 1 340 60 Z" fill="url(#sweep)" />
      </g>
      <circle cx="268" cy="142" r="4" fill="currentColor" fillOpacity="0.8" />
      <circle cx="150" cy="262" r="3" fill="#f59e0b" fillOpacity="0.8" />
      <defs>
        <linearGradient id="sweep" x1="200" y1="0" x2="300" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="currentColor" stopOpacity="0" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0.22" />
        </linearGradient>
      </defs>
    </svg>
  );
}
