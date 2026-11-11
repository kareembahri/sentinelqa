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
    <div className="flex min-h-screen items-center justify-center bg-ink-900 px-4">
      <div className="w-full max-w-sm animate-fade-in rounded-xl bg-surface p-6 shadow-xl">
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900"><img src="/favicon.svg" alt="" className="h-7 w-7" />SentinelQA</h1>
        <p className="mb-6 text-sm text-slate-500">Log in to the security &amp; QA dashboard</p>
        {sessionExpired && (
          <p role="status" className="mb-4 rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800">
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
          {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
          <button type="submit" disabled={busy || !email || !password} className={`${buttonClass} w-full`}>
            {busy ? "Logging in…" : "Log in"}
          </button>
        </form>
      </div>
    </div>
  );
}
