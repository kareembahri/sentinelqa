import { useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";

import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { AuthLayout } from "../components/AuthLayout";
import { PasswordInput } from "../components/PasswordInput";
import { brandButtonClass as buttonClass, brandInputClass as inputClass, brandLabelClass as labelClass } from "../components/ui";
import { safeInternalPath } from "../lib/safePath";

export function LoginPage() {
  const { user, login, loginWithCode, sessionExpired } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = safeInternalPath((location.state as { from?: unknown } | null)?.from);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Set after a correct password when the account uses two-factor login.
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");

  if (user) return <Navigate to={from} replace />;

  const onSubmitCode = async (event: FormEvent) => {
    event.preventDefault();
    if (!challenge) return;
    setError(null);
    setBusy(true);
    try {
      await loginWithCode(challenge, code.trim());
      navigate(from, { replace: true });
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 429) {
        setError("Too many attempts. Wait a minute, then try again.");
      } else {
        setError(caught instanceof Error ? caught.message : "The code was not accepted.");
      }
    } finally {
      setCode("");
      setBusy(false);
    }
  };

  if (challenge) {
    return (
      <AuthLayout>
        <div className="rounded-2xl border border-white/[0.08] bg-surface p-7 shadow-2xl shadow-black/40">
          <h1 className="text-xl font-semibold text-slate-900">Enter your code</h1>
          <p className="mb-6 mt-1 text-sm leading-relaxed text-slate-500">
            Open your authenticator app and type the 6-digit code for SentinelQA. Lost your phone? Use one of your recovery codes.
          </p>
          <form onSubmit={onSubmitCode} className="space-y-4" noValidate>
            <div>
              <label htmlFor="code" className={labelClass}>Code</label>
              <input id="code" inputMode="text" autoComplete="one-time-code" autoFocus maxLength={20} value={code}
                onChange={(e) => setCode(e.target.value)} placeholder="123456"
                className={`${inputClass} text-center font-mono text-lg tracking-[0.3em]`} />
            </div>
            {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
            <button type="submit" disabled={busy || code.trim().length < 6} className={`${buttonClass} w-full py-2.5`}>
              {busy ? "Checking…" : "Verify and log in"}
            </button>
            <button type="button" onClick={() => { setChallenge(null); setError(null); }} className="w-full text-center text-sm text-slate-500 hover:underline">
              Back to email and password
            </button>
          </form>
        </div>
      </AuthLayout>
    );
  }

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const needsCode = await login(email.trim(), password);
      if (needsCode) setChallenge(needsCode);
      else navigate(from, { replace: true });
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
    <AuthLayout>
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
                <PasswordInput id="password" autoComplete="current-password" required value={password}
                  onChange={(e) => setPassword(e.target.value)} />
              </div>
              {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
              <button type="submit" disabled={busy || !email || !password} className={`${buttonClass} w-full py-2.5`}>
                {busy ? "Logging in…" : "Log in"}
              </button>
            </form>
          </div>
          <p className="mt-6 text-center text-sm text-ink-400">
            New here?{" "}
            <Link to="/register" className="font-medium text-accent-400 underline-offset-4 hover:underline">Create an account</Link>
          </p>
    </AuthLayout>
  );
}
