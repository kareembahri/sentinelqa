import { useState, type FormEvent } from "react";
import { Link, Navigate } from "react-router-dom";

import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { AuthLayout } from "../components/AuthLayout";
import { PasswordInput } from "../components/PasswordInput";
import { brandButtonClass as buttonClass, brandInputClass as inputClass, brandLabelClass as labelClass } from "../components/ui";
import { MIN_PASSWORD } from "./SettingsPage";

/**
 * Ask for an account. It starts switched off and can only read results (viewer) until an
 * admin approves it in Settings: SentinelQA can attack websites, so strangers must not be
 * able to start scans or read attack details.
 */
export function RegisterPage() {
  const { user } = useAuth();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  const mismatch = repeat.length > 0 && password !== repeat;
  const ready = name.trim() && email.trim() && password.length >= MIN_PASSWORD && password === repeat;

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const answer = await apiRequest<{ detail: string }>("/auth/register", {
        method: "POST",
        body: { display_name: name.trim(), email: email.trim(), password },
      });
      setSent(answer.detail);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 429) {
        setError("Too many requests from this network. Try again in an hour.");
      } else {
        setError(caught instanceof Error ? caught.message : "The request could not be sent.");
      }
    } finally {
      setPassword("");
      setRepeat("");
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <div className="rounded-2xl border border-white/[0.08] bg-surface p-7 shadow-2xl shadow-black/40">
        {sent ? (
          <div role="status">
            <h1 className="text-xl font-semibold text-slate-900">Request sent</h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">{sent}</p>
            <Link to="/login" className={`${buttonClass} mt-6 w-full py-2.5`}>Back to log in</Link>
          </div>
        ) : (
          <>
            <h1 className="text-xl font-semibold text-slate-900">Create an account</h1>
            <p className="mb-6 mt-1 text-sm leading-relaxed text-slate-500">
              New accounts can follow scans and read results. An administrator approves each one first.
            </p>
            <form onSubmit={onSubmit} className="space-y-4" noValidate>
              <div>
                <label htmlFor="reg-name" className={labelClass}>Your name</label>
                <input id="reg-name" autoComplete="name" maxLength={100} value={name}
                  onChange={(e) => setName(e.target.value)} className={inputClass} />
              </div>
              <div>
                <label htmlFor="reg-email" className={labelClass}>Email</label>
                <input id="reg-email" type="email" autoComplete="email" value={email}
                  onChange={(e) => setEmail(e.target.value)} className={inputClass} />
              </div>
              <div>
                <label htmlFor="reg-password" className={labelClass}>Password</label>
                <PasswordInput id="reg-password" autoComplete="new-password" value={password}
                  onChange={(e) => setPassword(e.target.value)} aria-describedby="reg-password-hint" />
                <p id="reg-password-hint" className="mt-1 text-xs text-slate-500">At least {MIN_PASSWORD} characters.</p>
              </div>
              <div>
                <label htmlFor="reg-repeat" className={labelClass}>Repeat the password</label>
                <PasswordInput id="reg-repeat" autoComplete="new-password" value={repeat}
                  onChange={(e) => setRepeat(e.target.value)} />
                {mismatch && <p className="mt-1 text-xs text-red-700">The passwords do not match.</p>}
              </div>
              {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
              <button type="submit" disabled={busy || !ready} className={`${buttonClass} w-full py-2.5`}>
                {busy ? "Sending…" : "Request an account"}
              </button>
            </form>
          </>
        )}
      </div>
      <p className="mt-6 text-center text-sm text-ink-400">
        Already have an account?{" "}
        <Link to="/login" className="font-medium text-accent-400 underline-offset-4 hover:underline">Log in</Link>
      </p>
    </AuthLayout>
  );
}
