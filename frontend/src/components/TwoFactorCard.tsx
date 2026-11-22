import QRCode from "qrcode";
import { useEffect, useState, type FormEvent } from "react";

import { ApiError, apiRequest } from "../api/client";
import type { User } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { PasswordInput } from "./PasswordInput";
import { buttonClass, Card, ErrorBox, inputClass, labelClass, secondaryButtonClass } from "./ui";

interface Setup {
  secret: string;
  otpauth_uri: string;
}

/** The QR code an authenticator app scans, drawn in the browser (nothing is sent to other sites). */
function QrCode({ text }: { text: string }) {
  const [svg, setSvg] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    QRCode.toString(text, { type: "svg", margin: 1, errorCorrectionLevel: "M" })
      .then((markup) => !cancelled && setSvg(markup))
      .catch(() => !cancelled && setSvg(null));
    return () => {
      cancelled = true;
    };
  }, [text]);
  if (!svg) return <div className="h-44 w-44 animate-pulse rounded-md bg-slate-200/70" aria-hidden />;
  return (
    <img
      src={`data:image/svg+xml;utf8,${encodeURIComponent(svg)}`}
      alt="QR code to scan with your authenticator app"
      className="h-44 w-44 rounded-md bg-white p-2 ring-1 ring-slate-200"
    />
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div role="status" className="space-y-4">
      <p className="text-sm font-medium text-emerald-700">Two-factor login is on.</p>
      <div className="rounded-md border border-amber-300/70 bg-amber-50 p-4">
        <p className="text-sm font-medium text-amber-900">Save these recovery codes now</p>
        <p className="mt-1 text-xs text-amber-800">
          Each one works once if you lose your phone. They will not be shown again. Keep them somewhere safe, not on this computer only.
        </p>
        <ul className="mt-3 grid grid-cols-2 gap-2 font-mono text-sm text-slate-900 sm:grid-cols-5" aria-label="Recovery codes">
          {codes.map((code) => <li key={code} className="rounded-md bg-panel px-2 py-1 text-center ring-1 ring-slate-200">{code}</li>)}
        </ul>
      </div>
      <button type="button" onClick={onDone} className={buttonClass}>I have saved them</button>
    </div>
  );
}

/** Turn two-factor login on (scan a QR code, type one code) or off (password + code). */
export function TwoFactorCard({ user }: { user: User }) {
  const { setUser } = useAuth();
  const [setup, setSetup] = useState<Setup | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : fallback);
    } finally {
      setBusy(false);
    }
  };

  const start = () => run(async () => {
    setSetup(await apiRequest<Setup>("/auth/2fa/setup", { method: "POST" }));
  }, "Could not start the setup.");

  const confirm = (event: FormEvent) => {
    event.preventDefault();
    return run(async () => {
      const answer = await apiRequest<{ recovery_codes: string[] }>("/auth/2fa/enable", { method: "POST", body: { code: code.trim() } });
      setRecovery(answer.recovery_codes);
      setSetup(null);
      setCode("");
    }, "Could not turn on two-factor login.");
  };

  const finish = () => {
    setRecovery(null);
    setUser({ ...user, totp_enabled: true });
  };

  const turnOff = (event: FormEvent) => {
    event.preventDefault();
    return run(async () => {
      await apiRequest<void>("/auth/2fa/disable", { method: "POST", body: { password, code: code.trim() } });
      setUser({ ...user, totp_enabled: false });
      setPassword("");
      setCode("");
    }, "Could not turn off two-factor login.");
  };

  return (
    <Card
      title="Two-factor login"
      action={
        <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${user.totp_enabled || recovery ? "bg-emerald-50 text-emerald-700 ring-emerald-300/70" : "bg-slate-100 text-slate-600 ring-slate-300/70"}`}>
          <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden />
          {user.totp_enabled || recovery ? "On" : "Off"}
        </span>
      }
    >
      {recovery ? (
        <RecoveryCodes codes={recovery} onDone={finish} />
      ) : user.totp_enabled ? (
        <form onSubmit={turnOff} className="space-y-4">
          <p className="text-sm text-slate-600">
            Logging in needs your password and a 6-digit code from your authenticator app. To turn it off, confirm with both.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="tf-password" className={labelClass}>Password</label>
              <PasswordInput tone="dashboard" id="tf-password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <div>
              <label htmlFor="tf-off-code" className={labelClass}>Code from the app (or a recovery code)</label>
              <input id="tf-off-code" autoComplete="one-time-code" maxLength={20} value={code} onChange={(e) => setCode(e.target.value)} className={inputClass} />
            </div>
          </div>
          {error && <ErrorBox message={error} />}
          <button type="submit" disabled={busy || !password || code.trim().length < 6} className={secondaryButtonClass}>Turn off two-factor login</button>
        </form>
      ) : setup ? (
        <form onSubmit={confirm} className="space-y-4">
          <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-600">
            <li>Open an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Authy…).</li>
            <li>Scan this QR code, or type the key below.</li>
            <li>Type the 6-digit code the app shows.</li>
          </ol>
          <div className="flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <QrCode text={setup.otpauth_uri} />
            <div className="min-w-0">
              <p className="text-xs text-slate-500">Key (if you cannot scan)</p>
              <code className="mt-1 block break-all rounded-md bg-slate-100 px-3 py-2 font-mono text-sm text-slate-900">{setup.secret}</code>
            </div>
          </div>
          <div className="max-w-xs">
            <label htmlFor="tf-code" className={labelClass}>6-digit code</label>
            <input id="tf-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              className={`${inputClass} text-center font-mono text-lg tracking-[0.3em]`} />
          </div>
          {error && <ErrorBox message={error} />}
          <div className="flex gap-3">
            <button type="submit" disabled={busy || code.length !== 6} className={buttonClass}>{busy ? "Checking…" : "Turn on"}</button>
            <button type="button" onClick={() => { setSetup(null); setCode(""); setError(null); }} className={secondaryButtonClass}>Cancel</button>
          </div>
        </form>
      ) : (
        <div className="space-y-4">
          <p className="text-sm text-slate-600">
            Add a second step to logging in: a 6-digit code from an app on your phone. Even if someone learns your password, they cannot log in without your phone.
          </p>
          {error && <ErrorBox message={error} />}
          <button type="button" onClick={start} disabled={busy} className={buttonClass}>Set up two-factor login</button>
        </div>
      )}
    </Card>
  );
}
