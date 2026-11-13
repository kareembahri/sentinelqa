import { useState, type FormEvent } from "react";

import { ApiError, apiRequest } from "../api/client";
import { isAdmin, ROLES, type Role, type User } from "../api/types";
import { useApi } from "../api/useApi";
import { useAuth } from "../auth/AuthContext";
import { TwoFactorCard } from "../components/TwoFactorCard";
import { buttonClass, Card, ErrorBox, inputClass, labelClass, PageHeader, secondaryButtonClass, selectClass, Spinner } from "../components/ui";
import { formatDateTime } from "../lib/format";

const ROLE_HELP: Record<Role, string> = {
  viewer: "Can read targets, scans, findings and test results.",
  tester: "Viewer rights, plus: add targets, start and cancel scans, record verdicts.",
  admin: "Tester rights, plus: manage users and read the activity log.",
};
export const MIN_PASSWORD = 12;

function isLocked(user: User): boolean {
  return user.locked_until !== null && new Date(user.locked_until).getTime() > Date.now();
}

function AddUserForm({ onAdded }: { onAdded: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const created = await apiRequest<User>("/users", { method: "POST", body: { email: email.trim(), password, role } });
      setDone(`${created.email} can now log in as ${created.role}.`);
      setEmail("");
      onAdded();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not add the user.");
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  return (
    <form onSubmit={onSubmit} className="grid gap-4 border-t border-slate-100 pt-4 sm:grid-cols-3">
      <div>
        <label htmlFor="new-email" className={labelClass}>Email</label>
        <input id="new-email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} className={inputClass} />
      </div>
      <div>
        <label htmlFor="new-password" className={labelClass}>Password</label>
        <input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} className={inputClass} />
        <p className="mt-1 text-xs text-slate-500">At least {MIN_PASSWORD} characters. Give it to the person privately.</p>
      </div>
      <div>
        <label htmlFor="new-role" className={labelClass}>Role</label>
        <select id="new-role" value={role} onChange={(e) => setRole(e.target.value as Role)} className={`${selectClass} sm:w-full`}>
          {ROLES.map((value) => <option key={value} value={value}>{value}</option>)}
        </select>
      </div>
      {error && <div className="sm:col-span-3"><ErrorBox message={error} /></div>}
      {done && <p role="status" className="text-sm text-emerald-700 sm:col-span-3">{done}</p>}
      <div className="sm:col-span-3">
        <button type="submit" disabled={busy || !email.trim() || password.length < MIN_PASSWORD} className={buttonClass}>{busy ? "Adding…" : "Add user"}</button>
      </div>
    </form>
  );
}

function UsersCard({ me }: { me: User }) {
  const users = useApi<User[]>("/users?limit=200");
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const update = async (target: User, change: Record<string, unknown>) => {
    setBusyId(target.id);
    setError(null);
    try {
      await apiRequest<User>(`/users/${target.id}`, { method: "PATCH", body: change });
      users.reload();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not update the user.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card title="Users">
      <p className="mb-4 text-sm text-slate-500">Changing a role or deactivating someone ends their current session.</p>
      {users.loading && !users.data && <Spinner label="Loading users" />}
      {users.error && <ErrorBox message={users.error.message} onRetry={users.reload} />}
      {error && <div className="mb-4"><ErrorBox message={error} /></div>}
      {users.data && (
        <div className="mb-4 overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-sm">
            <thead className="text-left text-xs font-medium text-slate-500">
              <tr>
                <th scope="col" className="py-2 pr-4">Person</th>
                <th scope="col" className="py-2 pr-4">Role</th>
                <th scope="col" className="py-2 pr-4">Status</th>
                <th scope="col" className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.data.map((person) => {
                const self = person.id === me.id;
                return (
                  <tr key={person.id}>
                    <td className="py-2 pr-4 text-slate-900">
                      {person.display_name ? (
                        <>
                          <span className="block font-medium">{person.display_name}</span>
                          <span className="text-xs text-slate-500">{person.email}</span>
                        </>
                      ) : person.email}
                      {self && <span className="ml-2 text-xs text-slate-500">(you)</span>}
                    </td>
                    <td className="py-2 pr-4">
                      <label htmlFor={`role-${person.id}`} className="sr-only">Role of {person.email}</label>
                      <select id={`role-${person.id}`} value={person.role} disabled={self || busyId === person.id}
                        onChange={(e) => update(person, { role: e.target.value })} className={selectClass}>
                        {ROLES.map((value) => <option key={value} value={value}>{value}</option>)}
                      </select>
                    </td>
                    <td className="py-2 pr-4">
                      {!person.is_active ? <span className="text-amber-700">Not active (new request or switched off)</span> : isLocked(person) ? <span className="text-amber-700">Locked until {formatDateTime(person.locked_until)}</span> : <span className="text-emerald-700">Active</span>}
                    </td>
                    <td className="flex flex-wrap gap-2 py-2">
                      {isLocked(person) && (
                        <button type="button" disabled={busyId === person.id} onClick={() => update(person, { unlock: true })} className={secondaryButtonClass}>Unlock</button>
                      )}
                      {person.totp_enabled && (
                        <button type="button" disabled={busyId === person.id} onClick={() => update(person, { reset_two_factor: true })}
                          title="For a lost phone: they log in with the password and can set it up again" className={secondaryButtonClass}>
                          Reset 2FA
                        </button>
                      )}
                      {!self && (
                        <button type="button" disabled={busyId === person.id} onClick={() => update(person, { is_active: !person.is_active })} className={secondaryButtonClass}>
                          {person.is_active ? "Deactivate" : "Approve"}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <AddUserForm onAdded={users.reload} />
    </Card>
  );
}

function NameForm({ user }: { user: User }) {
  const { setUser } = useAuth();
  const [name, setName] = useState(user.display_name ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const unchanged = name.trim() === (user.display_name ?? "");

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      const updated = await apiRequest<User>("/auth/me", { method: "PATCH", body: { display_name: name.trim() } });
      setUser(updated);
      setName(updated.display_name ?? "");
      setSaved(true);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save your name.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={onSubmit} className="mt-4 border-t border-slate-100 pt-4">
      <label htmlFor="display-name" className={labelClass}>Your name (shown on reports)</label>
      <div className="flex flex-col gap-2 sm:flex-row">
        <input id="display-name" maxLength={100} value={name} onChange={(e) => { setName(e.target.value); setSaved(false); }}
          placeholder="For example: Kareem Bahri" className={inputClass} />
        <button type="submit" disabled={busy || unchanged} className={buttonClass}>{busy ? "Saving…" : "Save"}</button>
      </div>
      <p className="mt-1 text-xs text-slate-500">Reports show this name instead of your email. Leave it empty to show "a SentinelQA user".</p>
      {error && <div className="mt-2"><ErrorBox message={error} /></div>}
      {saved && <p role="status" className="mt-2 text-sm text-emerald-700">Saved.</p>}
    </form>
  );
}

export function SettingsPage() {
  const { user } = useAuth();
  if (!user) return null;
  return (
    <>
      <PageHeader title="Settings" />
      <div className="space-y-6">
        <Card title="Your account">
          <dl className="grid gap-4 sm:grid-cols-3">
            <div><dt className="text-xs font-medium text-slate-500">Email</dt><dd className="mt-1 break-all text-sm">{user.email}</dd></div>
            <div><dt className="text-xs font-medium text-slate-500">Role</dt><dd className="mt-1 text-sm capitalize">{user.role}</dd></div>
            <div><dt className="text-xs font-medium text-slate-500">Member since</dt><dd className="mt-1 text-sm">{formatDateTime(user.created_at)}</dd></div>
          </dl>
          <p className="mt-4 text-sm text-slate-600">{ROLE_HELP[user.role]}</p>
          <NameForm user={user} />
          <p className="mt-2 text-xs text-slate-500">Sessions end after 60 minutes (the default) or when you log out. Changing your password is not available in the dashboard yet.</p>
        </Card>
        <TwoFactorCard user={user} />
        {isAdmin(user) && <UsersCard me={user} />}
      </div>
    </>
  );
}
