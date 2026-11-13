import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { ApiError, apiRequest, UNAUTHORIZED_EVENT } from "../api/client";
import type { TwoFactorChallenge, User } from "../api/types";

interface AuthValue {
  user: User | null;
  loading: boolean;
  sessionExpired: boolean;
  /** Logs in, or returns a challenge when the account needs the code from an authenticator app. */
  login: (email: string, password: string) => Promise<string | null>;
  loginWithCode: (challenge: string, code: string) => Promise<void>;
  logout: () => Promise<void>;
  setUser: (user: User) => void;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);
  const userRef = useRef<User | null>(null);
  userRef.current = user;

  useEffect(() => {
    // Already logged in from an earlier visit? The HttpOnly cookie decides; we just ask.
    apiRequest<User>("/auth/me")
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setLoading(false));

    const onUnauthorized = () => {
      if (userRef.current !== null) setSessionExpired(true);
      setUser(null);
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const answer = await apiRequest<User | TwoFactorChallenge>("/auth/login", { method: "POST", body: { email, password } });
    if ("two_factor_required" in answer) return answer.challenge;
    setSessionExpired(false);
    setUser(answer);
    return null;
  }, []);

  const loginWithCode = useCallback(async (challenge: string, code: string) => {
    const loggedIn = await apiRequest<User>("/auth/login/2fa", { method: "POST", body: { challenge, code } });
    setSessionExpired(false);
    setUser(loggedIn);
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiRequest<void>("/auth/logout", { method: "POST" });
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) throw error; // already logged out is fine
    }
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({ user, loading, sessionExpired, login, loginWithCode, logout, setUser }),
    [user, loading, sessionExpired, login, loginWithCode, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (value === null) throw new Error("useAuth must be used inside <AuthProvider>");
  return value;
}
