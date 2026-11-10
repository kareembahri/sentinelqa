import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, apiRequest, isAbortError } from "./client";

interface ApiState<T> {
  data?: T;
  error?: ApiError;
  loading: boolean;
}

/**
 * Load `path` from the API. `refreshMs(data)` may return a delay to load it again
 * (used to follow running scans); return null to stop. Pass path = null to skip loading.
 */
export function useApi<T>(path: string | null, refreshMs?: (data: T) => number | null) {
  const [state, setState] = useState<ApiState<T>>({ loading: path !== null });
  const [attempt, setAttempt] = useState(0);
  const refresh = useRef(refreshMs);
  refresh.current = refreshMs;

  useEffect(() => {
    if (path === null) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let stopped = false;

    const load = async () => {
      try {
        const data = await apiRequest<T>(path, { signal: controller.signal });
        if (stopped) return;
        setState({ data, loading: false });
        const delay = refresh.current?.(data);
        if (delay) timer = window.setTimeout(load, delay);
      } catch (error) {
        if (stopped || isAbortError(error)) return;
        const apiError = error instanceof ApiError ? error : new ApiError(0, String(error));
        setState((previous) => ({ data: previous.data, error: apiError, loading: false }));
      }
    };

    setState((previous) => ({ ...previous, loading: true }));
    void load();
    return () => {
      stopped = true;
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [path, attempt]);

  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  return { ...state, reload };
}
