import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";

import type { Scan, ScanType, Target } from "../api/types";
import { useApi } from "../api/useApi";

/**
 * Scan selection shared by the Findings and Test results pages. The chosen scan
 * lives in the address (?scan=...), so a page can be bookmarked or shared.
 * With no choice yet, the newest completed scan of that type is used.
 */
export function useScanPicker(type: ScanType) {
  const [params, setParams] = useSearchParams();
  const scans = useApi<Scan[]>(`/scans?type=${type}&limit=200`);
  const targets = useApi<Target[]>("/targets?limit=200");
  const targetNames = useMemo(() => new Map((targets.data ?? []).map((t) => [t.id, t.name])), [targets.data]);

  const requested = params.get("scan");
  const fallback = scans.data?.find((scan) => scan.status === "completed")?.id ?? scans.data?.[0]?.id ?? null;
  // An id in the address that is not a scan of this type (an old link, a QA scan on the
  // findings page...) is ignored, so the picker never shows one scan while loading another.
  const known =
    requested === "all" || scans.data === undefined || scans.data.some((scan) => scan.id === requested);
  const scanId = requested !== null && known ? requested : fallback;
  // Wait for the list of scans first; if it cannot be loaded, trust the address.
  const ready = scans.data !== undefined || scans.error !== undefined;

  const setParam = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "scan" && !next.get("scan") && scanId) next.set("scan", scanId); // keep the current scan
    setParams(next, { replace: true });
  };

  return { params, setParam, scans, scanId, ready, targetNames };
}
