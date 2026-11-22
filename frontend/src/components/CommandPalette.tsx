import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";

import { apiRequest, isAbortError } from "../api/client";
import type { Finding, Severity } from "../api/types";
import { SEVERITY_COLORS } from "./ui";

export interface PaletteItem {
  id: string;
  label: string;
  hint: string;
  group: "Go to" | "Actions" | "Findings";
  run: () => void;
  severity?: Severity;
}

/**
 * Ctrl + K (or Cmd + K on a Mac) opens a search box: type to jump to any page, run an
 * action such as switching the theme, or open a finding by its title, URL or CWE.
 * Arrow keys move, Enter opens, Escape closes.
 */
export function CommandPalette({ open, onClose, items }: { open: boolean; onClose: () => void; items: PaletteItem[] }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [findings, setFindings] = useState<Finding[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActive(0);
    setFindings([]);
    const previous = document.activeElement as HTMLElement | null;
    window.setTimeout(() => inputRef.current?.focus(), 0);
    return () => previous?.focus?.();
  }, [open]);

  // Search findings on the server, a moment after typing stops.
  useEffect(() => {
    const text = query.trim();
    if (!open || text.length < 2) {
      setFindings([]);
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      apiRequest<Finding[]>(`/findings?q=${encodeURIComponent(text)}&limit=6`, { signal: controller.signal })
        .then(setFindings)
        .catch((error) => {
          if (!isAbortError(error)) setFindings([]);
        });
    }, 200);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [query, open]);

  const results = useMemo(() => {
    const text = query.trim().toLowerCase();
    const matching = items.filter((item) => !text || `${item.label} ${item.hint}`.toLowerCase().includes(text));
    const fromServer: PaletteItem[] = findings.map((finding) => ({
      id: `finding-${finding.id}`,
      label: finding.title,
      hint: finding.url ?? finding.cwe ?? "",
      group: "Findings",
      severity: finding.severity,
      run: () => navigate(`/findings/${finding.id}`),
    }));
    return [...matching, ...fromServer];
  }, [items, findings, query, navigate]);

  useEffect(() => setActive(0), [query]);

  if (!open) return null;

  const choose = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    item.run();
  };

  const onKeyDown = (event: ReactKeyboardEvent) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => Math.min(index + 1, results.length - 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(index - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      choose(results[active]);
    } else if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    }
  };

  let lastGroup = "";
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center px-3 pt-[8vh] sm:px-4 sm:pt-[12vh]">
      <div className="absolute inset-0 animate-fade-in bg-ink-950/60 backdrop-blur-sm" onClick={onClose} aria-hidden />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Search SentinelQA"
        className="relative w-full max-w-xl animate-pop-in overflow-hidden rounded-hero border border-slate-200/80 bg-panel shadow-2xl shadow-black/30"
      >
        <div className="flex items-center gap-3 border-b border-slate-200/70 px-4">
          <svg viewBox="0 0 24 24" className="h-5 w-5 shrink-0 text-slate-400" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" aria-hidden>
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-3.5-3.5" />
          </svg>
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search pages, actions and findings…"
            aria-label="Search"
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-results"
            aria-activedescendant={results[active] ? `palette-${results[active].id}` : undefined}
            className="h-14 w-full bg-transparent text-[0.9375rem] text-slate-900 placeholder:text-slate-400 focus:outline-none"
          />
          <kbd className="hidden rounded-md border border-slate-300/80 px-1.5 py-0.5 font-sans text-[11px] text-slate-500 sm:block">Esc</kbd>
        </div>
        <ul id="palette-results" role="listbox" className="max-h-[50vh] overflow-y-auto p-2">
          {results.length === 0 && <li className="px-3 py-8 text-center text-sm text-slate-500">Nothing matches “{query}”.</li>}
          {results.map((item, index) => {
            const header = item.group !== lastGroup ? item.group : null;
            lastGroup = item.group;
            return (
              <li key={item.id} role="presentation">
                {header && <p className="px-3 pb-1 pt-3 text-xs font-medium text-slate-500 first:pt-1">{header}</p>}
                <div
                  id={`palette-${item.id}`}
                  role="option"
                  aria-selected={index === active}
                  onMouseEnter={() => setActive(index)}
                  onClick={() => choose(item)}
                  className={`flex cursor-pointer items-center gap-3 rounded-md px-3 py-3 sm:py-2.5 text-sm ${index === active ? "bg-slate-100 text-slate-900" : "text-slate-700"}`}
                >
                  {item.severity && <span className="h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[item.severity] }} aria-hidden />}
                  <span className="truncate font-medium">{item.label}</span>
                  <span className="ml-auto truncate pl-3 text-xs text-slate-500">{item.hint}</span>
                </div>
              </li>
            );
          })}
        </ul>
        <div className="flex items-center gap-4 border-t border-slate-200/70 px-4 py-2 text-[11px] text-slate-500">
          <span><kbd className="font-sans">↑</kbd> <kbd className="font-sans">↓</kbd> to move</span>
          <span><kbd className="font-sans">Enter</kbd> to open</span>
        </div>
      </div>
    </div>
  );
}
