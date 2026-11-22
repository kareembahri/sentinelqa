import { useEffect, useRef, type ReactNode } from "react";

/**
 * Asks "are you sure?" before an action, inside the page (not the browser's own pop-up,
 * which looks different in every browser). Escape, "Cancel" or a click outside closes it.
 * "Cancel" has the focus when it opens, so pressing Enter by accident does nothing harmful.
 */
export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  busyLabel,
  busy = false,
  onConfirm,
  onCancel,
}: {
  title: string;
  children?: ReactNode;
  confirmLabel: string;
  busyLabel?: string;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      previous?.focus?.(); // back to the button that opened the dialog
    };
  }, [onCancel]);

  return (
    <div className="fixed inset-0 z-50 flex items-end justify-center p-3 sm:items-center sm:p-4">
      <div className="absolute inset-0 animate-fade-in bg-ink-950/60 backdrop-blur-sm" onClick={onCancel} aria-hidden />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        className="pb-safe relative w-full max-w-sm animate-sheet-up rounded-hero border border-slate-200/80 bg-panel p-6 shadow-2xl shadow-black/30 sm:animate-pop-in"
      >
        <h2 id="confirm-title" className="text-lg font-semibold text-slate-900">{title}</h2>
        {children && <div className="mt-2 text-sm leading-relaxed text-slate-600">{children}</div>}
        <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button
            ref={cancelRef}
            type="button"
            onClick={onCancel}
            className="inline-flex min-h-[2.75rem] items-center justify-center rounded-md border border-slate-300/80 bg-panel px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 active:scale-[0.98]"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={busy}
            className="inline-flex min-h-[2.75rem] items-center justify-center rounded-md bg-[#dc2626] px-4 py-2 text-sm font-medium text-white transition hover:bg-[#b91c1c] active:scale-[0.98] disabled:opacity-60"
          >
            {busy ? busyLabel ?? confirmLabel : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
