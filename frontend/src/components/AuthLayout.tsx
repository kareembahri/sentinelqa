import type { ReactNode } from "react";

/** The two-part page around the login and "create an account" forms. */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="grid min-h-screen bg-ink-950 lg:grid-cols-[1.1fr_1fr]">
      {/* Left: what SentinelQA is. Hidden on phones, where the form comes first. */}
      <aside className="relative hidden overflow-hidden border-r border-white/[0.06] p-12 lg:flex lg:flex-col lg:justify-between">
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(rgb(148_163_184/0.16)_1px,transparent_1px)] [background-size:22px_22px] [mask-image:radial-gradient(ellipse_at_30%_40%,black,transparent_70%)]" aria-hidden />
        <Radar />
        <div className="relative flex items-center gap-2.5">
          <span className="grid h-9 w-9 place-items-center rounded-lg bg-accent-500/15 ring-1 ring-inset ring-accent-400/30">
            <img src="/favicon.svg" alt="" className="h-5 w-5" />
          </span>
          <span className="text-lg font-semibold tracking-tight text-white">SentinelQA</span>
        </div>
        <div className="relative max-w-md">
          <p className="text-3xl font-semibold leading-tight tracking-tight text-white">
            Test a website the way a careful tester would, and keep proof of everything you find.
          </p>
          <p className="mt-4 text-[0.9375rem] leading-relaxed text-ink-400">
            Crawls every page, runs real browser tests and security checks, and keeps what is proven apart from what is only suspected.
          </p>
        </div>
        <p className="relative text-xs text-ink-500">Only test websites you own or have written permission to test.</p>
      </aside>

      {/* Right: the form. */}
      <main className="flex items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-sm animate-fade-in">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <span className="grid h-9 w-9 place-items-center rounded-lg bg-accent-500/15 ring-1 ring-inset ring-accent-400/30">
              <img src="/favicon.svg" alt="" className="h-5 w-5" />
            </span>
            <span className="text-lg font-semibold tracking-tight text-white">SentinelQA</span>
          </div>
          {children}
        </div>
      </main>
    </div>
  );
}

/** Quiet radar rings behind the welcome text: the product scans, so the art does too. */
function Radar() {
  return (
    <svg viewBox="0 0 400 400" className="pointer-events-none absolute -bottom-44 -right-44 h-[540px] w-[540px] text-accent-400 opacity-80" aria-hidden>
      <g fill="none" stroke="currentColor">
        <circle cx="200" cy="200" r="60" strokeOpacity="0.22" />
        <circle cx="200" cy="200" r="110" strokeOpacity="0.15" />
        <circle cx="200" cy="200" r="160" strokeOpacity="0.1" />
        <circle cx="200" cy="200" r="198" strokeOpacity="0.06" />
        <path d="M200 0v400M0 200h400" strokeOpacity="0.06" />
      </g>
      <g className="origin-center animate-[spin_9s_linear_infinite] motion-reduce:animate-none" style={{ transformOrigin: "200px 200px" }}>
        <path d="M200 200 L200 2 A198 198 0 0 1 340 60 Z" fill="url(#sweep)" />
      </g>
      <circle cx="268" cy="142" r="4" fill="currentColor" fillOpacity="0.8" />
      <circle cx="150" cy="262" r="3" fill="#f59e0b" fillOpacity="0.8" />
      <defs>
        <linearGradient id="sweep" x1="200" y1="0" x2="300" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="currentColor" stopOpacity="0" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0.22" />
        </linearGradient>
      </defs>
    </svg>
  );
}
