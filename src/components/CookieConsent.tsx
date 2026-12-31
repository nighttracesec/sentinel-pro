"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";

const CONSENT_KEY = "sentinel-cookie-consent";
const GA_ID: string | undefined = process.env.NEXT_PUBLIC_GA_MEASUREMENT_ID;
const HAS_ANALYTICS = Boolean(GA_ID);

// GA4 bootstrap. Only loads `gtag` from googletagmanager after the visitor
// explicitly accepts analytics cookies. Works as a no-op when no measurement
// ID is configured (NEXT_PUBLIC_GA_MEASUREMENT_ID).
function injectGA() {
  if (!GA_ID || typeof window === "undefined") return;
  const w = window as unknown as { dataLayer?: unknown[]; gtag?: (...a: unknown[]) => void };
  if (w.dataLayer) return;
  w.dataLayer = w.dataLayer || [];
  const gtag = (...args: unknown[]) => (w.dataLayer as unknown[]).push(args);
  w.gtag = gtag as typeof w.gtag;
  const s = document.createElement("script");
  s.async = true;
  s.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(GA_ID)}`;
  document.head.appendChild(s);
  gtag("js", new Date());
  gtag("config", GA_ID, { anonymize_ip: true, send_page_view: true });

  let prev = window.location.pathname + window.location.search;
  const fire = () => {
    const now = window.location.pathname + window.location.search;
    if (now !== prev) {
      prev = now;
      gtag("event", "page_view", { page_path: window.location.pathname });
    }
  };
  // SPA route changes do not fire popstate; patch history tracking.
  const patch = (method: "pushState" | "replaceState") => {
    const orig = history[method].bind(history);
    return (...args: Parameters<typeof history.pushState>) => {
      const out = orig(...args);
      fire();
      return out;
    };
  };
  history.pushState = patch("pushState");
  history.replaceState = patch("replaceState");
  window.addEventListener("popstate", fire);
}

export default function CookieConsent() {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    // Deferred: never render the banner in SSR HTML and avoid synchronous
    // setState in the effect body (react-hooks/set-state-in-effect).
    const t = window.setTimeout(() => {
      try {
        const stored = window.localStorage.getItem(CONSENT_KEY);
        if (stored) {
          if (stored === "analytics") injectGA();
          return;
        }
      } catch {
        /* storage unavailable — still show the banner */
      }
      setVisible(true);
    }, 0);
    return () => window.clearTimeout(t);
  }, []);

  const choose = useCallback((value: string) => {
    try {
      window.localStorage.setItem(CONSENT_KEY, value);
    } catch {
      /* ignore */
    }
    setVisible(false);
    if (value === "analytics") injectGA();
  }, []);

  if (!visible) return null;

  return (
    <div
      role="dialog"
      aria-label="Cookie consent"
      className="fixed bottom-4 left-4 right-4 z-[100] max-w-3xl mx-auto border-2 border-black bg-white shadow-[8px_8px_0px_0px_rgba(0,0,0,0.1)] p-5 flex flex-col md:flex-row md:items-center gap-4"
    >
      <p className="text-[11px] text-gray-600 leading-relaxed flex-1">
        Sentinel uses only <strong className="text-black">essential cookies</strong> for
        authentication and billing. No tracking or analytics cookies are set without your
        consent. See our{" "}
        <Link href="/policies" className="underline text-black font-bold hover:text-red-600">
          Privacy &amp; Security policy
        </Link>
        .
      </p>
      <div className="flex gap-3 shrink-0">
        <button
          onClick={() => choose("essential")}
          className="border-2 border-black text-black px-5 py-2.5 font-bold uppercase text-[10px] tracking-widest hover:bg-black hover:text-white transition-colors cursor-pointer"
        >
          Essential only
        </button>
        {HAS_ANALYTICS && (
          <button
            onClick={() => choose("analytics")}
            className="bg-black text-white px-5 py-2.5 font-bold uppercase text-[10px] tracking-widest hover:bg-red-600 transition-colors cursor-pointer"
          >
            Accept analytics
          </button>
        )}
      </div>
    </div>
  );
}