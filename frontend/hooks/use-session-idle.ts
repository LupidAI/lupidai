"use client";

import { useEffect, useRef } from "react";
import { useSession } from "next-auth/react";
import { usePathname } from "next/navigation";

/**
 * ENT-2a — client watchdog for the idle / sliding session timeout.
 *
 * Tracks real user interaction and, at most once per {@link BUMP_MS}, calls
 * NextAuth `update()` to slide the server-side `lastActivityAt` (see the
 * `jwt()` callback in `auth.ts`). With NO interaction the activity clock is
 * never bumped, so `jwt()` flags the session for re-login once the 30-min idle
 * window is exceeded (and `proxy.ts` enforces it on the next request). Active
 * users keep sliding the window up to the 8h absolute `maxAge`.
 *
 * Churn is bounded: `update()` fires at most once per `BUMP_MS`, and only when
 * activity actually occurred since the last bump — never on every mouse move.
 *
 * N18: client-side route changes also count as activity. An operator (or an
 * automation driver) that navigates via links / `router.push` without
 * generating mousemove/keydown/click/scroll events was previously invisible
 * to the watchdog and got signed out mid-use by the 30-min cut-off.
 */
const BUMP_MS = 5 * 60 * 1000;
const TICK_MS = 60 * 1000;

export function useSessionIdle(): void {
  const { status, update } = useSession();
  // Init to 0 (not Date.now()) — calling Date.now() during render is impure
  // (react-hooks/purity). Both are stamped in the effect below, which runs
  // after mount.
  const lastActivityRef = useRef<number>(0);
  const lastBumpRef = useRef<number>(0);
  // M7: `update` from useSession() is NOT referentially stable — it changes
  // whenever the session object changes (every SessionProvider refetch, i.e.
  // every 5 min + on window focus, and after each update() itself). Keeping
  // it in the effect deps re-ran the effect and RESET both clocks each time,
  // so with a 5-min refetch vs a 5-min BUMP_MS the bump almost never fired
  // and active users were force-logged-out by the 30-min idle check in
  // auth.ts jwt(). Read it through a ref; the effect depends on `status` only.
  const updateRef = useRef(update);
  useEffect(() => {
    updateRef.current = update;
  }, [update]);

  // N18: a route CHANGE is activity (the initial mount is not — otherwise a
  // reload would count as interaction). `usePathname()` is null outside the
  // app router (unit tests) — the effect is then a no-op.
  const pathname = usePathname();
  const prevPathnameRef = useRef<string | null>(null);
  useEffect(() => {
    if (pathname == null) return;
    const prev = prevPathnameRef.current;
    prevPathnameRef.current = pathname;
    if (prev !== null && prev !== pathname) {
      lastActivityRef.current = Date.now();
    }
  }, [pathname]);

  useEffect(() => {
    if (status !== "authenticated") return;
    const startNow = Date.now();
    // Only seed the clocks once per mount — never rewind them on re-run.
    // The bump clock is seeded one window in the past so the FIRST real
    // interaction after a (full-page) mount slides the server clock on the
    // next tick; otherwise a user who reloads more often than every BUMP_MS
    // would never bump and would hit the idle cutoff while active.
    if (lastBumpRef.current === 0) lastBumpRef.current = startNow - BUMP_MS;
    if (lastActivityRef.current === 0) lastActivityRef.current = startNow - BUMP_MS;

    const markActivity = () => {
      lastActivityRef.current = Date.now();
    };
    const windowEvents: (keyof WindowEventMap)[] = [
      "mousemove",
      "keydown",
      "click",
      "scroll",
    ];
    for (const e of windowEvents) {
      window.addEventListener(e, markActivity, { passive: true });
    }
    document.addEventListener("visibilitychange", markActivity);

    const tick = window.setInterval(() => {
      const now = Date.now();
      // Slide the server clock only when there was activity since the last bump
      // AND the throttle window has elapsed.
      if (
        lastActivityRef.current > lastBumpRef.current &&
        now - lastBumpRef.current >= BUMP_MS
      ) {
        lastBumpRef.current = now;
        void updateRef.current();
      }
    }, TICK_MS);

    return () => {
      for (const e of windowEvents) {
        window.removeEventListener(e, markActivity);
      }
      document.removeEventListener("visibilitychange", markActivity);
      window.clearInterval(tick);
    };
  }, [status]);
}
