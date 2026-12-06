"use client";

import { useEffect, useRef } from "react";

/**
 * use-focus-trap (ENT-9) — focus management for the hand-rolled `role="dialog"`
 * overlays that are NOT built on base-ui (base-ui dialogs trap + restore focus
 * on their own). Applies the W3C APG modal-dialog focus contract:
 *
 *   - On open: capture the currently-focused element (the trigger).
 *   - Trap Tab / Shift+Tab so focus cycles within the container instead of
 *     escaping to the page behind the scrim.
 *   - On close/unmount: restore focus to the captured trigger.
 *
 * Initial focus placement is left to the caller (several of these modals
 * `autoFocus` a search input or focus their close button on mount); pass
 * `focusFirstOnOpen: true` only when the container has no element that grabs
 * focus itself.
 *
 * Usage:
 *   const ref = useFocusTrap<HTMLDivElement>(open);
 *   return open ? <div ref={ref} role="dialog" aria-modal="true">…</div> : null;
 */

// Elements that are keyboard-focusable when not disabled/hidden.
const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(",");

function focusable(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
  ).filter((el) => {
    // Skip elements explicitly hidden from the a11y/focus tree. We avoid an
    // offsetWidth/Height visibility check because jsdom reports 0 for every
    // element, which would empty the list in tests; the modals here never
    // hold display:none focusables anyway.
    if (el.hidden || el.getAttribute("aria-hidden") === "true") return false;
    if (el.closest("[hidden]")) return false;
    return true;
  });
}

export function useFocusTrap<T extends HTMLElement>(
  active: boolean,
  options: { focusFirstOnOpen?: boolean } = {},
): React.RefObject<T | null> {
  const containerRef = useRef<T>(null);
  const { focusFirstOnOpen = false } = options;

  useEffect(() => {
    if (!active) return;
    const container = containerRef.current;
    if (!container) return;

    // Capture the trigger so we can restore focus when the dialog closes.
    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    if (focusFirstOnOpen) {
      const first = focusable(container)[0];
      first?.focus();
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Tab") return;
      const items = focusable(container);
      if (items.length === 0) {
        // Nothing focusable — keep focus pinned to the container itself.
        e.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const current = document.activeElement;

      if (e.shiftKey) {
        if (current === first || !container.contains(current)) {
          e.preventDefault();
          last.focus();
        }
      } else if (current === last || !container.contains(current)) {
        e.preventDefault();
        first.focus();
      }
    };

    // Capture phase so the trap runs before component-level Tab handlers.
    container.addEventListener("keydown", onKeyDown, true);

    return () => {
      container.removeEventListener("keydown", onKeyDown, true);
      // Restore focus to the trigger on close/unmount.
      previouslyFocused?.focus();
    };
  }, [active, focusFirstOnOpen]);

  return containerRef;
}
