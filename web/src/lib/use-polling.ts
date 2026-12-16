"use client";

import { useEffect, useRef } from "react";

/**
 * Visibility-aware polling: pauses while the tab is hidden, never overlaps
 * async work, resumes immediately on return, and backs off on failures.
 */
export function usePolling(
  task: () => Promise<unknown> | unknown,
  intervalMs: number,
  enabled = true,
) {
  const taskRef = useRef(task);

  useEffect(() => {
    taskRef.current = task;
  }, [task]);

  useEffect(() => {
    if (!enabled || typeof window === "undefined") return;
    let stopped = false;
    let timer: number | undefined;
    let running = false;
    let failures = 0;

    const schedule = (delay: number) => {
      if (stopped) return;
      timer = window.setTimeout(() => void run(), delay);
    };

    async function run() {
      timer = undefined;
      if (stopped || document.visibilityState !== "visible") return;
      running = true;
      try {
        await taskRef.current();
        failures = 0;
      } catch {
        failures += 1;
      } finally {
        running = false;
      }
      if (stopped || document.visibilityState !== "visible") return;
      const backoff = failures
        ? Math.min(intervalMs * 2 ** Math.min(failures, 3), 60_000)
        : intervalMs;
      schedule(backoff);
    }

    const onVisibility = () => {
      if (stopped || running || document.visibilityState !== "visible") return;
      if (timer !== undefined) {
        window.clearTimeout(timer);
        timer = undefined;
      }
      failures = 0;
      void run();
    };

    document.addEventListener("visibilitychange", onVisibility);
    schedule(intervalMs);
    return () => {
      stopped = true;
      if (timer !== undefined) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [enabled, intervalMs]);
}
