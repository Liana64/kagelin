"use client";

import { useEffect, useRef } from "react";

export function useWakeLock(enabled: boolean): void {
  const sentinelRef = useRef<WakeLockSentinel | null>(null);

  useEffect(() => {
    if (!enabled) {
      if (sentinelRef.current) {
        sentinelRef.current.release().catch(() => {});
        sentinelRef.current = null;
      }
      return;
    }

    if (
      typeof window === "undefined" ||
      typeof navigator === "undefined" ||
      !("wakeLock" in navigator)
    ) {
      return;
    }

    let isCancelled = false;
    let acquiring = false;

    async function acquireLock() {
      if (
        acquiring ||
        typeof navigator === "undefined" ||
        !("wakeLock" in navigator) ||
        (sentinelRef.current && !sentinelRef.current.released)
      ) {
        return;
      }

      acquiring = true;
      try {
        const sentinel = await navigator.wakeLock.request("screen");
        if (isCancelled) {
          sentinel.release().catch(() => {});
          return;
        }

        if (sentinelRef.current && !sentinelRef.current.released) {
          sentinelRef.current.release().catch(() => {});
        }
        sentinelRef.current = sentinel;
        sentinel.addEventListener("release", () => {
          if (sentinelRef.current === sentinel) {
            sentinelRef.current = null;
          }
        });
      } catch {
        // Silently swallow unsupported, battery-saver NotAllowedError, or other rejections
      } finally {
        acquiring = false;
      }
    }

    void acquireLock();

    function handleVisibilityChange() {
      if (
        typeof document !== "undefined" &&
        document.visibilityState === "visible"
      ) {
        void acquireLock();
      }
    }

    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      isCancelled = true;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      if (sentinelRef.current) {
        sentinelRef.current.release().catch(() => {});
        sentinelRef.current = null;
      }
    };
  }, [enabled]);
}
