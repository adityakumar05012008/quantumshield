// Android's back button and back gesture: close what is open, one step at a time, instead of
// leaving the app at once. Elsewhere this does nothing (Tauri never calls the handler).
import { useEffect, useRef } from "react";
import { onBackButtonPress } from "@tauri-apps/api/app";
import { api } from "./api";
import { isMobile } from "./platform";

/** What Back closes, most recent last. */
const stack: { close: () => void }[] = [];

/** While mounted, Back calls `close` (for example a dialog's) instead of anything below it. */
export function useBackClose(close: () => void) {
  const latest = useRef(close);
  latest.current = close;
  useEffect(() => {
    const entry = { close: () => latest.current() };
    stack.push(entry);
    return () => {
      const i = stack.indexOf(entry);
      if (i >= 0) stack.splice(i, 1);
    };
  }, []);
}

/** Takes over the back button while the main screen is shown. With nothing open to close, Back
 * runs `fallback`, which returns false when it has nothing left to do: then the user leaves the
 * app. That quits and locks it, unless it stays reachable in the background. */
export function useBackButton(fallback: () => boolean) {
  const latest = useRef(fallback);
  latest.current = fallback;
  useEffect(() => {
    if (!isMobile()) return;
    let listener: { unregister: () => Promise<void> } | undefined;
    let cancelled = false;
    onBackButtonPress(() => {
      const top = stack[stack.length - 1];
      if (top) top.close();
      else if (!latest.current()) void api.leave();
    }).then(
      (l) => {
        if (cancelled) void l.unregister();
        else listener = l;
      },
      () => {},
    );
    return () => {
      cancelled = true;
      void listener?.unregister();
    };
  }, []);
}
